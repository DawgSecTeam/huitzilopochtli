"""Focused regressions for workshop portal origin and transport hardening."""
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from engine import workshop


class _QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass


def _start_server(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _stop_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def test_configured_non_loopback_http_portal_origin_is_allowed(monkeypatch):
    monkeypatch.setenv(
        "HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS",
        "http://portal.example:8080",
    )
    workshop._validate_base_url("http://portal.example:8080")


def test_unconfigured_non_loopback_http_portal_origin_is_rejected(monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS", raising=False)
    with pytest.raises(workshop.WorkshopError, match="allowed origin"):
        workshop._validate_base_url("http://portal.example")


def test_valid_console_url_allows_explicitly_allowed_http_portal(monkeypatch):
    monkeypatch.setenv(
        "HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS",
        "http://portal.example:8080",
    )
    monkeypatch.delenv("HUITZILOPOCHTLI_CONSOLE_ALLOWED_ORIGINS", raising=False)
    assert workshop.valid_console_url(
        "http://portal.example:8080", "http://portal.example:8080/console")


def test_valid_console_url_rejects_unlisted_http_portal(monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("HUITZILOPOCHTLI_CONSOLE_ALLOWED_ORIGINS", raising=False)
    assert not workshop.valid_console_url(
        "http://portal.example", "http://portal.example/console")


def test_valid_console_url_allows_configured_http_console_origin(monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS", raising=False)
    monkeypatch.setenv(
        "HUITZILOPOCHTLI_CONSOLE_ALLOWED_ORIGINS", "http://console.example")
    assert workshop.valid_console_url(
        "https://portal.example", "http://console.example/console")


@pytest.mark.parametrize("content_length", ["not-a-number", "1, 2", "-1"])
def test_malformed_content_length_is_workshop_error(monkeypatch, content_length):
    class Response:
        headers = {"Content-Length": content_length}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def geturl(self):
            return "http://127.0.0.1/"

        def read(self, *args):
            return b"{}"

    monkeypatch.setattr(workshop.urllib.request, "urlopen",
                        lambda *args, **kwargs: Response())
    with pytest.raises(workshop.WorkshopError, match="Content-Length"):
        workshop._call("http://127.0.0.1", "GET", "/")


def test_total_deadline_interrupts_slow_urlopen(monkeypatch):
    release = threading.Event()

    class Response:
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def geturl(self):
            return "http://127.0.0.1/"

        def read(self, *args):
            return b"{}"

    def slow_urlopen(*args, **kwargs):
        release.wait(3)
        return Response()

    monkeypatch.setattr(workshop.urllib.request, "urlopen", slow_urlopen)
    started = time.monotonic()
    try:
        with pytest.raises(workshop.WorkshopError, match="timed out"):
            workshop._call("http://127.0.0.1", "GET", "/", timeout=0.01)
        assert time.monotonic() - started < 1
    finally:
        release.set()


def test_cross_origin_redirect_is_rejected_without_contacting_target():
    target_requests = []

    class Target(_QuietHandler):
        def do_GET(self):
            target_requests.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

    target, target_thread = _start_server(Target)

    class Source(_QuietHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header(
                "Location", f"http://127.0.0.1:{target.server_port}/target")
            self.end_headers()

    source, source_thread = _start_server(Source)
    try:
        with pytest.raises(workshop.WorkshopError, match="unsafe redirect"):
            workshop._call(
                f"http://127.0.0.1:{source.server_port}", "GET", "/",
                headers={"X-Portal-Secret": "secret",
                         "Authorization": "Basic credentials"})
        assert target_requests == []
    finally:
        _stop_server(source, source_thread)
        _stop_server(target, target_thread)


def test_same_origin_redirect_does_not_replay_credentials():
    received = []

    class Handler(_QuietHandler):
        def do_GET(self):
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/target")
                self.end_headers()
                return
            received.append((self.headers.get("X-Portal-Secret"),
                             self.headers.get("Authorization")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

    server, thread = _start_server(Handler)
    try:
        result = workshop._call(
            f"http://127.0.0.1:{server.server_port}", "GET", "/start",
            headers={"X-Portal-Secret": "secret",
                     "Authorization": "Basic credentials"})
        assert result == {}
        assert received == [(None, None)]
    finally:
        _stop_server(server, thread)


def test_post_redirect_is_an_http_error():
    class Handler(_QuietHandler):
        def do_POST(self):
            self.send_response(302)
            self.send_header("Location", "/target")
            self.end_headers()
            self.wfile.write(b'{"detail":"redirected"}')

    server, thread = _start_server(Handler)
    try:
        with pytest.raises(workshop.WorkshopError, match="redirected") as caught:
            workshop._call(f"http://127.0.0.1:{server.server_port}", "POST",
                           "/start", body={"value": 1})
        assert caught.value.status == 302
    finally:
        _stop_server(server, thread)


@pytest.mark.parametrize("invoke", [
    pytest.param(
        lambda: workshop.claim_vm("http://127.0.0.1", "POOL"), id="claim"),
    pytest.param(
        lambda: workshop.push_prebind(
            "http://127.0.0.1", "uid", "code", secret="secret"),
        id="prebind"),
    pytest.param(
        lambda: workshop.release_vm("http://127.0.0.1", "uid"), id="release"),
    pytest.param(
        lambda: workshop.open_vm("http://127.0.0.1", "uid"), id="open"),
    pytest.param(
        lambda: workshop.poll_ticket("http://127.0.0.1", "ticket"),
        id="ticket"),
    pytest.param(
        lambda: workshop.provision_more(
            "http://127.0.0.1", "pw", "POOL", 1),
        id="redeploy"),
    pytest.param(
        lambda: workshop.pause_pool("http://127.0.0.1", "pw", "POOL"),
        id="pause"),
    pytest.param(
        lambda: workshop.resume_pool("http://127.0.0.1", "pw", "POOL"),
        id="resume"),
    pytest.param(
        lambda: workshop.destroy_vms("http://127.0.0.1", "pw", [1]),
        id="destroy"),
])
def test_object_apis_reject_non_dictionary_responses(monkeypatch, invoke):
    monkeypatch.setattr(workshop, "_call", lambda *args, **kwargs: [])
    with pytest.raises(workshop.WorkshopError, match="invalid"):
        invoke()
