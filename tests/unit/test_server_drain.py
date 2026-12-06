"""The stop path a reload takes: finish what is being served, then let go of
the port. Everything here is in-process — the point is the drain itself, not
the HTTP surface around it."""
import http.client
import queue
import threading
import time
from http.server import BaseHTTPRequestHandler

import pytest

from engine import server as srv
from engine.events import EventBus


class _GateHandler(srv.DispatchCounted, BaseHTTPRequestHandler):
    """`/slow` parks a connection until the test lets it go; `/events` behaves
    like the SSE endpoint — a slot held open for a browser that never asks for
    anything."""

    timeout = 5
    entered = threading.Event()
    release = threading.Event()
    sse_open = threading.Event()

    def log_message(self, fmt, *args):
        pass

    def _reply(self, status=200):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if self.path == "/slow":
            _GateHandler.entered.set()
            _GateHandler.release.wait(5)
            self._reply()
        elif self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.flush()
            _GateHandler.sse_open.set()
            try:
                with self.server.ctx.event_bus.subscribe() as sub:
                    while True:
                        if sub.get(timeout=15.0) is None:
                            break
            except (OSError, queue.Empty):
                pass
        else:
            self._reply()


def _serve(max_conns=4):
    httpd = srv._EngineHTTPServer(
        ("127.0.0.1", 0), _GateHandler, max_conns=max_conns,
        ctx=srv.EngineContext(store=None, event_bus=EventBus()))
    threading.Thread(target=httpd.serve_forever, args=(0.05,),
                     name="test-serve", daemon=True).start()
    return httpd


def _fetch(port, path, timeout=5.0):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


def _start_request(httpd, path):
    """Fire a request from a thread; the dict collects its outcome."""
    box = {}

    def run():
        try:
            box["status"] = _fetch(httpd.server_address[1], path)
        except Exception as exc:  # noqa: BLE001
            box["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, box


def teardown_function(_):
    _GateHandler.entered.clear()
    _GateHandler.release.clear()
    _GateHandler.sse_open.clear()


def test_idle_drain_is_immediate():
    httpd = _serve()
    try:
        started = time.monotonic()
        assert httpd.drain_inflight(5.0) is True
        assert time.monotonic() - started < 0.5
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_drain_waits_for_a_request_still_being_served():
    httpd = _serve(max_conns=2)
    thread, box = _start_request(httpd, "/slow")
    try:
        assert _GateHandler.entered.wait(5), "request never reached the handler"
        # One slot is held by the live request, so the barrier cannot close:
        # this is the engine refusing to exit mid-portal-call.
        assert httpd.drain_inflight(0.3) is False
        assert box.get("status") is None, "the request finished anyway"
    finally:
        _GateHandler.release.set()
        thread.join(5)
        httpd.shutdown()
        httpd.server_close()
    assert box.get("status") == 200, box
    assert httpd.drain_inflight(2.0) is True


def test_an_idle_connection_does_not_hold_the_drain():
    # ThreadingHTTPServer keeps a thread per connection, so a socket that has
    # said nothing parks in readline() for its whole timeout. Counting those as
    # work is why every reload behind Cloudflare used to burn the full budget on
    # clients that never sent a request.
    import socket as _socket
    httpd = _serve(max_conns=4)
    idle = _socket.create_connection(httpd.server_address, timeout=5)
    try:
        assert httpd.requests_in_flight() == 0
        httpd.shutdown()
        started = time.monotonic()
        assert srv._drain(httpd, None, timeout=5.0)["drained"] is True
        assert time.monotonic() - started < 1.0, "the drain waited on an idle socket"
    finally:
        idle.close()
        httpd.server_close()


def test_a_client_arriving_when_slots_are_gone_gets_an_answer():
    # The drain's "no more work" state is this same exhaustion path, so a client
    # that arrives during a reload reads a 503 and retries instead of a
    # connection reset that looks like a crash.
    httpd = _serve(max_conns=1)
    thread, _box = _start_request(httpd, "/slow")
    try:
        assert _GateHandler.entered.wait(5)
        assert _fetch(httpd.server_address[1], "/x", timeout=3) == 503
    finally:
        _GateHandler.release.set()
        thread.join(5)
        httpd.shutdown()
        httpd.server_close()


def test_drain_closes_the_port_and_wakes_sse_streams():
    # An open admin tab holds a connection slot for as long as the browser keeps
    # it; _drain ends the event bus first or it spends its whole budget waiting
    # on a page nobody is reading.
    httpd = _serve(max_conns=2)
    thread, box = _start_request(httpd, "/events")
    assert _GateHandler.sse_open.wait(5), "SSE stream never opened"
    port = httpd.server_address[1]
    httpd.shutdown()          # the accept loop stops before anything is drained
    started = time.monotonic()
    report = srv._drain(httpd, None, timeout=5.0)
    took = time.monotonic() - started
    assert report["drained"] is True, report
    assert took < 3.0, f"the drain waited {took:.1f}s on an open stream"
    thread.join(5)
    assert box.get("status") == 200, box
    with pytest.raises(ConnectionRefusedError):
        _fetch(port, "/x", timeout=2)


def test_drain_waits_for_portal_work_a_finished_request_handed_off():
    # The join page answers the browser and keeps claiming the box in a detached
    # thread, so every connection slot can be free while a portal call is still
    # running. Waiting only on the slots would exit here and lose the box the
    # portal is about to hand over.
    from engine import pools

    def _hold(comp_id, seconds, ready):
        with pools.portal_operation(comp_id):
            ready.set()
            time.sleep(seconds)

    httpd = _serve(max_conns=2)
    httpd.shutdown()
    ready = threading.Event()
    worker = threading.Thread(target=_hold, args=("comp-x", 1.5, ready),
                              daemon=True)
    worker.start()
    assert ready.wait(5)
    assert httpd.requests_idle(), "the claim thread should be holding no request"
    started = time.monotonic()
    assert srv._drain(httpd, None, timeout=5.0)["drained"] is True
    assert time.monotonic() - started >= 1.0, "the drain did not wait for the call"
    worker.join(5)

    # A call that outlasts the budget must not hold the engine open forever.
    ready2 = threading.Event()
    worker2 = threading.Thread(target=_hold, args=("comp-y", 2.0, ready2),
                               daemon=True)
    worker2.start()
    assert ready2.wait(5)
    started = time.monotonic()
    report = srv._drain(httpd, None, timeout=0.3)
    took = time.monotonic() - started
    assert report["drained"] is False and report["busy"]["operations"] >= 1
    assert took < 1.5, took
    worker2.join(5)


def test_drain_survives_being_given_nothing_to_drain():
    assert srv._drain(None, None, timeout=0.1)["drained"] is True


def test_on_report_runs_while_the_database_is_still_open():
    # The stop audit row has to be written before the connection closes, or the
    # console never learns a reload happened over live runs.
    class _Store:
        def __init__(self):
            self.open = True
            self.audits = []
            self.closed = 0

        def add_audit(self, *args, **kwargs):
            assert self.open, "audit written after the store closed"
            self.audits.append(args)

        def close(self):
            self.closed += 1
            self.open = False

    store = _Store()
    srv._drain(None, store, timeout=0.1,
               on_report=lambda report: store.add_audit(
                   "system", "engine_stop", None))
    assert [a[1] for a in store.audits] == ["engine_stop"]
    assert store.closed == 1 and store.open is False


def test_a_failing_report_hook_does_not_keep_the_engine_alive():
    def _boom(_report):
        raise RuntimeError("audit is down")

    report = srv._drain(None, None, timeout=0.1, on_report=_boom)
    assert report["drained"] is True


def test_drain_timeout_env(monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_DRAIN_TIMEOUT_S", raising=False)
    assert srv.drain_timeout_s() == srv.DEFAULT_DRAIN_TIMEOUT_S
    monkeypatch.setenv("HUITZILOPOCHTLI_DRAIN_TIMEOUT_S", "2")
    assert srv.drain_timeout_s() == 2.0
    monkeypatch.setenv("HUITZILOPOCHTLI_DRAIN_TIMEOUT_S", "not-a-number")
    assert srv.drain_timeout_s() == srv.DEFAULT_DRAIN_TIMEOUT_S
    monkeypatch.setenv("HUITZILOPOCHTLI_DRAIN_TIMEOUT_S", "-1")
    assert srv.drain_timeout_s() == 0.0


def test_every_engine_module_imports_cleanly():
    # The reason preload exists: a swapped tree can only surprise a running
    # engine with a module it never loaded, so all of them load at start. A new
    # module with a broken import fails here instead of on a live field.
    assert srv.preload_engine_modules() == []


def test_preload_skips_operator_scripts_and_the_entry_point():
    # engine/deploy/ is what install.sh runs, not what the server imports; and
    # run as `python -m engine.server` this module is already loaded under the
    # name __main__, so importing it again would build a second set of globals.
    assert "engine.deploy" in srv._PRELOAD_SKIP
    assert "engine.server" in srv._PRELOAD_SKIP


def test_stop_request_only_sets_the_flag():
    # Nothing else may happen inside a signal handler: sqlite writes and portal
    # calls belong on the exit path, where they can be waited for.
    srv._STOP_EVENT.clear()
    try:
        srv._request_stop(15, None)
        assert srv._STOP_EVENT.is_set()
    finally:
        srv._STOP_EVENT.clear()


def test_health_advertises_the_drain_and_the_process_identity():
    # install.sh refuses to believe a deploy landed until started_at moves, and
    # guard.py warns when the engine it is about to interrupt cannot drain.
    assert srv.GRACEFUL_STOP is True
    assert isinstance(srv.engine_build.STARTED_AT, float)


def test_quiet_is_repolled_not_sampled_once():
    # A connection that becomes a request after the drain started must still be
    # waited for: the loop re-checks, it does not trust its first look.
    httpd = _serve(max_conns=4)
    _GateHandler.release.clear()
    thread, box = _start_request(httpd, "/slow")
    assert _GateHandler.entered.wait(5)
    httpd.shutdown()
    result = {}
    watcher = threading.Thread(target=lambda: result.update(
        drained=srv._drain(httpd, None, timeout=5.0)["drained"]))
    watcher.start()
    time.sleep(0.3)
    assert watcher.is_alive(), "the drain gave up on a request it was serving"
    _GateHandler.release.set()
    watcher.join(8)
    thread.join(5)
    assert result.get("drained") is True and box.get("status") == 200
