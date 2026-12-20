"""Focused regressions for the configured public-origin boundary."""
from types import SimpleNamespace

import pytest

from engine import server as srv
from engine.server import Handler, _require_public_url


def _origin_handler(headers):
    return SimpleNamespace(headers=headers)


@pytest.mark.parametrize("value", [
    "https://engine.example",
    "https://engine.example/",
    "http://127.0.0.1:8080",
])
def test_public_url_must_be_an_origin(monkeypatch, value):
    monkeypatch.setenv("HUITZILOPOCHTLI_PUBLIC_URL", value)
    assert _require_public_url() == value.rstrip("/")


@pytest.mark.parametrize("value", [
    "https://engine.example/base",
    "https://engine.example/base/",
    "https://engine.example/path?query=1",
    "https://engine.example/path#fragment",
])
def test_public_url_rejects_paths_queries_and_fragments(monkeypatch, value):
    monkeypatch.setenv("HUITZILOPOCHTLI_PUBLIC_URL", value)
    with pytest.raises(RuntimeError, match="absolute HTTP\\(S\\) origin"):
        _require_public_url()


def test_same_origin_post_compares_with_configured_origin(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_PUBLIC_URL", "https://engine.example")
    handler = _origin_handler({"Origin": "https://engine.example"})
    assert Handler._same_origin_post(handler)


def test_same_origin_post_rejects_null_origin(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_PUBLIC_URL", "https://engine.example")
    handler = _origin_handler({
        "Origin": "null",
        "Sec-Fetch-Site": "same-origin",
    })
    assert not Handler._same_origin_post(handler)


def test_same_origin_post_rejects_cross_origin(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_PUBLIC_URL", "https://engine.example")
    handler = _origin_handler({"Origin": "https://attacker.example"})
    assert not Handler._same_origin_post(handler)


@pytest.mark.parametrize("configured,origin", [
    (" HTTPS://Engine.Example:443/ ", "https://engine.example"),
    ("https://engine.example", " HTTPS://ENGINE.EXAMPLE:443/ "),
    ("http://Engine.Example:80/", "HTTP://engine.example"),
    ("http://engine.example", "http://ENGINE.example:80"),
])
def test_same_origin_post_normalizes_origin_representations(
        monkeypatch, configured, origin):
    monkeypatch.setenv("HUITZILOPOCHTLI_PUBLIC_URL", configured)
    handler = _origin_handler({"Origin": origin})
    assert Handler._same_origin_post(handler)


def test_public_url_returns_canonical_origin(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_PUBLIC_URL",
                       " HTTPS://Engine.Example:443/ ")
    assert _require_public_url() == "https://engine.example"


@pytest.mark.parametrize("value", [
    "", "null", "not a URL", "https://engine.example:bad",
    "https://engine.example:99999", "https://user@engine.example",
    "https://engine.example/path",
])
def test_public_url_rejects_empty_or_invalid_origins(monkeypatch, value):
    monkeypatch.setenv("HUITZILOPOCHTLI_PUBLIC_URL", value)
    with pytest.raises(RuntimeError, match="absolute HTTP\\(S\\) origin"):
        _require_public_url()


def test_public_url_is_required_before_the_store_is_opened(monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_PUBLIC_URL", raising=False)
    opened = []

    def store(_path):
        opened.append(True)
        raise AssertionError("startup must fail before opening the store")

    monkeypatch.setattr(srv, "Store", store)
    with pytest.raises(RuntimeError, match="PUBLIC_URL"):
        srv.main()
    assert opened == []
