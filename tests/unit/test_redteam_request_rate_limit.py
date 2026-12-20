"""Focused regressions for action-keyed and proxy-aware rate limiting."""
from types import SimpleNamespace

from engine.server import Handler, _RateLimiter


def _handler(limiter, socket_ip="10.0.0.8", headers=None, path="/join"):
    handler = SimpleNamespace(
        rate_limiter=limiter,
        client_address=(socket_ip, 12345),
        headers=headers or {},
        path=path,
        responses=[],
    )
    handler._client_ip = lambda: Handler._client_ip(handler)
    handler._send_json = lambda status, body: handler.responses.append((status, body))
    return handler


def test_rate_limiter_has_independent_action_buckets():
    limiter = _RateLimiter(per_minute=60, burst=1)
    assert limiter.allow("192.0.2.10", "join")
    assert not limiter.allow("192.0.2.10", "join")
    assert limiter.allow("192.0.2.10", "enroll")
    assert limiter.allow("192.0.2.10", "admin-login")


def test_rate_limiter_preserves_one_argument_compatibility():
    limiter = _RateLimiter(per_minute=60, burst=1)
    assert limiter.allow("192.0.2.10")
    assert not limiter.allow("192.0.2.10")


def test_rate_limited_uses_action_and_trusted_forwarded_ip(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_TRUST_PROXY", "1")
    limiter = _RateLimiter(per_minute=60, burst=1)
    handler = _handler(
        limiter,
        headers={"X-Forwarded-For": " 203.0.113.7, 10.0.0.8"},
    )
    assert not Handler._rate_limited(handler, "join")
    assert not Handler._rate_limited(handler, "enroll")
    assert Handler._rate_limited(handler, "join")
    assert [status for status, _body in handler.responses] == [429]
    assert set(limiter._state) == {
        ("join", "203.0.113.7"), ("enroll", "203.0.113.7")
    }


def test_forwarded_ip_is_ignored_without_trust_and_invalid_values_fall_back(monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_TRUST_PROXY", raising=False)
    handler = _handler(
        _RateLimiter(60, 1), headers={"X-Forwarded-For": "203.0.113.7"}
    )
    assert Handler._client_ip(handler) == "10.0.0.8"

    monkeypatch.setenv("HUITZILOPOCHTLI_TRUST_PROXY", "1")
    handler.headers["X-Forwarded-For"] = "not-an-ip"
    assert Handler._client_ip(handler) == "10.0.0.8"
