"""Regression tests for #141/#102: plaintext HTTP on a non-loopback bind must
refuse startup unless the operator explicitly opts out with
HUITZILOPOCHTLI_ALLOW_PLAINTEXT=1. Loopback binds keep the old warn-only
behavior, and a configured cert/key pair passes on any bind.
"""
import pytest

from engine.server import _enforce_tls_for_bind, _is_loopback_bind


@pytest.mark.parametrize("host", [
    "127.0.0.1", "127.0.0.2", "127.1.2.3", "localhost", "LOCALHOST", "::1",
    " 127.0.0.1 ",
])
def test_loopback_binds_are_recognized(host):
    assert _is_loopback_bind(host)


@pytest.mark.parametrize("host", [
    "0.0.0.0", "::", "192.168.1.10", "10.0.0.5", "example.com", "",
])
def test_non_loopback_binds_are_recognized(host):
    assert not _is_loopback_bind(host)


def test_non_loopback_plaintext_refused(monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_ALLOW_PLAINTEXT", raising=False)
    with pytest.raises(RuntimeError, match="refusing to bind"):
        _enforce_tls_for_bind("0.0.0.0", None, None)


def test_non_loopback_plaintext_refused_for_specific_external_address(monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_ALLOW_PLAINTEXT", raising=False)
    with pytest.raises(RuntimeError, match="refusing to bind"):
        _enforce_tls_for_bind("192.168.1.10", None, None)


def test_partial_tls_config_is_not_tls(monkeypatch):
    """A cert without its key (or vice versa) must not count as TLS."""
    monkeypatch.delenv("HUITZILOPOCHTLI_ALLOW_PLAINTEXT", raising=False)
    with pytest.raises(RuntimeError, match="refusing to bind"):
        _enforce_tls_for_bind("0.0.0.0", "/cert.pem", None)
    with pytest.raises(RuntimeError, match="refusing to bind"):
        _enforce_tls_for_bind("0.0.0.0", None, "/key.pem")


def test_non_loopback_plaintext_allowed_with_explicit_opt_in(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_ALLOW_PLAINTEXT", "1")
    _enforce_tls_for_bind("0.0.0.0", None, None)  # must not raise


def test_opt_in_must_be_exactly_one(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_ALLOW_PLAINTEXT", "yes")
    with pytest.raises(RuntimeError, match="refusing to bind"):
        _enforce_tls_for_bind("0.0.0.0", None, None)


def test_loopback_plaintext_keeps_warn_only_behavior(monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_ALLOW_PLAINTEXT", raising=False)
    _enforce_tls_for_bind("127.0.0.1", None, None)  # must not raise


def test_tls_configured_passes_on_any_bind(monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_ALLOW_PLAINTEXT", raising=False)
    _enforce_tls_for_bind("0.0.0.0", "/cert.pem", "/key.pem")  # must not raise
