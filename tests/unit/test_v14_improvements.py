"""Unit tests for v1.4.0 improvements: agent TLS ca_cert_path, check-in jitter,
WAL store reader path, engine metrics endpoint, and boxbuilder lint globs."""
import json
import ssl
import threading
import urllib.request

import pytest

import agent.config
import agent.runtime
import agent.transport
from boxbuilder.lint import _absolute_paths, _mentioned
from common.crypto import signing
from engine import verify_gate
from engine.http_support import _EngineHTTPServer
from engine.metrics import DEFAULT_METRICS, EngineMetrics
from engine.server import EngineContext, Handler
from engine.store import Store


def test_agent_config_ca_cert_path(tmp_path):
    cfg_path = tmp_path / "agent_config.json"
    cfg_path.write_text(json.dumps({
        "mode": "ranked",
        "manifest_path": str(tmp_path / "manifest.json"),
        "identity_path": str(tmp_path / "identity.json"),
        "report_path": str(tmp_path / "report.html"),
        "checkin_interval_s": 30,
        "ca_cert_path": "/etc/ssl/certs/lab-ca.pem",
    }))
    cfg = agent.config.load_config(str(cfg_path))
    assert cfg.ca_cert_path == "/etc/ssl/certs/lab-ca.pem"

    cfg_path.write_text(json.dumps({
        "mode": "ranked",
        "manifest_path": str(tmp_path / "manifest.json"),
        "identity_path": str(tmp_path / "identity.json"),
        "report_path": str(tmp_path / "report.html"),
        "checkin_interval_s": 30,
        "ca_cert_path": "   ",
    }))
    with pytest.raises(ValueError, match="ca_cert_path"):
        agent.config.load_config(str(cfg_path))


def test_build_ssl_context_missing_ca_raises_fatal(tmp_path, monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_CA_CERT", raising=False)
    ctx = agent.transport.build_ssl_context()
    assert isinstance(ctx, ssl.SSLContext)

    missing = str(tmp_path / "does-not-exist.pem")
    with pytest.raises(agent.transport.FatalTransportError, match="CA bundle"):
        agent.transport.build_ssl_context(missing)

    monkeypatch.setenv("HUITZILOPOCHTLI_CA_CERT", missing)
    with pytest.raises(agent.transport.FatalTransportError, match="CA bundle"):
        agent.transport.build_ssl_context()


def test_checkin_sleep_jitter_bounds():
    # Fast test intervals (< 5s) are left exact.
    assert agent.runtime._checkin_sleep_s(1) == 1.0
    assert agent.runtime._checkin_sleep_s(4) == 4.0

    # Production intervals get bounded positive jitter up to min(15%, 5s).
    for _ in range(30):
        s30 = agent.runtime._checkin_sleep_s(30)
        assert 30.0 <= s30 <= 34.5
        s60 = agent.runtime._checkin_sleep_s(60)
        assert 60.0 <= s60 <= 65.0


def test_wal_store_reader_and_atomic_visibility(tmp_path):
    db_path = str(tmp_path / "engine.db")
    store = Store(db_path)
    try:
        store.add_audit("admin", "boot", details_json="{}")
        # Read via WAL reader outside atomic()
        assert len(store.list_audit()) == 1

        # Inside atomic(), uncommitted writes must still be visible on this thread
        with store.atomic():
            store.add_audit("admin", "in_txn", details_json="{}")
            assert len(store.list_audit()) == 2

        # Concurrent read from another thread uses its own WAL reader cleanly
        seen = []
        t = threading.Thread(target=lambda: seen.append(len(store.list_audit())))
        t.start()
        t.join(timeout=5.0)
        assert seen == [2]
    finally:
        store.close()


def test_engine_metrics_unit_and_http_endpoint(tmp_path):
    m = EngineMetrics()
    m.record_verify_start()
    m.record_verify_end(1.5)
    m.record_verify_saturated()
    m.record_checkin(True, 12.0)
    m.record_checkin(False, 4.0)
    m.record_rate_limited()
    m.record_conn_shed()
    snap = m.snapshot(verify_limit=4, requests_in_flight=1, max_conns=64,
                      sse_subscribers=2, live_competitions=1)
    assert snap["crypto_backend"] == signing.backend_name()
    assert snap["verify_gate"]["calls"] == 1
    assert snap["verify_gate"]["saturated_503"] == 1
    assert snap["checkins"]["ok"] == 1
    assert snap["checkins"]["error"] == 1
    assert snap["http"]["rate_limited"] == 1
    assert snap["http"]["conn_shed_503"] == 1
    assert snap["http"]["sse_subscribers"] == 2
    assert snap["live_competitions"] == 1

    # Also verify /admin/api/metrics requires admin auth and returns 200 with token.
    store = Store(str(tmp_path / "metrics.db"))
    ctx = EngineContext(store=store, server_secret=b"s" * 32, admin_token="secret-tok")
    srv = _EngineHTTPServer(("127.0.0.1", 0), Handler, ctx=ctx)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{port}/admin/api/metrics"
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(url, timeout=5)
        assert exc.value.code == 403

        req = urllib.request.Request(
            url, headers={"X-HUITZILOPOCHTLI-Admin-Token": "secret-tok"}
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            body = json.loads(resp.read().decode("utf-8"))
        assert body["crypto_backend"] == signing.backend_name()
        assert body["verify_gate"]["limit"] == verify_gate.limit()
        assert "checkins" in body and "http" in body
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()


def test_boxbuilder_lint_glob_and_punctuation_stripping():
    paths = _absolute_paths("for f in /home/*/.bashrc; do echo $f; done")
    assert "/home/*/.bashrc" in paths
    assert "/home/*/.bashrc;" not in paths
    assert _mentioned("/home/relaydash/.rhosts", [("no_rhosts", "ls /home/*/.rhosts")]) is True
