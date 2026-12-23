"""Regressions for the wave-1 bug-hunt engine fixes.

Covers: Referrer-Policy (browser form POSTs must not send Origin: null),
console-open Origin validation, admin ``back`` field sanitization,
end-while-paused state cleanup, strict JSON types on draft creation, and
competition-name validation.
"""
from types import SimpleNamespace

import pytest

from engine import admin_operations, competition
from engine import scenario as scenario_mod
from engine.http_support import origin_matches_public_url
from engine.routes.admin import _safe_back
from engine.store import Store
from common.schema import Manifest, Mode


def _agent_config(tmp_path, **overrides):
    """Minimal agent config file (mirrors test_agent_1_0_runtime._config)."""
    import json as _json
    from agent.config import load_config
    data = {
        "mode": "honor",
        "manifest_path": str(tmp_path / "manifest.json"),
        "rubric_path": str(tmp_path / "rubric.json"),
        "identity_path": None,
        "report_path": str(tmp_path / "report.html"),
        "checkin_interval_s": None,
    }
    data.update(overrides)
    path = tmp_path / "config.json"
    path.write_text(_json.dumps(data))
    return load_config(str(path))


def _handler(headers):
    return SimpleNamespace(headers=headers)


def _make_store(tmp_path, monkeypatch):
    """A store with the committed box scenarios synced (what engine startup
    does) so create_competition's currency checks pass.  The committed pool
    blocks name deployment specifics via env placeholders, so provide test
    values for those."""
    monkeypatch.setenv("HUITZILOPOCHTLI_POOL_TEMPLATE_VM_ID", "180")
    monkeypatch.setenv("HUITZILOPOCHTLI_POOL_TEMPLATE_USER", "postmaster")
    monkeypatch.setenv("HUITZILOPOCHTLI_POOL_TEMPLATE_PASSWORD", "pw")
    store = Store(str(tmp_path / "engine.db"))
    scenario_mod.sync_box_scenarios(store)
    return store


# --- Referrer-Policy: no-referrer made Chromium send Origin: null on form
# POST navigations, which _same_origin_post rejects -- every browser form
# (join/login/logout/admin actions) 403'd.  same-origin keeps cross-origin
# referrers suppressed while letting same-origin forms carry a real Origin.

def test_html_responses_use_same_origin_referrer_policy():
    import inspect
    from engine import server as srv
    src = inspect.getsource(srv)
    assert '"Referrer-Policy", "same-origin"' in src
    assert '"Referrer-Policy", "no-referrer"' not in src


# --- origin_matches_public_url (shared by _same_origin_post and console-open)

def test_origin_matches_absent_header_passes(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_PUBLIC_URL", "https://engine.example")
    assert origin_matches_public_url({})


def test_origin_matches_configured_origin(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_PUBLIC_URL", "https://engine.example")
    assert origin_matches_public_url({"Origin": "https://engine.example"})
    assert origin_matches_public_url({"Origin": " HTTPS://ENGINE.EXAMPLE:443/ "})


@pytest.mark.parametrize("origin", [
    "null",
    "https://attacker.example",
    "https://engine.example.evil.example",
    "not a url",
])
def test_origin_matches_rejects_foreign_and_null(monkeypatch, origin):
    monkeypatch.setenv("HUITZILOPOCHTLI_PUBLIC_URL", "https://engine.example")
    assert not origin_matches_public_url({"Origin": origin})


def test_origin_matches_rejects_when_public_url_unset(monkeypatch):
    monkeypatch.delenv("HUITZILOPOCHTLI_PUBLIC_URL", raising=False)
    assert not origin_matches_public_url({"Origin": "https://engine.example"})


# --- admin ``back`` form field: header injection + open-redirect bypasses

@pytest.mark.parametrize("value", [
    "/admin",
    "/admin/competitions/abc123?tab=boxes",
    "/c/phase1-linux/me",
    "/admin/x?y=1&z=2",
])
def test_safe_back_accepts_plain_paths(value):
    assert _safe_back(value) == value


@pytest.mark.parametrize("value", [
    "/%0d%0aX-Injected:%201",       # decoded CRLF -> response splitting
    "/\r\nX-Injected: 1",           # raw CRLF
    "/\\evil.example",              # backslash -> browsers read as //host
    "//evil.example",               # protocol-relative
    "https://evil.example/x",       # absolute foreign URL
    "javascript:alert(1)",
    "",
    "admin",                        # no leading slash
    "/admin\x00junk",
    None,
    123,
])
def test_safe_back_rejects_injection_and_redirect_bypasses(value):
    assert _safe_back(value) == "/admin"
    assert _safe_back(value, default="/fallback") == "/fallback"


# --- end-while-paused must not leave a stale paused flag

def test_end_clears_pause_state(tmp_path, monkeypatch):
    store = _make_store(tmp_path, monkeypatch)
    comp = competition.create_competition(
        store, slug="pause-end", name="Pause End",
        scenario_name="Broadneck Post", scenario_version=1,
        max_players=2, duration_s=3600)
    store.start_competition(comp.id)
    # pause through the store's own pause path if present, else set directly
    with store.atomic():
        store._conn.execute(
            "UPDATE competitions SET paused_at = ?, pause_state = 'paused' "
            "WHERE id = ?", (1000.0, comp.id))
    fresh = store.get_competition(comp.id)
    assert competition.paused(fresh)
    assert store.end_competition(comp.id)
    ended = store.get_competition(comp.id)
    assert ended.status == "ended"
    assert not competition.paused(ended), "ended comp must not read as paused"
    assert ended.pause_state == "none"


# --- strict JSON types on draft creation (no silent coercion)

def _draft_body(**over):
    body = {"name": "T", "scenario_name": "Broadneck Post",
            "max_players": 4, "duration_s": 3600}
    body.update(over)
    return body


def test_create_draft_rejects_string_auto_end(tmp_path, monkeypatch):
    store = _make_store(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="auto_end"):
        admin_operations.create_draft(store, _draft_body(auto_end="false"))


def test_create_draft_accepts_bool_auto_end(tmp_path, monkeypatch):
    store = _make_store(tmp_path, monkeypatch)
    comp = admin_operations.create_draft(store, _draft_body(auto_end=True))
    assert comp.auto_end in (1, True)


@pytest.mark.parametrize("bad", [3.7, True, "4", None])
def test_create_draft_rejects_non_int_max_players(tmp_path, monkeypatch, bad):
    store = _make_store(tmp_path, monkeypatch)
    with pytest.raises(ValueError):
        admin_operations.create_draft(store, _draft_body(max_players=bad))


@pytest.mark.parametrize("bad", [1.5, False, "1"])
def test_create_draft_rejects_non_int_scenario_version(tmp_path, monkeypatch, bad):
    store = _make_store(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="scenario_version"):
        admin_operations.create_draft(
            store, _draft_body(scenario_version=bad))


# --- competition name validation

@pytest.mark.parametrize("name", [
    "bad\x01name",
    "tab\tname",
    "x" * 121,
    "lone\ud800surrogate",
])
def test_create_competition_rejects_bad_names(tmp_path, monkeypatch, name):
    store = _make_store(tmp_path, monkeypatch)
    with pytest.raises(ValueError):
        competition.create_competition(
            store, slug="n" + str(abs(hash(name)) % 9999), name=name,
            scenario_name="Broadneck Post", scenario_version=1,
            max_players=2, duration_s=3600)


def test_create_competition_accepts_normal_name(tmp_path, monkeypatch):
    store = _make_store(tmp_path, monkeypatch)
    comp = competition.create_competition(
        store, slug="ok-name", name="Phase 1 — Finals!",
        scenario_name="Broadneck Post", scenario_version=1,
        max_players=2, duration_s=3600)
    assert comp.name == "Phase 1 — Finals!"


# --- agent: boot_id must be stable across check-ins (was a fresh uuid4 per
# call on Windows, so every check-in looked like a new boot)

def test_boot_id_is_stable_across_calls(monkeypatch):
    import agent.runtime as rt
    monkeypatch.setattr(rt, "_BOOT_ID_CACHE", None)
    monkeypatch.setattr(rt, "_BOOT_ID_PATH", "/nonexistent/boot_id")
    first = rt._read_boot_id()
    second = rt._read_boot_id()
    assert first == second, "boot_id must not change between check-ins"
    assert first


def test_boot_id_reads_kernel_value_when_present(tmp_path, monkeypatch):
    import agent.runtime as rt
    p = tmp_path / "boot_id"
    p.write_text("kernel-boot-123\n")
    monkeypatch.setattr(rt, "_BOOT_ID_CACHE", None)
    monkeypatch.setattr(rt, "_BOOT_ID_PATH", str(p))
    assert rt._read_boot_id() == "kernel-boot-123"
    assert rt._read_boot_id() == "kernel-boot-123"


# --- agent: the check-in interval is collect-to-collect, so the loop must
# sleep only what collection+checkin+render did not already consume.

def test_ranked_loop_sleeps_only_the_remaining_interval(tmp_path, monkeypatch):
    import agent.identity
    import agent.transport
    import agent.runtime as rt

    cfg = _agent_config(tmp_path, mode="ranked",
                  identity_path=str(tmp_path / "identity.json"),
                  checkin_interval_s=60)
    manifest = Manifest(
        schema_version=1, scenario_name="sc", scenario_version=1,
        mode=Mode.RANKED, engine_url="http://127.0.0.1:9",
        hosts=["localhost"], checks=[],
    )
    identity = agent.identity.Identity(
        box_id="b", private_key=b"x" * 32, public_key=b"y" * 32, last_seq=0)

    clock = {"t": 1000.0}
    sleeps = []

    def fake_monotonic():
        return clock["t"]

    def fake_sleep(s):
        sleeps.append(s)
        clock["t"] += s

    # collection consumes 25 s of the 60 s interval
    def fake_collect(checks, ctx):
        clock["t"] += 25.0
        return []

    calls = {"n": 0}

    class _Client:
        def __init__(self, *a, **kw):
            pass

        def checkin(self, _bundle):
            calls["n"] += 1
            if calls["n"] >= 2:
                raise SystemExit(0)  # stop the loop after two iterations
            return SimpleNamespace(
                run_status="running", score=SimpleNamespace(total=0),
                server_time=clock["t"], next_checkin_s=None,
                player_name="p", disqualified=False, rank=None,
                rank_total=None, run_ends_at=None, directives=[],
            )

    monkeypatch.setattr(agent.identity, "load_or_create", lambda _p: identity)
    monkeypatch.setattr(rt, "_ensure_enrolled", lambda *a: False)
    monkeypatch.setattr(rt.agent.collector, "run_all", fake_collect)
    monkeypatch.setattr(agent.transport, "TransportClient", _Client)
    monkeypatch.setattr(rt.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(rt.time, "sleep", fake_sleep)
    monkeypatch.setattr(rt, "_checkin_sleep_s", lambda interval: float(interval))
    monkeypatch.setattr(rt, "_write_ranked_placeholder", lambda *a: None)
    monkeypatch.setattr(rt, "_warn_if_plain_http", lambda *a: None)
    monkeypatch.setattr(rt, "_cached_ranked_response", lambda *a: None)
    monkeypatch.setattr(rt, "_mark_enrolled", lambda *a: None)
    monkeypatch.setattr(rt, "_scrub_enrollment_token", lambda *a: None)
    monkeypatch.setattr(rt, "_run_directives", lambda *a: None)
    monkeypatch.setattr(rt, "_sync_desktop_copies", lambda *a: None)
    monkeypatch.setattr(rt.agent.identity, "save", lambda *a: None)

    with pytest.raises(SystemExit):
        rt._ranked_loop(cfg, manifest, ctx=None)

    # first iteration: 25 s of work, so the sleep must be ~35 s, not 60 s
    assert sleeps, "loop never slept"
    assert sleeps[0] == pytest.approx(35.0, abs=0.5), (
        f"expected ~35 s remaining sleep, got {sleeps[0]}")
