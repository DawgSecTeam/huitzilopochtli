"""Regression coverage for scoring, sessions, and request validation."""
from __future__ import annotations

import base64
import copy
import http.client
import json
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from agent.adversary import actions as adv_actions
from agent.checks.file_regex import FileRegexCheck
from agent.checks.registry_value import RegistryValueCheck
from agent.platform import pkg as pkg_mod
from authoring import readme_lint
from authoring.validate import validate_scenario_yaml
from common import adversary as adv_common
from common import matchers, rubric_codec, scenario_record
from common.crypto import ed25519
from common.schema import (
    Category,
    CheckSpec,
    CollectorStatus,
    Evidence,
    SlaParams,
    is_valid_requires_entry,
)
from debrief import cli as debrief_cli
from engine import checkin as checkin_mod
from engine import claims as claims_mod, sweeper
from engine import competition as comp_mod
from engine import server as server_mod
from engine import sla as sla_mod
from engine.store import Store as EngineStore


def _spec(cid: str, ctype: str, params: dict) -> CheckSpec:
    return CheckSpec(
        id=cid,
        type=ctype,
        category=Category.VULN,
        host_id="localhost",
        collect_params=params,
        display_title="Check",
        display_max_points=5,
    )


def test_ed25519_rejects_invalid_private_key_length():
    for bad in (b"", b"short", b"x" * 31, b"x" * 33, b"x" * 64):
        with pytest.raises(ValueError, match="32-byte seed"):
            ed25519.public_key_from_private(bad)
        with pytest.raises(ValueError, match="32-byte seed"):
            ed25519.sign(bad, b"msg")


def test_matchers_strict_bool_vs_int_and_range_validation():
    assert matchers.evaluate_matcher({"equals": 1, "field": "data"}, {"data": True})[0] is False
    assert matchers.evaluate_matcher({"equals": 1, "field": "data"}, {"data": 1})[0] is True
    assert matchers.evaluate_matcher({"data_equals": True}, {"data": 1})[0] is False
    assert matchers.evaluate_matcher({"data_in_range": [0, 5]}, {"data": True})[0] is False
    assert bool(matchers.validate_matcher({"data_in_range": [True, 5]}))
    assert bool(matchers.validate_matcher({"data_in_range": [10, 5]}))
    assert matchers.validate_matcher({"answer_equals": "ok"}) == []
    assert bool(matchers.validate_matcher({"answer_equals": 123}))


def test_normalize_answer_preserves_paths_and_flags_while_stripping_blanks():
    assert matchers.normalize_answer('"/etc/cron.d/.maint"') == "/etc/cron.d/.maint"
    assert matchers.normalize_answer(r"'C:\Temp\evil.ps1.'") == r"c:\temp\evil.ps1"
    assert matchers.normalize_answer("-rf") == "-rf"
    assert matchers.normalize_answer("____") == ""
    assert matchers.normalize_answer("FLAG{abc_123}.") == "flag{abc_123}"


def test_requires_validation_accepts_posix_and_windows_abs_paths_only():
    assert is_valid_requires_entry("/etc/ssh/sshd_config") is True
    assert is_valid_requires_entry(r"C:\Windows\System32\cmd.exe") is True
    assert is_valid_requires_entry(r"\\server\share\file.txt") is True
    assert is_valid_requires_entry("systemctl") is True
    assert is_valid_requires_entry("relative/path.conf") is False
    assert is_valid_requires_entry("C:relative.txt") is False
    assert is_valid_requires_entry("") is False


def test_adversary_artifact_path_rejects_colons_and_backslashes():
    assert adv_common.validate_adversary_event({
        "id": "e1", "at_s": 60, "action": "drop_inert_artifact",
        "params": {"path": "sub:ads"},
    }, index=0, seen_ids=set())
    assert adv_common.validate_adversary_event({
        "id": "e2", "at_s": 60, "action": "drop_inert_artifact",
        "params": {"path": r"sub\slash"},
    }, index=0, seen_ids=set())


def test_rubric_codec_gzip_header_is_deterministic():
    blob_a = rubric_codec.encode_rubric({"entries": []})
    time.sleep(0.01)
    blob_b = rubric_codec.encode_rubric({"entries": []})
    assert blob_a == blob_b


def test_compile_does_not_mutate_input_and_preserves_readme_lint_paraphrase():
    raw = {
        "scenario": {"name": "S", "version": 1, "mode": "honor", "hosts": ["localhost"]},
        "checks": [{
            "id": "c1", "type": "user_group", "category": "vuln",
            "display": "MODERATE: Unauthorized shadow operator account purged from roster",
            "max_points": 10, "collect": {},
            "expect": {"user_absent": True, "username": "shadowop", "points": 10},
        }],
        "ranked": {"engine_url": "http://127.0.0.1:8080"},
    }
    snap = copy.deepcopy(raw)
    eff = scenario_record.merge_effective(raw, "ranked")
    parts = scenario_record.build_scenario_parts(eff, source="<mem>")
    rubric = parts["rubric"]
    assert raw == snap
    assert eff["checks"][0]["display"].startswith("MODERATE:")
    assert rubric.entries[0].matcher.get("tag") == "user_absent"
    errors, _warnings = readme_lint.lint_readme(
        eff,
        "Ensure the unauthorized shadow operator account purged from roster.",
        mode="ranked",
    )
    assert any("paraphrases" in e or "shadowop" in e for e in errors)


def test_validate_rejects_hkcu_registry_hive():
    sc = {
        "scenario": {"name": "Win", "version": 1, "mode": "honor", "hosts": ["localhost"]},
        "checks": [{
            "id": "r1", "type": "registry_value", "category": "vuln",
            "display": "EASY: Reg check", "max_points": 5,
            "collect": {"hive": "HKCU", "key": r"Software\Test", "value": "X"},
            "expect": {"equals": 0, "field": "value", "points": 5},
        }],
    }
    errs = validate_scenario_yaml(sc, "s.yaml")
    assert any("HKCU" in e or "hive" in e for e in errs)


def test_wall_message_passes_text_mode_and_flush_resets_default_policies(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(adv_actions, "_IS_WINDOWS", False)
    monkeypatch.setattr(adv_actions.shutil, "which",
                        lambda name: f"/sbin/{name}" if name in ("wall", "iptables") else None)
    monkeypatch.setattr(adv_actions.subprocess, "run", fake_run)

    adv_actions.ACTIONS["wall_message"]({"message": "Time up"}, None)
    assert calls, "wall must be invoked"
    wall_kwargs = calls[0][1]
    assert wall_kwargs.get("text") is True
    assert isinstance(wall_kwargs.get("input"), str)

    calls.clear()
    adv_actions.ACTIONS["flush_firewall"]({"family": "ipv4"}, None)
    ipt_cmds = [argv for argv, _ in calls]
    assert ["iptables", "-P", "INPUT", "ACCEPT"] in ipt_cmds
    assert ["iptables", "-F"] in ipt_cmds


def test_kill_service_refuses_scoring_agent_unit(monkeypatch, capsys):
    called = []
    monkeypatch.setattr(adv_actions.subprocess, "run", lambda *a, **kw: called.append(a))
    adv_actions.ACTIONS["kill_service"]({"service": "huitzilopochtli-agent"}, None)
    assert called == []
    assert "protected" in capsys.readouterr().err


def test_dpkg_rc_config_files_only_counts_as_uninstalled(monkeypatch):
    def fake_run(cmd, **kw):
        return SimpleNamespace(
            returncode=0,
            stdout="Status: deinstall ok config-files\nVersion: 1.2.3\n",
            stderr="",
        )

    monkeypatch.setattr(pkg_mod.subprocess, "run", fake_run)
    present, version = pkg_mod._dpkg_check("telnetd")
    assert present is False
    assert version is None


def test_registry_value_permission_error_fails_closed(monkeypatch):
    fake_winreg = SimpleNamespace(
        HKEY_LOCAL_MACHINE=1,
        KEY_READ=0x20019,
        KEY_WOW64_64KEY=0x0100,
        KEY_WOW64_32KEY=0x0200,
        OpenKey=lambda *a, **kw: (_ for _ in ()).throw(PermissionError("Access denied")),
    )
    monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
    spec = _spec("reg1", "registry_value",
                 {"hive": "HKLM", "key": r"SAM\SAM", "value": "F"})
    ev = RegistryValueCheck().collect(spec, None)
    assert ev.status == CollectorStatus.ERROR
    assert "Access denied" in ev.reason


def test_user_group_merges_primary_gid_from_passwd(tmp_path):
    passwd = tmp_path / "passwd"
    group = tmp_path / "group"
    passwd.write_text("root:x:0:0:root:/root:/bin/bash\nrogue:x:1005:27::/home/rogue:/bin/sh\n")
    group.write_text("root:x:0:\nsudo:x:27:admin\n")
    from agent.checks import user_group as ug_mod
    groups = ug_mod._parse_group(str(group), passwd_path=str(passwd))
    assert "rogue" in groups["sudo"]
    assert "admin" in groups["sudo"]


def test_file_regex_allow_missing_returns_ok_absent(tmp_path):
    spec = _spec("fr1", "file_regex", {
        "path": str(tmp_path / "missing.conf"),
        "extract": r"PermitRootLogin\s+(yes)",
        "allow_missing": True,
    })
    ev = FileRegexCheck().collect(spec, None)
    assert ev.status == CollectorStatus.OK
    assert ev.raw == {"matched": None, "present": False}


def test_csv_formula_neutralization_handles_pipe_whitespace_and_newlines():
    assert server_mod._csv_cell("=1+1").startswith("'")
    assert server_mod._csv_cell("|calc").startswith("'")
    assert server_mod._csv_cell("  =cmd()").startswith("'")
    assert "\n" not in server_mod._csv_cell("line1\r\nline2\tcol")


def test_signed_player_cookies_and_claim_status_auth_and_audit_route(tmp_path):
    db_path = str(tmp_path / "engine.db")
    store = EngineStore(db_path)
    secret = server_mod._resolve_server_secret(store)

    class _TestHandler(server_mod.Handler):
        pass

    _TestHandler.store = store
    _TestHandler.server_secret = secret
    _TestHandler.admin_token = "adm-tok"
    _TestHandler.flash_store = server_mod._Flash()
    _TestHandler.rate_limiter = server_mod._RateLimiter(600, 100)
    _TestHandler.next_checkin_s = 60

    srv = server_mod._EngineHTTPServer(("127.0.0.1", 0), _TestHandler, max_conns=16)
    store.save_scenario("S", 1, json.dumps({"entries": []}), "[]")
    comp = store.create_competition(
        slug="sec-comp", name="Sec Comp", scenario_name="S",
        scenario_version=1, duration_s=3600, max_players=4,
        status="live", join_open=True)
    player = store.create_player(
        comp.id, "Ada", comp_mod.normalize_name("Ada"),
        "hash-ada", time.time() + 900, join_code_plain="ABCD")

    session_id = "session-ada"
    store.create_player_session(claims_mod.hash_player_session(session_id),
                                player.player_id, None, time.time() + 900)
    signed = claims_mod.sign_player_cookie(secret, session_id)
    assert claims_mod.verify_player_cookie(secret, signed) == session_id
    assert claims_mod.verify_player_cookie(secret, player.player_id) is None
    assert claims_mod.verify_player_cookie(secret, f"{player.player_id}.deadbeef") is None

    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        # 1. Unsigned / forged cookie is ignored on player routes.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/c/sec-comp/join/success",
                     headers={"Cookie": f"huitz_player={player.player_id}"})
        r = conn.getresponse()
        r.read()
        assert r.status in (303, 404)
        conn.close()

        # 2. Unauthenticated /api/public/join/<id>/status is 403; signed cookie is 200.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", f"/api/public/join/{player.player_id}/status")
        r = conn.getresponse()
        r.read()
        assert r.status == 403
        conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", f"/api/public/join/{player.player_id}/status",
                     headers={"Cookie": f"huitz_player={signed}"})
        r = conn.getresponse()
        body = json.loads(r.read().decode())
        assert r.status == 200 and body["name"] == "Ada"
        conn.close()

        # 3. GET /admin/audit returns a single clean HTTP 200 response on a keep-alive socket.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/admin/audit",
                     headers={"X-HUITZILOPOCHTLI-Admin-Token": "adm-tok"})
        r1 = conn.getresponse()
        html = r1.read().decode("utf-8", "replace")
        assert r1.status == 200 and "Audit" in html
        conn.request("GET", "/health")
        r2 = conn.getresponse()
        r2.read()
        assert r2.status == 200
        conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_sla_credits_up_interval_before_adversary_force_down(tmp_path):
    store = EngineStore(str(tmp_path / "sla.db"))
    store.save_scenario("S", 1, json.dumps({"entries": []}), "[]")
    store.create_box("box1", base64.b64encode(b"k" * 32).decode(), "S", 1)
    # interval_s=30, points_per_interval=5.
    # t=1000: UP initializes state=UP, last_credited_at=1000.
    # Adversary fires at t=1065 (2 full 30s intervals = 10 pts earned before outage),
    # check-in arrives at t=1100.
    params = SlaParams(interval_s=30, points_per_interval=5,
                       hysteresis_fail_n=2, hysteresis_ok_n=1,
                       max_intervals_per_checkin=10)
    rec0 = sla_mod.update_sla(store, "box1", "svc1", params,
                              is_up=True, received_at=1000.0)
    assert rec0.state == "UP" and rec0.accrued_points == 0

    rec1 = sla_mod.update_sla(store, "box1", "svc1", params,
                              is_up=True, received_at=1100.0,
                              force_down=True, force_down_at=1065.0)
    assert rec1.state == "DOWN"
    assert rec1.accrued_points == 10
    assert rec1.last_credited_at == pytest.approx(1100.0)


def test_multibox_versions_in_use_and_close_join_second_box_bind(tmp_path):
    store = EngineStore(str(tmp_path / "mbx.db"))
    for name in ("BoxA", "BoxB"):
        store.save_scenario(name, 1, json.dumps({"entries": []}), "[]")
    comp = store.create_competition(
        slug="mbx", name="Multi", scenario_name="BoxA", scenario_version=1,
        duration_s=3600, max_players=4, status="live", join_open=True,
        scenarios=[("BoxA", 1), ("BoxB", 1)],
    )
    assert ("BoxA", 1) in store.versions_in_use()
    assert ("BoxB", 1) in store.versions_in_use()

    player = store.create_player(
        comp.id, "Team1", comp_mod.normalize_name("Team1"),
        "hash-t1", time.time() + 3600, join_code_plain="CODE")
    st1, _, _ = store.bind_player_box_atomic(
        "hash-t1", "box-a", "pk-a", "BoxA", 1, now=time.time())
    assert st1 == "ok"
    # Admin closes new seat registration; seated Team1 must STILL be able to bind BoxB!
    store.update_competition(comp.id, join_open=0)
    st2, _, _ = store.bind_player_box_atomic(
        "hash-t1", "box-b", "pk-b", "BoxB", 1, now=time.time() + 5)
    assert st2 == "ok"


def test_auto_end_triggers_without_portal_when_seat_clock_expires(tmp_path):
    store = EngineStore(str(tmp_path / "autoend.db"))
    store.save_scenario("S", 1, json.dumps({"entries": []}), "[]")
    comp = store.create_competition(
        slug="ae", name="AutoEnd", scenario_name="S", scenario_version=1,
        duration_s=600, max_players=4, status="live", join_open=True, auto_end=True)
    store.create_player(
        comp.id, "Solo", comp_mod.normalize_name("Solo"),
        "hash-solo", 9999.0, join_code_plain="SOLO")
    st, _, _ = store.bind_player_box_atomic(
        "hash-solo", "b1", "pk1", "S", 1, duration_s=600, now=1005.0)
    assert st == "ok"
    store.update_competition(comp.id, join_open=0)

    secret = b"s" * 32
    # Portal is None (no HUITZILOPOCHTLI_WORKSHOP_URL), and player never sent a
    # post-deadline check-in so status is still 'running' after ends_at=1605.
    sweeper.sweep(store, secret, now=1500.0)
    assert store.get_competition(comp.id).status == "live"
    sweeper.sweep(store, secret, now=3600.0)
    assert store.get_competition(comp.id).status == "ended"


def test_overtime_extension_mints_fresh_run_over_wall_directive(tmp_path):
    store = EngineStore(str(tmp_path / "ot.db"))
    store.save_scenario("S", 1, json.dumps({"entries": []}), "[]")
    store.create_box("b-ot", "pk-ot", "S", 1)

    p_expired = SimpleNamespace(player_id="p1", ends_at=2000.0, extended_s=0,
                                finished_at=2000.0)
    d1 = checkin_mod._run_over_wall_directive(store, "b-ot", p_expired, now=2005.0)
    assert d1 is not None and d1.event_id == "run-over-p1"
    store.log_adversary_event("b-ot", d1.event_id, d1.action, 2005.0, d1.params)
    # Second check-in during same expiry is idempotent.
    assert checkin_mod._run_over_wall_directive(store, "b-ot", p_expired, now=2010.0) is None

    # Admin extends +600s -> ends_at moves to 2600.0; when extended overtime
    # expires, a fresh epoch-suffixed wall directive fires!
    p_extended = SimpleNamespace(player_id="p1", ends_at=2600.0, extended_s=600,
                                 finished_at=2600.0)
    d2 = checkin_mod._run_over_wall_directive(store, "b-ot", p_extended, now=2605.0)
    assert d2 is not None and d2.event_id == "run-over-p1-2600"


def test_debrief_slug_sanitizes_path_traversal():
    slug = debrief_cli._slug({"team": {"display_name": "../../etc/passwd"}})
    assert ".." not in slug
    assert "/" not in slug
    assert debrief_cli._slug({"team": {"display_name": "..."}}) == "run"



def test_multibox_reclaim_fetches_fresh_slot_url(tmp_path, monkeypatch):
    store = EngineStore(str(tmp_path / "reclaim.db"))
    pool_spec = json.dumps({
        "template_vm_id": 101,
        "template_vm_access_method": "rdp",
        "template_vm_username": "u",
        "template_vm_password": "p",
    })
    store.save_scenario("box-a", 1, json.dumps({"entries": []}), "[]", pool_json=pool_spec)
    store.save_scenario("box-b", 1, json.dumps({"entries": []}), "[]", pool_json=pool_spec)
    comp = store.create_competition(
        "mb-reclaim", "MB Reclaim", "box-a", 1, 10, 3600,
        status="live", join_open=True, scenarios=[("box-a", 1), ("box-b", 1)],
    )
    store.pin_competition_pool(comp.id, "box-b", "POOL-B", "huitz-ranked-mb-reclaim-box-b")
    secret = b"s" * 32
    player, _code, err = comp_mod.create_player_with_code(store, comp, "Alpha", secret)
    assert err is None
    slot_b = store.get_run_slot(player.player_id, "box-b")
    store.set_slot_claim(slot_b.slot_id, "https://portal/old-dead-url", uid="uid-old")
    stale_slot = store.get_run_slot(player.player_id, "box-b")

    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_URL", "https://portal.test")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_SECRET", "sec")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    released = []
    monkeypatch.setattr(claims_mod.workshop, "release_vm", lambda base, uid: released.append(uid))
    monkeypatch.setattr(claims_mod.workshop, "pool_snapshot", lambda *a, **kw: {"available": 2, "total": 2})
    monkeypatch.setattr(
        claims_mod.workshop, "claim_vm",
        lambda *a, **kw: {"open_url": "https://portal/new-fresh-url", "uid": "uid-new"},
    )
    monkeypatch.setattr(claims_mod, "autowarm_thread_entry", lambda *a, **kw: None)

    out = claims_mod.reclaim(store, comp, player, slot=stale_slot)
    assert out["ok"] is True
    assert out["url"] == "https://portal/new-fresh-url"
    assert released == ["uid-old"]
    assert store.get_run_slot(player.player_id, "box-b").claim_url == "https://portal/new-fresh-url"


def test_create_competition_rejects_empty_scenarios_list(tmp_path):
    store = EngineStore(str(tmp_path / "empty.db"))
    store.save_scenario("box-a", 1, json.dumps({"entries": []}), "[]")
    with pytest.raises(ValueError, match="At least one scenario"):
        comp_mod.create_competition(
            store, slug="empty-lineup", name="Empty",
            scenario_name="box-a", scenario_version=1,
            max_players=4, duration_s=3600, scenarios=[],
        )


def test_release_and_remove_multibox_state_consistency(tmp_path):
    store = EngineStore(str(tmp_path / "rel.db"))
    store.save_scenario("box-a", 1, json.dumps({"entries": []}), "[]")
    store.save_scenario("box-b", 1, json.dumps({"entries": []}), "[]")
    comp = store.create_competition(
        "mb-rel", "MB Rel", "box-a", 1, 10, 3600,
        status="live", join_open=True, scenarios=[("box-a", 1), ("box-b", 1)],
    )
    secret = b"k" * 32
    player, code, err = comp_mod.create_player_with_code(store, comp, "Beta", secret)
    assert err is None
    code_hash = comp_mod.hash_join_code(secret, code)
    # Bind only box-b (secondary), leave box-a claimed-but-unbound.
    slot_a = store.get_run_slot(player.player_id, "box-a")
    store.set_slot_claim(slot_a.slot_id, "https://portal/a", uid="uid-a")
    status, player, _ = store.bind_player_box_atomic(code_hash, "b-2", "pk2", "box-b", 1, now=1000.0)
    assert status == "ok"
    # Release all boxes for the seat: both box-a (unbound claim) and box-b (bound) clear,
    # and players.box_released_at is set.
    store.release_player_box(player.player_id, now=2000.0)
    assert store.get_run_slot(player.player_id, "box-a").claim_uid is None
    assert store.get_run_slot(player.player_id, "box-b").box_released_at == 2000.0
    assert store.get_player(player.player_id).box_released_at == 2000.0

    # Remove player unbinds all player_boxes and marks run_slots removed.
    store.remove_player(player.player_id)
    assert all(s.status == "removed" for s in store.list_run_slots(player.player_id))


def test_leaderboard_payload_include_hidden_for_csv_export(tmp_path):
    store = EngineStore(str(tmp_path / "hid.db"))
    store.save_scenario("box-a", 1, json.dumps({"entries": []}), "[]")
    comp = store.create_competition(
        "hid-comp", "Hidden", "box-a", 1, 10, 3600, status="live", join_open=True,
    )
    store.set_leaderboard_hidden(comp.id, True)
    comp = store.get_competition(comp.id)
    secret = b"h" * 32
    player, code, _ = comp_mod.create_player_with_code(store, comp, "Gamma", secret)
    store.bind_player_box_atomic(
        comp_mod.hash_join_code(secret, code), "b-hid", "pk-h", "box-a", 1, now=1000.0,
    )
    store.upsert_score("b-hid", "box-a", 42)
    assert comp_mod.leaderboard_payload(store, comp)["leaderboard"] == []
    full = comp_mod.leaderboard_payload(store, comp, include_hidden=True)["leaderboard"]
    assert len(full) == 1 and full[0]["total"] == 42


def test_boxes_panels_includes_windows_join_note(tmp_path):
    from engine import web
    store = EngineStore(str(tmp_path / "win.db"))
    store.save_scenario("box-a", 1, json.dumps({"entries": []}), "[]")
    store.save_scenario("box-b", 1, json.dumps({"entries": []}), "[]")
    comp = store.create_competition(
        "mb-win", "MB Win", "box-a", 1, 10, 3600,
        status="live", join_open=True, scenarios=[("box-a", 1), ("box-b", 1)],
    )
    secret = b"w" * 32
    player, _code, _ = comp_mod.create_player_with_code(store, comp, "Delta", secret)
    boxes = comp_mod.seat_boxes_view(store, comp, player)
    html = web.player_boxes_panel(comp, player, "csrf-tok", boxes)
    assert web.JOIN_ICON_NAME in html
