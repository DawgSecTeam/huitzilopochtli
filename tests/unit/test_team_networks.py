"""Unit & integration tests for dynamic per-team Proxmox networks."""
import json
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlencode

import pytest

from engine import (admin_operations, auth, claims, competition, pools,
                    proxmox_networks, scenario as scenario_mod, server,
                    sweeper, team_networks, workshop)
from engine.store import Store


def _seed_scenario(store: Store, name: str = "Demo Box", version: int = 1,
                   template_vm_id: int = 500):
    rubric = {
        "schema_version": 1,
        "scenario_name": name,
        "scenario_version": version,
        "entries": [{
            "check_id": "chk-001",
            "category": "vuln",
            "matcher": {"tag": "equals", "value": "ok"},
            "points": 10,
            "sla": None,
            "display_title": "Hardened",
        }],
    }
    pool = {
        "template_vm_id": template_vm_id,
        "template_vm_access_method": "ssh",
        "template_vm_username": "admin",
        "template_vm_password": "secret",
        "vm_count": 2,
    }
    scenario_mod.save_scenario_record(store, rubric, {"events": []}, [], pool)


@pytest.fixture(autouse=True)
def _clean_network_env(monkeypatch):
    for key in (
        "HUITZILOPOCHTLI_WORKSHOP_URL",
        "HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD",
        "HUITZILOPOCHTLI_WORKSHOP_SECRET",
        "HUITZILOPOCHTLI_PROXMOX_URL",
        "HUITZILOPOCHTLI_PROXMOX_USER",
        "HUITZILOPOCHTLI_PROXMOX_TOKEN_NAME",
        "HUITZILOPOCHTLI_PROXMOX_TOKEN_SECRET",
        "HUITZILOPOCHTLI_PROXMOX_NODE",
        "HUITZILOPOCHTLI_PROXMOX_SDN_ZONE",
        "HUITZILOPOCHTLI_TEAM_NETWORK_NIC",
        "HUITZILOPOCHTLI_PROXMOX_SDN_SUBNET_CIDR",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HUITZILOPOCHTLI_AUTOWARM", "0")
    team_networks.reset_cache()
    yield
    team_networks.reset_cache()


def _configure_proxmox_env(monkeypatch, **extra):
    vals = {
        "HUITZILOPOCHTLI_WORKSHOP_URL": "http://portal.test",
        "HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD": "pw",
        "HUITZILOPOCHTLI_WORKSHOP_SECRET": "s3cret",
        "HUITZILOPOCHTLI_PROXMOX_URL": "https://pve.test:8006",
        "HUITZILOPOCHTLI_PROXMOX_USER": "huitz@pve",
        "HUITZILOPOCHTLI_PROXMOX_TOKEN_NAME": "engine",
        "HUITZILOPOCHTLI_PROXMOX_TOKEN_SECRET": "secret-token-xyz",
        "HUITZILOPOCHTLI_PROXMOX_NODE": "pve1",
        "HUITZILOPOCHTLI_PROXMOX_SDN_ZONE": "teams",
    }
    vals.update(extra)
    for k, v in vals.items():
        monkeypatch.setenv(k, v)


def _mock_proxmox_backend(monkeypatch, *, zone_type="simple"):
    state = {
        "vnets": {},
        "vm_nics": {},
        "apply_count": 0,
        "deleted": [],
    }

    monkeypatch.setattr(
        workshop, "portal_capabilities",
        lambda *a, **k: {"team_networks": False},
    )
    monkeypatch.setattr(
        proxmox_networks, "check_proxmox_access",
        lambda *a, **k: {
            "backend": "proxmox",
            "proxmox_configured": True,
            "ready": True,
            "status": "ready",
            "zone": "teams",
            "zone_type": zone_type,
            "nic": proxmox_networks.configured_nic(),
            "token_id": "huitz@pve!engine",
            "permissions": {p: True for p in proxmox_networks.ALL_REQUIRED_PRIVS},
            "missing_permissions": [],
            "error": None,
            "checked_at": time.time(),
        },
    )

    class FakeApi:
        def __init__(self, cfg, timeout_s=15.0):
            self.cfg = cfg

        def list_sdn_vnets(self):
            return list(state["vnets"].values())

    monkeypatch.setattr(proxmox_networks, "ProxmoxApiClient", FakeApi)

    def fake_create(cfg, *, comp_id, player_id, vnet_id, zone_type=None,
                    tag=None, subnet=None, gateway=None, client=None):
        state["vnets"][vnet_id] = {
            "vnet": vnet_id,
            "zone": cfg.sdn_zone,
            "alias": proxmox_networks.vnet_alias(comp_id, player_id),
            "tag": tag,
            "subnet": subnet,
        }
        state["apply_count"] += 1
        return {"network_id": vnet_id, "zone": cfg.sdn_zone,
                "tag": tag, "subnet": subnet, "nic": cfg.nic}

    def fake_attach(cfg, vmid, vnet_id, *, nic=None, node=None, client=None):
        target_nic = nic or cfg.nic
        state["vm_nics"][(int(vmid), target_nic)] = vnet_id
        return {"vmid": int(vmid), "nic": target_nic, "bridge": vnet_id, "changed": True}

    def fake_delete(cfg, targets, *, client=None):
        deleted = []
        for nid, _cid, _pid in targets:
            state["vnets"].pop(nid, None)
            deleted.append(nid)
            state["deleted"].append(nid)
        if deleted:
            state["apply_count"] += 1
        return {"deleted": deleted, "errors": {}}

    monkeypatch.setattr(proxmox_networks, "create_team_vnet", fake_create)
    monkeypatch.setattr(proxmox_networks, "attach_vm_to_vnet", fake_attach)
    monkeypatch.setattr(proxmox_networks, "delete_team_vnets", fake_delete)
    return state


def test_portal_backend_preferred_when_supported(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_URL", "http://portal.test")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_SECRET", "s3cret")

    store = Store(":memory:")
    _seed_scenario(store, "Box A", 1)
    comp = competition.create_competition(
        store, slug="portal-net", name="Portal Net",
        scenario_name="Box A", scenario_version=1,
        max_players=8, duration_s=3600,
        separate_team_networks=True,
    )
    store.start_competition(comp.id)
    store.pin_competition_pool(comp.id, "Box A", "P1", "huitz-ranked-p1")
    comp = store.get_competition(comp.id)
    p, _code, err = competition.create_player_with_code(store, comp, "Alpha", b"sec")
    assert err is None

    portal_calls = {"created": [], "claimed": [], "deleted": []}
    monkeypatch.setattr(
        workshop, "portal_capabilities",
        lambda *a, **k: {"team_networks": True},
    )
    monkeypatch.setattr(
        workshop, "pool_snapshot",
        lambda *a, **k: {"code": "P1", "name": "huitz-ranked-p1",
                         "config": {"template_vm_id": 500, "private": True, "dispenser": True}},
    )

    def fake_create_net(base, pw, *, competition_id, player_id, team_name, network_id=None, **kw):
        nid = "pnet0001"
        portal_calls["created"].append((competition_id, player_id, team_name))
        return {"network_id": nid, "zone": "portal-zone"}

    def fake_claim(base, pool_code, **kw):
        portal_calls["claimed"].append(kw)
        return {"open_url": "http://portal.test/r/u1", "uid": "u1", "expires_at": time.time() + 3600}

    def fake_del_net(base, pw, nid, **kw):
        portal_calls["deleted"].append(nid)

    monkeypatch.setattr(workshop, "create_team_network", fake_create_net)
    monkeypatch.setattr(workshop, "claim_vm", fake_claim)
    monkeypatch.setattr(workshop, "delete_team_network", fake_del_net)
    monkeypatch.setattr(workshop, "release_vm", lambda *a, **k: {})
    monkeypatch.setattr(workshop, "list_pools", lambda *a, **k: [])
    monkeypatch.setattr(workshop, "list_vms", lambda *a, **k: [])
    monkeypatch.setattr(workshop, "provision_is_running", lambda *a, **k: False)

    status = team_networks.access_status(force_refresh=True)
    assert status["backend"] == "portal" and status["ready"] is True

    out = claims.start(store, comp, p)
    assert out["ok"] is True
    assert portal_calls["claimed"][0]["network"] == "pnet0001"
    slot = store.get_run_slot(p.player_id, "Box A")
    assert slot.network_attached_at is not None

    store.end_competition(comp.id)
    res = pools.cleanup_pool(store, store.get_competition(comp.id))
    assert not res["destroy_pending"]
    assert portal_calls["deleted"] == ["pnet0001"]
    assert not store.has_pool_cleanup(comp.id)


def test_proxmox_fallback_multibox_shared_team_vnet_and_batched_teardown(monkeypatch):
    _configure_proxmox_env(monkeypatch)
    pve = _mock_proxmox_backend(monkeypatch, zone_type="vlan")

    store = Store(":memory:")
    _seed_scenario(store, "Web Box", 1, template_vm_id=501)
    _seed_scenario(store, "DB Box", 1, template_vm_id=502)
    comp = competition.create_competition(
        store, slug="multi-net", name="Multi Net",
        scenario_name="Web Box", scenario_version=1,
        max_players=8, duration_s=3600,
        separate_team_networks=True,
        scenarios=[("Web Box", 1), ("DB Box", 1)],
    )
    store.start_competition(comp.id)
    store.pin_competition_pool(comp.id, "Web Box", "PW", "huitz-ranked-pw")
    store.pin_competition_pool(comp.id, "DB Box", "PD", "huitz-ranked-pd")
    comp = store.get_competition(comp.id)

    t1, _, _ = competition.create_player_with_code(store, comp, "Team Red", b"sec")
    t2, _, _ = competition.create_player_with_code(store, comp, "Team Blue", b"sec")

    monkeypatch.setattr(
        workshop, "pool_snapshot",
        lambda base, pw, code, **k: {
            "PW": {"code": "PW", "name": "huitz-ranked-pw", "config": {"template_vm_id": 501, "private": True, "dispenser": True}},
            "PD": {"code": "PD", "name": "huitz-ranked-pd", "config": {"template_vm_id": 502, "private": True, "dispenser": True}},
        }.get(code),
    )
    next_vm = {"id": 700}

    def fake_claim(base, pool_code, **kw):
        assert "network" not in kw
        next_vm["id"] += 1
        vid = next_vm["id"]
        return {"open_url": f"http://portal.test/r/u{vid}", "uid": f"u{vid}",
                "vmid": vid, "expires_at": time.time() + 3600}

    monkeypatch.setattr(workshop, "claim_vm", fake_claim)
    monkeypatch.setattr(workshop, "release_vm", lambda *a, **k: {})
    monkeypatch.setattr(workshop, "list_pools", lambda *a, **k: [])
    monkeypatch.setattr(workshop, "list_vms", lambda *a, **k: [])
    monkeypatch.setattr(workshop, "provision_is_running", lambda *a, **k: False)

    # Both teams claim both boxes in the multi-box lineup.
    res1 = claims.start_seat(store, comp, t1)
    res2 = claims.start_seat(store, comp, t2)
    assert all(r["ok"] for r in res1 + res2)

    net1 = store.get_team_network(comp.id, t1.player_id)
    net2 = store.get_team_network(comp.id, t2.player_id)
    assert net1 is not None and net2 is not None
    assert net1.network_id != net2.network_id
    assert net1.tag != net2.tag  # VLAN zone allocates distinct tags

    # Both boxes of Team Red share net1; both boxes of Team Blue share net2.
    t1_slots = store.list_run_slots(t1.player_id)
    t2_slots = store.list_run_slots(t2.player_id)
    assert len(t1_slots) == 2 and all(s.network_attached_at is not None for s in t1_slots)
    assert {pve["vm_nics"][(s.claim_vmid, "net1")] for s in t1_slots} == {net1.network_id}
    assert {pve["vm_nics"][(s.claim_vmid, "net1")] for s in t2_slots} == {net2.network_id}

    # End competition: teardown deletes BOTH team VNets in a single batched SDN apply.
    applies_before = pve["apply_count"]
    store.end_competition(comp.id)
    clean = pools.cleanup_pool(store, store.get_competition(comp.id))
    assert not clean["destroy_pending"]
    assert clean["networks_deleted"] == 2
    assert pve["apply_count"] == applies_before + 1
    assert set(pve["deleted"]) == {net1.network_id, net2.network_id}
    assert not store.has_pool_cleanup(comp.id)
    assert store.delete_competition(comp.id) is True


def test_sweeper_retries_transient_attach_and_ambiguous_vmid_is_refused(monkeypatch):
    _configure_proxmox_env(monkeypatch)
    pve = _mock_proxmox_backend(monkeypatch)

    store = Store(":memory:")
    _seed_scenario(store, "Box A", 1)
    comp = competition.create_competition(
        store, slug="retry-net", name="Retry Net",
        scenario_name="Box A", scenario_version=1,
        max_players=8, duration_s=3600,
        separate_team_networks=True,
    )
    store.start_competition(comp.id)
    store.pin_competition_pool(comp.id, "Box A", "P1", "huitz-ranked-p1")
    comp = store.get_competition(comp.id)
    p, _, _ = competition.create_player_with_code(store, comp, "Gamma", b"sec")

    monkeypatch.setattr(
        workshop, "pool_snapshot",
        lambda *a, **k: {"code": "P1", "name": "huitz-ranked-p1",
                         "config": {"template_vm_id": 500, "private": True, "dispenser": True}},
    )
    # Claim omits vmid; initial list_vms has TWO ambiguous claimed VMs with no uid match.
    monkeypatch.setattr(
        workshop, "claim_vm",
        lambda *a, **k: {"open_url": "http://portal.test/r/u-gamma", "uid": "u-gamma",
                         "expires_at": time.time() + 3600},
    )
    vms_state = {"rows": [
        {"vmid": 801, "pool": "P1", "student_id": "huitz-ranked-p1-1", "claimed": True},
        {"vmid": 802, "pool": "P1", "student_id": "huitz-ranked-p1-2", "claimed": True},
    ]}
    monkeypatch.setattr(workshop, "list_vms", lambda *a, **k: list(vms_state["rows"]))
    monkeypatch.setattr(workshop, "push_prebind", lambda *a, **k: {})

    out = claims.start(store, comp, p)
    assert out["ok"] is True
    slot = store.get_run_slot(p.player_id, "Box A")
    assert slot.network_attached_at is None
    assert "VMID" in (slot.network_error or "")
    assert pve["vm_nics"] == {}  # Did NOT guess between 801 and 802!

    # Once portal reports uid match, the sweeper attaches the exact VM automatically.
    vms_state["rows"][1]["uid"] = "u-gamma"
    sweeper.sweep(store, b"sec")
    slot = store.get_run_slot(p.player_id, "Box A")
    assert slot.claim_vmid == 802
    assert slot.network_attached_at is not None
    assert slot.network_error is None
    assert (802, "net1") in pve["vm_nics"]


def test_admin_dashboard_access_indicator_and_deploy_gate(monkeypatch):
    _configure_proxmox_env(monkeypatch)
    store = Store(":memory:")
    _seed_scenario(store, "Box A", 1)

    # Start with a Proxmox token that lacks SDN.Allocate and VM.Config.Network.
    access_state = {
        "backend": "proxmox",
        "portal_supported": False,
        "proxmox_configured": True,
        "ready": False,
        "status": "missing_permissions",
        "zone": "teams",
        "zone_type": None,
        "nic": "net1",
        "token_id": "huitz@pve!engine",
        "permissions": {
            "SDN.Audit": True, "SDN.Allocate": False, "SDN.Use": True,
            "VM.Audit": True, "VM.Config.Network": False,
        },
        "missing_permissions": ["SDN.Allocate", "VM.Config.Network"],
        "error": "Proxmox API key huitz@pve!engine lacks required privileges: SDN.Allocate, VM.Config.Network",
        "checked_at": time.time(),
    }
    monkeypatch.setattr(team_networks, "access_status", lambda **kw: dict(access_state))
    monkeypatch.setattr(scenario_mod, "sync_box_scenarios", lambda _s: [])
    monkeypatch.setattr(scenario_mod, "current_box_scenario", lambda _n: None)
    monkeypatch.setenv("HUITZILOPOCHTLI_ADMIN_USER", "admin")
    monkeypatch.setenv("HUITZILOPOCHTLI_ADMIN_PASSWORD", "pw")

    class _TestHandler(server.Handler):
        pass

    _TestHandler.store = store
    _TestHandler.server_secret = b"sec"
    _TestHandler.admin_token = "tok"
    _TestHandler.flash_store = server._Flash()
    _TestHandler.rate_limiter = server._RateLimiter(600, 100)

    srv = server._EngineHTTPServer(("127.0.0.1", 0), _TestHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        tok, csrf = auth.new_session(store, "admin")
        cookie = f"{auth.COOKIE_NAME}={tok}"

        # 1) Admin dashboard clearly reports missing Proxmox key permissions.
        req = urllib.request.Request(f"{base}/admin", headers={"Cookie": cookie})
        html = urllib.request.urlopen(req).read().decode("utf-8")
        assert "huitz@pve!engine" in html
        assert "SDN.Allocate" in html
        assert "VM.Config.Network" in html
        assert "secret-token-xyz" not in html

        # 2) JSON API /admin/api/proxmox/access returns redacted permission breakdown.
        req = urllib.request.Request(
            f"{base}/admin/api/proxmox/access",
            headers={"X-HUITZILOPOCHTLI-Admin-Token": "tok"},
        )
        data = json.loads(urllib.request.urlopen(req).read().decode("utf-8"))
        assert data["ready"] is False
        assert data["missing_permissions"] == ["SDN.Allocate", "VM.Config.Network"]
        assert "secret-token-xyz" not in json.dumps(data)

        # 3) Deploy with separate_team_networks=True is refused (409) when key lacks access.
        deploy_body = json.dumps({
            "slug": "gated-comp",
            "name": "Gated Comp",
            "scenarios": [{"name": "Box A", "version": 1}],
            "warm_count": 1,
            "separate_team_networks": True,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{base}/admin/api/operations/deploy",
            data=deploy_body,
            method="POST",
            headers={
                "X-HUITZILOPOCHTLI-Admin-Token": "tok",
                "Content-Type": "application/json",
            },
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req)
        assert exc.value.code == 409
        err_payload = json.loads(exc.value.read().decode("utf-8"))
        assert "SDN.Allocate" in err_payload["error"]

        # 4) Create draft with separate_team_networks=True, toggle on draft, verify start blocked until access ready.
        draft_body = json.dumps({
            "slug": "net-draft",
            "name": "Net Draft",
            "scenario_name": "Box A",
            "scenario_version": 1,
            "separate_team_networks": True,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{base}/admin/api/competitions",
            data=draft_body,
            method="POST",
            headers={
                "X-HUITZILOPOCHTLI-Admin-Token": "tok",
                "Content-Type": "application/json",
            },
        )
        created = json.loads(urllib.request.urlopen(req).read().decode("utf-8"))
        cid = created["id"]
        assert store.get_competition(cid).separate_team_networks is True

        # Start blocked while missing permissions.
        req = urllib.request.Request(
            f"{base}/admin/api/competitions/{cid}/start",
            data=b"{}",
            method="POST",
            headers={
                "X-HUITZILOPOCHTLI-Admin-Token": "tok",
                "Content-Type": "application/json",
            },
        )
        with pytest.raises(urllib.error.HTTPError) as exc2:
            urllib.request.urlopen(req)
        assert exc2.value.code == 409

        # Once Proxmox key has access, dashboard flips to Ready and start succeeds.
        access_state.update({
            "ready": True, "status": "ready", "zone_type": "simple",
            "missing_permissions": [], "error": None,
            "permissions": {p: True for p in proxmox_networks.ALL_REQUIRED_PRIVS},
        })
        req = urllib.request.Request(f"{base}/admin", headers={"Cookie": cookie})
        html_ok = urllib.request.urlopen(req).read().decode("utf-8")
        assert "Ready via Proxmox API" in html_ok

        req = urllib.request.Request(
            f"{base}/admin/api/competitions/{cid}/start",
            data=b"{}",
            method="POST",
            headers={
                "X-HUITZILOPOCHTLI-Admin-Token": "tok",
                "Content-Type": "application/json",
            },
        )
        started = json.loads(urllib.request.urlopen(req).read().decode("utf-8"))
        assert started["ok"] is True

        # Toggle after start is refused with 409.
        req = urllib.request.Request(
            f"{base}/admin/api/competitions/{cid}/toggle-team-networks",
            data=urlencode({"csrf": csrf}).encode("utf-8"),
            method="POST",
            headers={"X-HUITZILOPOCHTLI-Admin-Token": "tok"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc3:
            urllib.request.urlopen(req)
        assert exc3.value.code == 409

        # Competition networks inspection endpoint works.
        req = urllib.request.Request(
            f"{base}/admin/api/competitions/{cid}/networks",
            headers={"X-HUITZILOPOCHTLI-Admin-Token": "tok"},
        )
        nets_payload = json.loads(urllib.request.urlopen(req).read().decode("utf-8"))
        assert nets_payload["separate_team_networks"] is True
        assert nets_payload["networks"] == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_mcp_competition_settings_accepts_separate_team_networks():
    pytest.importorskip("mcp")
    from admin_mcp.tools import CompetitionSettings
    settings = CompetitionSettings(
        name="Isolated Event",
        scenarios=[{"name": "Box A"}],
        separate_team_networks=True,
    )
    dumped = settings.model_dump(exclude_none=True)
    assert dumped["separate_team_networks"] is True
