"""Unit and HTTP tests for Web UI pool viewing, external pool pinning,
per-competition pool config overrides, and external-pool teardown safety."""
import io
import json
import time
from urllib.parse import urlencode

import pytest

from engine import claims, competition, server, web, workshop
from engine import pools
from engine.store import Store


def _seed_scenario(store: Store, name: str = "demo", version: int = 1,
                   pool: dict = None) -> None:
    rubric = {
        "scenario_name": name,
        "scenario_version": version,
        "entries": [],
    }
    store.save_scenario(
        name, version, json.dumps(rubric), json.dumps({"events": []}),
        "[]", json.dumps(pool) if pool else None,
    )


def _base_pool_spec(**over) -> dict:
    base = {
        "template_vm_id": 132,
        "template_vm_access_method": "vnc",
        "template_vm_username": "ubuntu",
        "template_vm_password": "secret-base-password",
        "vm_count": 4,
        "guac_link_ttl_seconds": 7200,
        "group": "Challenge",
    }
    base.update(over)
    return base


def _portal_pool(code: str, name: str, template_vm_id: int = 132,
                 available: int = 2, total: int = 4, in_use: int = 2,
                 access_method: str = "vnc") -> dict:
    return {
        "code": code,
        "name": name,
        "available": available,
        "total": total,
        "in_use": in_use,
        "config": {
            "template_vm_id": template_vm_id,
            "private": True,
            "template_vm_access_method": access_method,
            "group": "Challenge",
            "dispenser": True,
        },
    }


def test_effective_pool_spec_merges_partial_override(tmp_path):
    store = Store(str(tmp_path / "e.db"))
    _seed_scenario(store, "demo", 1, _base_pool_spec())
    comp = competition.create_competition(
        store, slug="demo", name="Demo", scenario_name="demo",
        scenario_version=1, max_players=8, duration_s=3600,
    )
    eff0 = pools.effective_pool_spec(store, comp, "demo", 1)
    assert eff0["template_vm_id"] == 132
    assert eff0["template_vm_password"] == "secret-base-password"

    store.set_competition_pool_spec(comp.id, "demo", {"template_vm_id": 199})
    eff1 = pools.effective_pool_spec(store, comp, "demo", 1)
    assert eff1["template_vm_id"] == 199
    assert eff1["template_vm_username"] == "ubuntu"
    assert eff1["template_vm_password"] == "secret-base-password"

    store.set_competition_pool_spec(comp.id, "demo", None)
    eff2 = pools.effective_pool_spec(store, comp, "demo", 1)
    assert eff2["template_vm_id"] == 132


def test_effective_pool_spec_unblocks_scenario_without_pool(tmp_path, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_URL", "http://portal.test")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    store = Store(str(tmp_path / "e.db"))
    _seed_scenario(store, "nopool", 1, pool=None)
    comp = competition.create_competition(
        store, slug="nopool", name="No Pool", scenario_name="nopool",
        scenario_version=1, max_players=8, duration_s=3600,
    )
    assert pools.predeploy_blocker(store, comp) is not None
    store.set_competition_pool_spec(comp.id, "nopool", _base_pool_spec(template_vm_id=224))
    assert pools.predeploy_blocker(store, comp) is None


def test_pin_existing_pool_marks_external_and_protects_on_cleanup(tmp_path, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_URL", "http://portal.test")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    store = Store(str(tmp_path / "e.db"))
    _seed_scenario(store, "demo", 1, _base_pool_spec(template_vm_id=132))
    comp = competition.create_competition(
        store, slug="demo", name="Demo", scenario_name="demo",
        scenario_version=1, max_players=8, duration_s=3600,
    )
    ext_pool = _portal_pool("EXT999", "operator-shared-pool", template_vm_id=132)
    monkeypatch.setattr(workshop, "list_pools", lambda *a, **k: [ext_pool])
    monkeypatch.setattr(workshop, "pool_snapshot", lambda *a, **k: ext_pool)

    res = pools.pin_existing_pool(store, comp, "demo", "ext999")
    assert res["pool_code"] == "EXT999"
    assert res["pool_name"] == "operator-shared-pool"
    assert res["template_mismatch"] is None

    row = store.get_competition_pool_row(comp.id, "demo")
    assert row["pool_code"] == "EXT999"
    assert row["owned"] is False

    # External admin-pinned pool must not block starting the competition.
    comp = store.get_competition(comp.id)
    assert pools.start_template_blocker(store, comp) is None

    # Teardown must NEVER destroy VMs or delete the external pool config.
    destroyed = []
    deleted = []
    monkeypatch.setattr(workshop, "destroy_vms",
                        lambda *a, **k: destroyed.append((a, k)))
    monkeypatch.setattr(workshop, "delete_pool",
                        lambda *a, **k: deleted.append((a, k)))
    stats = pools.cleanup_pool(store, comp)
    assert stats["legacy"] is True
    assert stats["deleted"] is False
    assert stats["destroyed"] == 0
    assert not destroyed
    assert not deleted
    assert store.get_competition(comp.id).workshop_pool_code is None


def test_pool_details_redacts_password_and_lists_vms(tmp_path, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_URL", "http://portal.test")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    store = Store(str(tmp_path / "e.db"))
    _seed_scenario(store, "demo", 1, _base_pool_spec())
    comp = competition.create_competition(
        store, slug="demo", name="Demo", scenario_name="demo",
        scenario_version=1, max_players=8, duration_s=3600,
    )
    store.pin_competition_pool(comp.id, "demo", "P123", "huitz-ranked-demo", owned=True)
    comp = store.get_competition(comp.id)

    portal_pools = [
        _portal_pool("P123", "huitz-ranked-demo", template_vm_id=132, available=1, total=2, in_use=1),
        _portal_pool("OTHER", "other-pool", template_vm_id=153, available=3, total=3, in_use=0),
    ]
    vms = [
        {"vmid": 501, "student_id": "huitz-ranked-demo-1", "pool": "P123", "claimed": True, "expired": False},
        {"vmid": 502, "student_id": "huitz-ranked-demo-2", "pool": "P123", "claimed": False, "expired": False},
        {"vmid": 601, "student_id": "other-pool-1", "pool": "OTHER", "claimed": False, "expired": False},
    ]
    monkeypatch.setattr(workshop, "list_pools", lambda *a, **k: portal_pools)
    monkeypatch.setattr(workshop, "list_vms", lambda *a, **k: vms)

    details = pools.pool_details(store, comp)
    assert details["portal_available"] is True
    assert len(details["portal_pools"]) == 2
    entry = details["entries"][0]
    assert entry["pool_code"] == "P123"
    assert entry["owned"] is True
    assert entry["effective_spec"]["has_password"] is True
    assert "template_vm_password" not in entry["effective_spec"]
    assert [v["vmid"] for v in entry["vms"]] == [501, 502]

    # Render HTML and verify password is never exposed and UI controls appear.
    html = web.admin_competition_page(
        comp, {"leaderboard": []}, [], "csrf-tok",
        pool={"status": "ok", "available": 1, "total": 2},
        pool_details=details, tab="boxes",
    )
    assert "P123" in html
    assert "huitz-ranked-demo" in html
    assert "Auto-provisioned" in html
    assert "Pool VMs (2)" in html
    assert "501" in html and "502" in html
    assert "Pool configuration &amp; selection" in html
    assert "OTHER &middot; 3/3 ready &middot; template 153 &middot; other-pool" in html
    assert "Clear pin" in html
    assert "secret-base-password" not in html


def _invoke_handler(store: Store, method: str, path: str, body: bytes = b"",
                    headers: dict = None):
    """Run server.Handler in-memory without binding a TCP socket."""
    response_buf = io.BytesIO()

    class _FakeServer:
        ctx = server.EngineContext(
            store=store, server_secret=b"s" * 32, admin_token="adm-tok",
        )

    class _FakeHandler(server.Handler):
        def __init__(self):
            self.server = _FakeServer()
            self.client_address = ("127.0.0.1", 12345)
            self.requestline = f"{method} {path} HTTP/1.1"
            self.command = method
            self.path = path
            self.request_version = "HTTP/1.1"
            hdrs = {"Content-Length": str(len(body))}
            if headers:
                hdrs.update(headers)
            self.headers = hdrs
            self.rfile = io.BytesIO(body)
            self.wfile = response_buf
            self._headers_buffer = []
            self.setup()

        def setup(self):
            ctx = self.server.ctx
            self.store = ctx.store
            self.server_secret = ctx.server_secret
            self.admin_token = ctx.admin_token
            self.next_checkin_s = ctx.next_checkin_s
            self.rate_limiter = ctx.rate_limiter
            self.flash_store = ctx.flash_store
            self.claims_runtime = ctx.claims_runtime
            self.event_bus = ctx.event_bus

    h = _FakeHandler()
    if method == "GET":
        h.do_GET()
    else:
        h.do_POST()
    raw = response_buf.getvalue().decode("utf-8", "replace")
    head, _, payload = raw.partition("\r\n\r\n")
    status = int(head.splitlines()[0].split()[1])
    return status, head, payload


def test_admin_pool_api_get_and_post_modes(tmp_path, monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_URL", "http://portal.test")
    monkeypatch.setenv("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "pw")
    store = Store(str(tmp_path / "e.db"))
    _seed_scenario(store, "demo", 1, _base_pool_spec())
    comp = competition.create_competition(
        store, slug="demo", name="Demo", scenario_name="demo",
        scenario_version=1, max_players=8, duration_s=3600,
    )
    ext_pool = _portal_pool("EXT1", "shared-lab", template_vm_id=132, available=2, total=2)
    monkeypatch.setattr(workshop, "list_pools", lambda *a, **k: [ext_pool])
    monkeypatch.setattr(workshop, "list_vms", lambda *a, **k: [])
    monkeypatch.setattr(workshop, "pool_snapshot",
                        lambda _b, _p, c, **k: ext_pool if c == "EXT1" else None)

    auth_hdr = {
        "X-HUITZILOPOCHTLI-Admin-Token": "adm-tok",
        "Content-Type": "application/x-www-form-urlencoded",
    }

    # 1. GET /admin/api/competitions/<id>/pool
    status, _h, body = _invoke_handler(
        store, "GET", f"/admin/api/competitions/{comp.id}/pool", headers=auth_hdr)
    assert status == 200
    data = json.loads(body)
    assert data["portal_available"] is True
    assert data["entries"][0]["pool_code"] is None
    assert data["portal_pools"][0]["code"] == "EXT1"

    # 2. POST pin existing pool
    form = urlencode({"mode": "pin", "scenario_name": "demo", "pool_code": "EXT1"}).encode()
    status, _h, body = _invoke_handler(
        store, "POST", f"/admin/api/competitions/{comp.id}/pool", form, auth_hdr)
    assert status == 200
    assert json.loads(body)["pool_code"] == "EXT1"
    assert store.get_competition_pool_row(comp.id, "demo")["owned"] is False

    # 3. POST override with blank password (inherits base password) + reprovision=1
    form = urlencode({
        "mode": "override",
        "scenario_name": "demo",
        "template_vm_id": "224",
        "template_vm_access_method": "ssh",
        "template_vm_username": "admin",
        "template_vm_password": "",
        "vm_count": "6",
        "reprovision": "1",
    }).encode()
    status, _h, body = _invoke_handler(
        store, "POST", f"/admin/api/competitions/{comp.id}/pool", form, auth_hdr)
    assert status == 200
    resp = json.loads(body)
    assert resp["cleared_pin"] is True
    assert resp["spec"]["template_vm_id"] == 224
    assert "template_vm_password" not in resp["spec"]
    eff = pools.effective_pool_spec(store, store.get_competition(comp.id), "demo", 1)
    assert eff["template_vm_id"] == 224
    assert eff["template_vm_password"] == "secret-base-password"
    assert store.get_competition(comp.id).workshop_pool_code is None

    # 4. POST reset_override
    form = urlencode({"mode": "reset_override", "scenario_name": "demo"}).encode()
    status, _h, body = _invoke_handler(
        store, "POST", f"/admin/api/competitions/{comp.id}/pool", form, auth_hdr)
    assert status == 200
    assert json.loads(body)["reset"] is True
    eff = pools.effective_pool_spec(store, store.get_competition(comp.id), "demo", 1)
    assert eff["template_vm_id"] == 132

    # 5. Refused on ended competition
    store.end_competition(comp.id)
    form = urlencode({"mode": "pin", "pool_code": "EXT1"}).encode()
    status, _h, _body = _invoke_handler(
        store, "POST", f"/admin/api/competitions/{comp.id}/pool", form, auth_hdr)
    assert status == 409
