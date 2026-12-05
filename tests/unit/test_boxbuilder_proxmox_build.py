"""Unit tests for boxbuilder/proxmox_build.py and the proxmox-build CLI."""
import json
import os
import stat
import yaml
import pytest

from boxbuilder import cli, proxmox_build
from boxbuilder.spec import BoxSpec


def _fake_spec(tmp_path, mode: str = "ranked") -> BoxSpec:
    box_dir = tmp_path / "boxes" / "demo-box"
    box_dir.mkdir(parents=True)
    scen_path = box_dir / "scenario.yaml"
    nakon_path = box_dir / "nakon.json"
    scen = {
        "scenario": {"name": "Demo Box", "version": 1, "mode": "honor"},
        "checks": [],
        "ranked": {"engine_url": "https://engine.example"},
    }
    scen_path.write_text(yaml.safe_dump(scen), encoding="utf-8")
    nakon_path.write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")
    return BoxSpec(
        scenario_path=str(scen_path),
        nakon_config_path=str(nakon_path),
        provider={"name": "ssh", "user": "ubuntu", "password": "pw"},
        authoring_key_path=None,
        base_dir=str(box_dir),
        mode_override=mode,
        engine_url_override="https://engine.example",
        scenario=scen,
        nakon_config={"vulnerabilities": []},
    )


class _FakeProxmoxClient:
    def __init__(self, vms=None, ip="10.0.10.55", next_id=301):
        self.cfg = proxmox_build.ProxmoxConfig(
            url="https://pve.test:8006", user="root@pam",
            token_name="tok", token_secret="sec", node="pve",
        )
        self.vms = list(vms or [
            {"vmid": 108, "name": "challenge-demo-box", "template": 1},
            {"vmid": 132, "name": "huitz-ranked-demo-box-template", "template": 1},
        ])
        self.ip = ip
        self.next_id = next_id
        self.calls = []

    def list_vms(self):
        return list(self.vms)

    def get_vm(self, vmid):
        return next((v for v in self.vms if int(v["vmid"]) == int(vmid)), None)

    def request(self, method, path, params=None, **kw):
        # the seal step stamps the template description through the REST client
        self.calls.append(("request", method, path, params))
        return {}

    def next_vmid(self):
        self.calls.append(("next_vmid",))
        return self.next_id

    def clone_full(self, from_vmid, new_vmid, name, **kw):
        self.calls.append(("clone_full", from_vmid, new_vmid, name))
        self.vms.append({"vmid": new_vmid, "name": name, "template": 0})

    def start_vm(self, vmid, **kw):
        self.calls.append(("start_vm", vmid))

    def shutdown_vm(self, vmid, **kw):
        self.calls.append(("shutdown_vm", vmid))

    def destroy_vm(self, vmid, **kw):
        self.calls.append(("destroy_vm", vmid))

    def snapshot_create(self, vmid, snap_name, **kw):
        self.calls.append(("snapshot_create", vmid, snap_name))

    def snapshot_delete(self, vmid, snap_name, **kw):
        self.calls.append(("snapshot_delete", vmid, snap_name))

    def convert_to_template(self, vmid, **kw):
        self.calls.append(("convert_to_template", vmid))

    def rename_vm(self, vmid, name):
        self.calls.append(("rename_vm", vmid, name))
        for v in self.vms:
            if int(v["vmid"]) == int(vmid):
                v["name"] = name

    def wait_agent(self, vmid, **kw):
        self.calls.append(("wait_agent", vmid))

    def wait_ip(self, vmid, **kw):
        self.calls.append(("wait_ip", vmid))
        return self.ip


def test_load_proxmox_config_from_dotenv(tmp_path):
    env_file = tmp_path / "pve.env"
    env_file.write_text(
        'PROXMOX_URL="https://10.0.0.150:8006"\n'
        "PROXMOX_USER=root@pam\n"
        "PROXMOX_TOKEN_NAME=builder\n"
        "PROXMOX_TOKEN_SECRET=supersecret\n"
        "PROXMOX_NODE=pve\n",
        encoding="utf-8",
    )
    cfg = proxmox_build.load_proxmox_config(env_file=str(env_file), environ={})
    assert cfg.url == "https://10.0.0.150:8006"
    assert cfg.node == "pve"
    assert cfg.verify_ssl is False


def test_load_proxmox_config_missing_raises(tmp_path):
    with pytest.raises(proxmox_build.ProxmoxBuildError, match="Missing Proxmox credentials"):
        proxmox_build.load_proxmox_config(env_file=str(tmp_path / "nope.env"), environ={})


def test_update_pools_file_atomic_and_0600(tmp_path):
    pools = tmp_path / "pools.yaml"
    pools.write_text(
        yaml.safe_dump({
            "scenarios": {
                "Other Box": {"template_vm_id": 111},
                "Demo Box": {
                    "template_vm_id": 132,
                    "template_vm_access_method": "vnc",
                    "template_vm_username": "ubuntu",
                    "template_vm_password": "oldpw",
                },
            }
        }),
        encoding="utf-8",
    )
    entry = proxmox_build.update_pools_file(
        str(pools), "Demo Box", 301, vm_count=6
    )
    assert entry["template_vm_id"] == 301
    assert entry["vm_count"] == 6
    assert "template_vm_password" not in entry

    mode = stat.S_IMODE(os.stat(pools).st_mode)
    assert mode == 0o600
    saved = yaml.safe_load(pools.read_text(encoding="utf-8"))
    assert saved["scenarios"]["Other Box"]["template_vm_id"] == 111
    assert saved["scenarios"]["Demo Box"]["template_vm_id"] == 301
    assert saved["scenarios"]["Demo Box"]["template_vm_password"] == "oldpw"


def test_build_proxmox_template_dry_run_makes_no_mutations(tmp_path):
    spec = _fake_spec(tmp_path)
    client = _FakeProxmoxClient()
    res = proxmox_build.build_proxmox_template(
        spec, from_vmid=108, artifacts_dir=str(tmp_path / "art"),
        client=client, no_bundle=True, dry_run=True, log=lambda *a: None,
    )
    assert res["ok"] is True
    assert res["dry_run"] is True
    assert res["from_vmid"] == 108
    assert res["template_name"] == "huitz-ranked-demo-box-template"
    assert client.calls == []


def test_build_proxmox_template_end_to_end_install_only(tmp_path, monkeypatch):
    spec = _fake_spec(tmp_path)
    client = _FakeProxmoxClient()
    pools_file = tmp_path / "pools.yaml"
    steps = []

    monkeypatch.setattr(proxmox_build, "compile_box",
                        lambda *a, **k: (steps.append("compile"), {"ok": True})[1])
    monkeypatch.setattr(proxmox_build, "plant_box",
                        lambda *a, **k: (steps.append("plant"), {"ok": True})[1])
    monkeypatch.setattr(proxmox_build, "install_box",
                        lambda *a, **k: (steps.append("install"), {"ok": True})[1])
    monkeypatch.setattr(proxmox_build, "wait_tcp", lambda *a, **k: None)

    class _FakeProv:
        # Mirrors the real provider contract used by pipeline._resolve_provider:
        # the registry returns (provider, handle) and the caller closes it with
        # provider.stop(handle).  The old fake exposed connect()/disconnect(),
        # which no provider implements -- the mismatch hid a live TypeError.
        def start(self, cfg):
            return "handle"

        def stop(self, handle):
            pass

    monkeypatch.setattr(proxmox_build, "_resolve_provider",
                        lambda cfg, factory, log: (_FakeProv(), "handle"))
    monkeypatch.setattr(proxmox_build, "prepare_seal",
                        lambda *a, **k: (steps.append("seal-prepare"), {"ok": True})[1])

    res = proxmox_build.build_proxmox_template(
        spec,
        from_vmid=108,
        artifacts_dir=str(tmp_path / "art"),
        client=client,
        no_bundle=True,
        pools_file=str(pools_file),
        pool_access_method="vnc",
        log=lambda *a: None,
    )
    assert res["ok"] is True
    assert res["vmid"] == 301
    assert res["sealed"] is True
    assert res["template_name"] == "huitz-ranked-demo-box-template"
    assert res["previous_template"] == {
        "vmid": 132, "name": "huitz-ranked-demo-box-template-prev-132"
    }
    assert steps == ["compile", "install", "seal-prepare"]
    assert ("clone_full", 108, 301, "huitz-build-301") in client.calls
    assert ("snapshot_create", 301, "pre-deploy-clean") in client.calls
    assert ("snapshot_delete", 301, "pre-deploy-clean") in client.calls
    assert ("convert_to_template", 301) in client.calls
    assert ("rename_vm", 132, "huitz-ranked-demo-box-template-prev-132") in client.calls
    assert ("rename_vm", 301, "huitz-ranked-demo-box-template") in client.calls
    saved = yaml.safe_load(pools_file.read_text(encoding="utf-8"))
    assert saved["scenarios"]["Demo Box"]["template_vm_id"] == 301
    assert saved["scenarios"]["Demo Box"]["template_vm_access_method"] == "vnc"


def test_build_proxmox_template_keeps_vm_on_failure_by_default(tmp_path, monkeypatch):
    spec = _fake_spec(tmp_path)
    client = _FakeProxmoxClient()
    monkeypatch.setattr(proxmox_build, "compile_box", lambda *a, **k: {"ok": True})
    monkeypatch.setattr(proxmox_build, "wait_tcp", lambda *a, **k: None)
    monkeypatch.setattr(proxmox_build, "install_box",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))

    with pytest.raises(RuntimeError, match="boom"):
        proxmox_build.build_proxmox_template(
            spec, from_vmid=108, artifacts_dir=str(tmp_path / "art"),
            client=client, no_bundle=True, snapshot=False,
            log=lambda *a: None,
        )
    assert not any(c[0] == "destroy_vm" for c in client.calls)

    # With destroy_on_fail=True, it cleans up the clone it created.
    client2 = _FakeProxmoxClient()
    with pytest.raises(RuntimeError, match="boom"):
        proxmox_build.build_proxmox_template(
            spec, from_vmid=108, artifacts_dir=str(tmp_path / "art"),
            client=client2, no_bundle=True, snapshot=False,
            destroy_on_fail=True, log=lambda *a: None,
        )
    assert ("destroy_vm", 301) in client2.calls


def test_cli_parser_accepts_proxmox_build():
    parser = cli.build_parser()
    args = parser.parse_args([
        "proxmox-build", "--spec", "boxes/chocolate-factory/box.yaml",
        "--mode", "ranked", "--from-vmid", "108", "--no-bundle", "--dry-run", "--json",
    ])
    assert args.command == "proxmox-build"
    assert args.from_vmid == 108
    assert args.no_bundle is True
    assert args.competition is True
    assert args.dry_run is True
