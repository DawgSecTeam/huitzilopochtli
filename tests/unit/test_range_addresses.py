"""Read-only drift checks and static-config rendering for range addresses."""
import json

from ops import range_addresses as ra

HOSTS = [
    {"logical_name": "engine", "vmid": 102, "expected_ipv4": "10.67.2.2",
     "prefix": 24, "gateway": "10.67.2.1", "dns": ["10.67.2.11"],
     "interface": "ens18"},
    {"logical_name": "router", "vmid": 113, "expected_ipv4": "10.67.2.11",
     "prefix": 24},
]


def test_drift_accepts_expected_addresses():
    assert ra.drift_problems(HOSTS, {
        "102": ["10.67.2.2"], "113": ["10.67.2.11"],
    }) == []


def test_drift_detects_missing_and_other_hosts_address():
    problems = ra.drift_problems(HOSTS, {
        "102": ["10.67.2.6"], "113": ["10.67.2.2"],
    })
    text = " ".join(p["problem"] for p in problems)
    assert "expected 10.67.2.2" in text
    assert "expected 10.67.2.11" in text
    assert "engine's expected address" in text


def test_drift_reports_missing_observation():
    problems = ra.drift_problems(HOSTS, {"102": ["10.67.2.2"]})
    assert any(p["logical_name"] == "router" and "no guest-agent" in p["problem"]
               for p in problems)


def test_inventory_rejects_duplicate_addresses(tmp_path):
    path = tmp_path / "inventory.yaml"
    path.write_text(
        "hosts:\n"
        "- logical_name: a\n  vmid: 1\n  expected_ipv4: 10.67.2.2\n"
        "- logical_name: b\n  vmid: 2\n  expected_ipv4: 10.67.2.2\n",
        encoding="utf-8",
    )
    try:
        ra.load_inventory(str(path))
    except ra.InventoryError as exc:
        assert "duplicate expected_ipv4" in str(exc)
    else:
        raise AssertionError("duplicate address must be rejected")


def test_render_interfaces_stanza_and_dhcpcd_actions():
    stanza = ra.render_interfaces_stanza(HOSTS[0])
    assert "iface ens18 inet static" in stanza
    assert "address 10.67.2.2/24" in stanza
    assert "gateway 10.67.2.1" in stanza
    actions = "\n".join(ra.render_dhcpcd_actions(HOSTS[0]))
    assert "stop dhcpcd@ens18" in actions
    assert "disable dhcpcd@ens18" in actions


def test_cli_verify_exit_codes(tmp_path, capsys):
    inv = tmp_path / "inv.yaml"
    inv.write_text(
        "hosts:\n- logical_name: engine\n  vmid: 102\n  expected_ipv4: 10.67.2.2\n",
        encoding="utf-8",
    )
    observed = tmp_path / "obs.json"
    observed.write_text(json.dumps({"102": ["10.67.2.2"]}), encoding="utf-8")
    assert ra.main(["verify", "--inventory", str(inv),
                    "--observed", str(observed)]) == 0
    observed.write_text(json.dumps({"102": ["10.67.2.6"]}), encoding="utf-8")
    assert ra.main(["verify", "--inventory", str(inv),
                    "--observed", str(observed)]) == 1
