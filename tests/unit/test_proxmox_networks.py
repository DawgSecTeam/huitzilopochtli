"""Unit tests for engine/proxmox_networks.py (stdlib-only Proxmox SDN client)."""
import pytest

from engine import proxmox_networks as pnet


def _sample_env(**over):
    env = {
        "HUITZILOPOCHTLI_PROXMOX_URL": "https://pve.example:8006",
        "HUITZILOPOCHTLI_PROXMOX_USER": "huitz@pve",
        "HUITZILOPOCHTLI_PROXMOX_TOKEN_NAME": "engine",
        "HUITZILOPOCHTLI_PROXMOX_TOKEN_SECRET": "super-secret-token-value",
        "HUITZILOPOCHTLI_PROXMOX_NODE": "pve1",
        "HUITZILOPOCHTLI_PROXMOX_SDN_ZONE": "teams",
    }
    env.update(over)
    return env


class _FakePveClient:
    def __init__(self, *, sdn_perms=None, vm_perms=None, zones=None,
                 vnets=None, subnets=None, vm_configs=None,
                 perm_error=None, apply_error=None):
        self.sdn_perms = sdn_perms if sdn_perms is not None else {
            "SDN.Audit": True, "SDN.Allocate": True, "SDN.Use": True,
        }
        self.vm_perms = vm_perms if vm_perms is not None else {
            "VM.Audit": True, "VM.Config.Network": True,
        }
        self.zones = zones if zones is not None else [
            {"zone": "teams", "type": "simple"},
        ]
        self.vnets = list(vnets or [])
        self.subnets = dict(subnets or {})
        self.vm_configs = dict(vm_configs or {})
        self.perm_error = perm_error
        self.apply_error = apply_error
        self.apply_count = 0
        self.created_vnets = []
        self.deleted_vnets = []
        self.created_subnets = []
        self.deleted_subnets = []
        self.nic_updates = []

    def permissions_for_path(self, path, *, timeout_s=None):
        if self.perm_error is not None:
            raise self.perm_error
        if path.startswith("/sdn"):
            return dict(self.sdn_perms)
        if path.startswith("/vms"):
            return dict(self.vm_perms)
        return {}

    def list_sdn_zones(self, *, timeout_s=None):
        return list(self.zones)

    def list_sdn_vnets(self):
        return list(self.vnets)

    def create_sdn_vnet(self, vnet, zone, *, alias=None, tag=None):
        row = {"vnet": vnet, "zone": zone, "alias": alias}
        if tag is not None:
            row["tag"] = tag
        self.vnets.append(row)
        self.created_vnets.append(row)

    def delete_sdn_vnet(self, vnet):
        self.vnets = [v for v in self.vnets if v.get("vnet") != vnet]
        self.deleted_vnets.append(vnet)

    def list_sdn_subnets(self, vnet):
        return list(self.subnets.get(vnet, []))

    def create_sdn_subnet(self, vnet, cidr, *, gateway=None, snat=True):
        row = {"id": f"teams-{cidr.replace('/', '-')}", "subnet": cidr,
               "gateway": gateway, "snat": 1 if snat else 0}
        self.subnets.setdefault(vnet, []).append(row)
        self.created_subnets.append((vnet, row))

    def delete_sdn_subnet(self, vnet, subnet_id):
        self.subnets[vnet] = [
            s for s in self.subnets.get(vnet, []) if s.get("id") != subnet_id
        ]
        self.deleted_subnets.append((vnet, subnet_id))

    def apply_sdn(self, timeout_s=60.0):
        self.apply_count += 1
        if self.apply_error is not None:
            raise self.apply_error

    def get_vm_config(self, vmid, *, node=None):
        return dict(self.vm_configs.get(int(vmid), {}))

    def set_vm_nic(self, vmid, nic, spec, *, node=None):
        self.vm_configs.setdefault(int(vmid), {})[nic] = spec
        self.nic_updates.append((int(vmid), nic, spec, node))


def test_config_state_unconfigured_partial_and_valid():
    cfg, missing, err = pnet.config_state({})
    assert cfg is None and missing == [] and err is None

    cfg, missing, err = pnet.config_state({"HUITZILOPOCHTLI_PROXMOX_URL": "https://pve.example:8006"})
    assert cfg is None and "HUITZILOPOCHTLI_PROXMOX_TOKEN_SECRET" in missing and err is None

    cfg, missing, err = pnet.config_state(_sample_env(HUITZILOPOCHTLI_TEAM_NETWORK_NIC="eth0"))
    assert cfg is None and err is not None and "net0..net7" in err

    cfg, missing, err = pnet.config_state(_sample_env(
        HUITZILOPOCHTLI_PROXMOX_SDN_SUBNET_CIDR="10.120.0.0/16",
        HUITZILOPOCHTLI_PROXMOX_SDN_SUBNET_PREFIX="24",
    ))
    assert err is None and missing == [] and cfg is not None
    assert cfg.token_id == "huitz@pve!engine"
    assert cfg.nic == "net1"
    assert cfg.subnet_cidr == "10.120.0.0/16"


def test_vnet_id_tag_and_subnet_allocators():
    vid = pnet.generate_vnet_id({"hz000001"})
    assert pnet.VNET_ID_RE.match(vid)
    assert len(vid) <= 8
    assert vid != "hz000001"

    assert pnet.allocate_tag({2000, 2001}, 2000, 2003) == 2002
    with pytest.raises(pnet.ProxmoxNetworkError):
        pnet.allocate_tag({2000, 2001}, 2000, 2001)

    cidr, gw = pnet.allocate_subnet("10.120.0.0/23", 24, {"10.120.0.0/24"})
    assert cidr == "10.120.1.0/24"
    assert gw == "10.120.1.1"
    with pytest.raises(pnet.ProxmoxNetworkError):
        pnet.allocate_subnet("10.120.0.0/24", 24, {"10.120.0.0/24"})


def test_format_nic_spec_adds_net1_and_preserves_mac_on_rebridge():
    added = pnet.format_nic_spec(None, "hz112233", firewall=False)
    assert added == "virtio,bridge=hz112233,firewall=0"
    assert pnet.nic_bridge(added) == "hz112233"

    rebridged = pnet.format_nic_spec(
        "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0,tag=42,firewall=1",
        "hz445566",
        firewall=False,
    )
    assert "virtio=AA:BB:CC:DD:EE:FF" in rebridged
    assert "bridge=hz445566" in rebridged
    assert "tag=" not in rebridged
    assert "firewall=0" in rebridged


def test_check_proxmox_access_reports_ready_missing_privs_and_zone():
    cfg = pnet.load_config(_sample_env())
    ok = pnet.check_proxmox_access(cfg, client=_FakePveClient())
    assert ok["ready"] is True
    assert ok["status"] == "ready"
    assert ok["zone"] == "teams"
    assert ok["zone_type"] == "simple"
    assert ok["token_id"] == "huitz@pve!engine"
    assert "super-secret-token-value" not in str(ok)

    restricted = pnet.check_proxmox_access(
        cfg,
        client=_FakePveClient(
            sdn_perms={"SDN.Audit": True, "SDN.Allocate": False, "SDN.Use": False},
            vm_perms={"VM.Audit": True, "VM.Config.Network": False},
        ),
    )
    assert restricted["ready"] is False
    assert restricted["status"] == "missing_permissions"
    assert restricted["missing_permissions"] == [
        "SDN.Allocate", "SDN.Use", "VM.Config.Network"
    ]

    bad_zone = pnet.check_proxmox_access(
        cfg,
        client=_FakePveClient(zones=[{"zone": "other", "type": "vlan"}]),
    )
    assert bad_zone["ready"] is False
    assert bad_zone["status"] == "zone_missing"
    assert "other" in bad_zone["error"]

    denied = pnet.check_proxmox_access(
        cfg,
        client=_FakePveClient(
            perm_error=pnet.ProxmoxNetworkError("HTTP 401", status=401)
        ),
    )
    assert denied["ready"] is False
    assert denied["status"] == "auth_failed"


def test_create_attach_and_batched_delete_team_vnets():
    cfg = pnet.load_config(_sample_env())
    fake = _FakePveClient(
        vm_configs={501: {"net0": "virtio=11:22:33:44:55:66,bridge=vmbr0,firewall=1"}},
    )
    pnet.create_team_vnet(
        cfg, comp_id="comp111111111111", player_id="player1111111111",
        vnet_id="hzaabb01", zone_type="simple",
        subnet="10.120.0.0/24", gateway="10.120.0.1", client=fake,
    )
    assert fake.apply_count == 1
    assert fake.created_vnets[0]["vnet"] == "hzaabb01"
    assert fake.created_subnets[0][1]["subnet"] == "10.120.0.0/24"

    # Attach net1 leaves net0 untouched and is idempotent on second call.
    res1 = pnet.attach_vm_to_vnet(cfg, 501, "hzaabb01", client=fake)
    res2 = pnet.attach_vm_to_vnet(cfg, 501, "hzaabb01", client=fake)
    assert res1["changed"] is True and res1["nic"] == "net1"
    assert res2["changed"] is False
    assert fake.vm_configs[501]["net0"].startswith("virtio=11:22:33:44:55:66")
    assert pnet.nic_bridge(fake.vm_configs[501]["net1"]) == "hzaabb01"

    # Foreign-owned VNet is refused; engine-owned VNet + subnet are deleted in one SDN apply.
    fake.vnets.append({"vnet": "hz999999", "zone": "teams", "alias": "manual-admin-vnet"})
    dres = pnet.delete_team_vnets(
        cfg,
        [
            ("hzaabb01", "comp111111111111", "player1111111111"),
            ("hz999999", "comp111111111111", "player2222222222"),
        ],
        client=fake,
    )
    assert dres["deleted"] == ["hzaabb01"]
    assert "hz999999" in dres["errors"]
    assert fake.apply_count == 2
    assert len(fake.deleted_subnets) == 1
