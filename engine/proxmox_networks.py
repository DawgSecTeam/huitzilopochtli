"""Stdlib-only Proxmox VE SDN & VM network client for per-team network isolation.

Used as the engine's direct fallback when the workshop portal does not advertise
native team-network support. Stays strictly stdlib-only (never imports proxmoxer
or boxbuilder) so engine/ respects its hard dependency boundary.
"""
from dataclasses import dataclass
import ipaddress
import json
import os
import re
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional

#: Proxmox VE SDN VNet IDs are Linux bridge names capped at 8 alphanumeric chars.
VNET_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,7}$")
NIC_NAME_RE = re.compile(r"^net[0-7]$")
SDN_TAG_ZONES = frozenset({"vlan", "vxlan", "qinq"})
DEFAULT_NIC = "net1"
DEFAULT_TAG_START = 2000
DEFAULT_TAG_END = 3999
DEFAULT_SUBNET_PREFIX = 24

REQUIRED_SDN_PRIVS = ("SDN.Audit", "SDN.Allocate", "SDN.Use")
REQUIRED_VM_PRIVS = ("VM.Audit", "VM.Config.Network")
ALL_REQUIRED_PRIVS = REQUIRED_SDN_PRIVS + REQUIRED_VM_PRIVS

_SDN_LOCK = threading.Lock()


class ProxmoxNetworkError(RuntimeError):
    """Operational failure talking to the Proxmox VE API."""

    def __init__(self, message: str, *, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class ProxmoxNetworkConfig:
    url: str
    user: str
    token_name: str
    token_secret: str
    node: str
    sdn_zone: str
    verify_ssl: bool = False
    nic: str = DEFAULT_NIC
    firewall: bool = False
    tag_start: int = DEFAULT_TAG_START
    tag_end: int = DEFAULT_TAG_END
    subnet_cidr: str = ""
    subnet_prefix: int = DEFAULT_SUBNET_PREFIX
    snat: bool = True

    @property
    def token_id(self) -> str:
        """Non-secret token identifier safe to render on the admin dashboard."""
        return f"{self.user}!{self.token_name}"


def validate_nic_name(raw: str) -> str:
    nic = (raw or DEFAULT_NIC).strip().lower()
    if not NIC_NAME_RE.match(nic):
        raise ValueError(f"HUITZILOPOCHTLI_TEAM_NETWORK_NIC must be net0..net7, got {raw!r}")
    return nic


def _parse_bool(raw: Optional[str], default: bool = False) -> bool:
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() not in ("0", "false", "no", "off")


def _parse_int(raw: Optional[str], default: int) -> int:
    if raw is None or not str(raw).strip():
        return default
    try:
        return int(str(raw).strip())
    except ValueError:
        return default


def configured_nic(environ: Optional[dict] = None) -> str:
    env = os.environ if environ is None else environ
    raw = (env.get("HUITZILOPOCHTLI_TEAM_NETWORK_NIC") or DEFAULT_NIC).strip().lower()
    return raw if NIC_NAME_RE.match(raw) else DEFAULT_NIC


def config_state(environ: Optional[dict] = None) -> tuple:
    """Return ``(ProxmoxNetworkConfig | None, missing_keys, invalid_reason)``.

    Distinguishes "not configured at all" (no env vars set) from "partially
    configured" (some credentials set, others missing) so the admin dashboard
    can show an accurate status without crying wolf on engines that never use
    this feature.
    """
    env = os.environ if environ is None else environ
    core_vars = (
        "HUITZILOPOCHTLI_PROXMOX_URL",
        "HUITZILOPOCHTLI_PROXMOX_USER",
        "HUITZILOPOCHTLI_PROXMOX_TOKEN_NAME",
        "HUITZILOPOCHTLI_PROXMOX_TOKEN_SECRET",
        "HUITZILOPOCHTLI_PROXMOX_NODE",
    )
    vals = {k: (env.get(k) or "").strip() for k in core_vars}
    zone = (env.get("HUITZILOPOCHTLI_PROXMOX_SDN_ZONE") or "").strip()
    any_set = any(vals.values()) or bool(zone)
    if not any_set:
        return None, [], None
    missing = [k for k in core_vars if not vals[k]]
    if missing:
        return None, missing, None

    url = vals["HUITZILOPOCHTLI_PROXMOX_URL"].rstrip("/")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    raw_nic = (env.get("HUITZILOPOCHTLI_TEAM_NETWORK_NIC") or DEFAULT_NIC).strip().lower()
    if not NIC_NAME_RE.match(raw_nic):
        return None, [], f"Invalid HUITZILOPOCHTLI_TEAM_NETWORK_NIC={raw_nic!r} (expected net0..net7)."

    tag_start = _parse_int(env.get("HUITZILOPOCHTLI_PROXMOX_SDN_TAG_START"), DEFAULT_TAG_START)
    tag_end = _parse_int(env.get("HUITZILOPOCHTLI_PROXMOX_SDN_TAG_END"), DEFAULT_TAG_END)
    if tag_start < 1 or tag_end < tag_start:
        return None, [], "Invalid Proxmox SDN tag range (TAG_START must be >= 1 and <= TAG_END)."

    subnet_cidr = (env.get("HUITZILOPOCHTLI_PROXMOX_SDN_SUBNET_CIDR") or "").strip()
    subnet_prefix = _parse_int(env.get("HUITZILOPOCHTLI_PROXMOX_SDN_SUBNET_PREFIX"), DEFAULT_SUBNET_PREFIX)
    if subnet_cidr:
        try:
            net = ipaddress.ip_network(subnet_cidr, strict=False)
            if subnet_prefix < net.prefixlen or subnet_prefix > net.max_prefixlen - 2:
                return None, [], (
                    f"HUITZILOPOCHTLI_PROXMOX_SDN_SUBNET_PREFIX ({subnet_prefix}) "
                    f"is invalid for supernet {subnet_cidr}."
                )
        except ValueError as exc:
            return None, [], f"Invalid HUITZILOPOCHTLI_PROXMOX_SDN_SUBNET_CIDR: {exc}"

    cfg = ProxmoxNetworkConfig(
        url=url,
        user=vals["HUITZILOPOCHTLI_PROXMOX_USER"],
        token_name=vals["HUITZILOPOCHTLI_PROXMOX_TOKEN_NAME"],
        token_secret=vals["HUITZILOPOCHTLI_PROXMOX_TOKEN_SECRET"],
        node=vals["HUITZILOPOCHTLI_PROXMOX_NODE"],
        sdn_zone=zone,
        verify_ssl=_parse_bool(env.get("HUITZILOPOCHTLI_PROXMOX_VERIFY_SSL"), default=False),
        nic=raw_nic,
        firewall=_parse_bool(env.get("HUITZILOPOCHTLI_TEAM_NETWORK_FIREWALL"), default=False),
        tag_start=tag_start,
        tag_end=tag_end,
        subnet_cidr=subnet_cidr,
        subnet_prefix=subnet_prefix,
        snat=_parse_bool(env.get("HUITZILOPOCHTLI_PROXMOX_SDN_SNAT"), default=True),
    )
    return cfg, [], None


def load_config(environ: Optional[dict] = None) -> Optional[ProxmoxNetworkConfig]:
    cfg, _missing, _err = config_state(environ)
    return cfg


def vnet_alias(comp_id: str, player_id: str) -> str:
    """Stable ownership marker stored in Proxmox SDN's VNet alias field."""
    return f"huitz-team:{comp_id[:12]}:{player_id[:12]}"


def generate_vnet_id(existing: set) -> str:
    """Generate a Proxmox-compliant VNet ID (<=8 alphanumeric chars, starts with letter)."""
    taken = {str(x).lower() for x in existing if x}
    for _ in range(128):
        candidate = "hz" + secrets.token_hex(3)
        if VNET_ID_RE.match(candidate) and candidate not in taken:
            return candidate
    raise ProxmoxNetworkError("Could not allocate a unique Proxmox SDN VNet ID.")


def allocate_tag(used: set, start: int = DEFAULT_TAG_START,
                 end: int = DEFAULT_TAG_END) -> int:
    used_ints = {int(t) for t in used if t is not None}
    for tag in range(int(start), int(end) + 1):
        if tag not in used_ints:
            return tag
    raise ProxmoxNetworkError(
        f"No free SDN VLAN/VXLAN tags remain in configured range {start}-{end}."
    )


def allocate_subnet(supernet_cidr: str, prefixlen: int, used: set) -> tuple:
    """Return ``(subnet_cidr, gateway_ip)`` from ``supernet_cidr`` avoiding ``used``."""
    supernet = ipaddress.ip_network(supernet_cidr, strict=False)
    used_nets = set()
    for raw in used:
        if not raw:
            continue
        try:
            used_nets.add(str(ipaddress.ip_network(str(raw), strict=False)))
        except ValueError:
            used_nets.add(str(raw))
    for sub in supernet.subnets(new_prefix=int(prefixlen)):
        text = str(sub)
        if text not in used_nets:
            gateway = str(next(sub.hosts()))
            return text, gateway
    raise ProxmoxNetworkError(
        f"No free /{prefixlen} subnets remain in {supernet_cidr}."
    )


def _parse_net_options(raw: str) -> list:
    parts = []
    for token in (raw or "").split(","):
        token = token.strip()
        if not token:
            continue
        if "=" in token:
            k, _, v = token.partition("=")
            parts.append((k.strip(), v.strip()))
        else:
            parts.append((token, None))
    return parts


def nic_bridge(net_value: Optional[str]) -> Optional[str]:
    if not net_value:
        return None
    for k, v in _parse_net_options(str(net_value)):
        if k == "bridge" and v:
            return v
    return None


def format_nic_spec(existing_value: Optional[str], bridge: str, *,
                    firewall: bool = False) -> str:
    """Format a Proxmox ``net<N>`` config string bridged to ``bridge``.

    When updating an existing NIC (e.g. rebridging ``net0`` or updating ``net1``),
    preserves its existing model/MAC and unrelated options while replacing
    ``bridge=`` and stripping any stale ``tag=`` (SDN VNets carry their own tag).
    When adding a new NIC, defaults to ``virtio`` with Proxmox auto-MAC.
    """
    fw = "1" if firewall else "0"
    if not existing_value or not str(existing_value).strip():
        return f"virtio,bridge={bridge},firewall={fw}"
    items = _parse_net_options(str(existing_value))
    out = []
    saw_bridge = False
    saw_firewall = False
    for k, v in items:
        if k == "tag":
            continue
        if k == "bridge":
            out.append(f"bridge={bridge}")
            saw_bridge = True
        elif k == "firewall":
            out.append(f"firewall={fw}")
            saw_firewall = True
        elif v is None:
            out.append(k)
        else:
            out.append(f"{k}={v}")
    if not saw_bridge:
        out.append(f"bridge={bridge}")
    if not saw_firewall:
        out.append(f"firewall={fw}")
    return ",".join(out)


def _upid_node(upid: str, fallback: str) -> str:
    parts = str(upid or "").split(":")
    if len(parts) >= 2 and parts[0] == "UPID" and parts[1]:
        return parts[1]
    return fallback


class ProxmoxApiClient:
    """Minimal stdlib REST client for Proxmox VE API2 SDN and VM network calls."""

    def __init__(self, cfg: ProxmoxNetworkConfig, timeout_s: float = 15.0):
        self.cfg = cfg
        self.timeout_s = timeout_s
        self._ssl_ctx = None
        if cfg.url.startswith("https://"):
            if cfg.verify_ssl:
                self._ssl_ctx = ssl.create_default_context()
            else:
                self._ssl_ctx = ssl._create_unverified_context()

    def _headers(self) -> dict:
        token = f"PVEAPIToken={self.cfg.user}!{self.cfg.token_name}={self.cfg.token_secret}"
        return {
            "Authorization": token,
            "Accept": "application/json",
        }

    def request(self, method: str, path: str, params: Optional[dict] = None,
                *, timeout_s: Optional[float] = None,
                retries: int = 2, retry_delay_s: float = 1.0):
        base = f"{self.cfg.url}/api2/json{path}"
        data = None
        headers = self._headers()
        if params:
            encoded = urllib.parse.urlencode(
                {k: v for k, v in params.items() if v is not None}
            )
            if method.upper() in ("GET", "DELETE"):
                base = f"{base}?{encoded}"
            else:
                data = encoded.encode("utf-8")
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        last_exc = None
        attempts = max(1, retries if method.upper() == "GET" else 1)
        effective_timeout = self.timeout_s if timeout_s is None else timeout_s
        for attempt in range(attempts):
            req = urllib.request.Request(
                base, data=data, method=method.upper(), headers=headers
            )
            try:
                with urllib.request.urlopen(
                    req, timeout=effective_timeout, context=self._ssl_ctx
                ) as resp:
                    raw = resp.read().decode("utf-8", "replace")
                    parsed = json.loads(raw) if raw else {}
                    return parsed.get("data")
            except urllib.error.HTTPError as exc:
                raw = exc.read().decode("utf-8", "replace")
                raise ProxmoxNetworkError(
                    f"Proxmox {method} {path} failed (HTTP {exc.code}): {raw[:240]}",
                    status=exc.code,
                ) from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    time.sleep(retry_delay_s)
                    continue
                raise ProxmoxNetworkError(
                    f"Proxmox {method} {path} unreachable: {exc}"
                ) from exc
        raise ProxmoxNetworkError(f"Proxmox {method} {path} failed: {last_exc}")

    def wait_task(self, upid: str, *, node: Optional[str] = None,
                  timeout_s: float = 60.0, poll_s: float = 1.0) -> None:
        if not upid:
            return
        task_node = node or _upid_node(upid, self.cfg.node)
        encoded = urllib.parse.quote(str(upid), safe="")
        deadline = time.monotonic() + max(1.0, timeout_s)
        while time.monotonic() < deadline:
            st = self.request(
                "GET", f"/nodes/{task_node}/tasks/{encoded}/status"
            ) or {}
            if st.get("status") == "stopped":
                if st.get("exitstatus") != "OK":
                    raise ProxmoxNetworkError(
                        f"Proxmox task failed: {st.get('exitstatus')}"
                    )
                return
            time.sleep(poll_s)
        raise ProxmoxNetworkError(
            f"Proxmox task timed out after {int(timeout_s)}s"
        )

    def permissions_for_path(self, path: str, *,
                             timeout_s: Optional[float] = None) -> dict:
        """Query Proxmox's effective privilege map for this token at ``path``."""
        data = self.request(
            "GET", "/access/permissions", params={"path": path},
            timeout_s=timeout_s, retries=1,
        )
        if not isinstance(data, dict):
            return {}
        # Proxmox returns {path: {priv: 1, ...}} (or ancestor paths). Walk from
        # exact path upward to "/" so both full-tree and single-path replies work.
        probe = path or "/"
        while True:
            entry = data.get(probe)
            if isinstance(entry, dict):
                return {str(k): bool(v) for k, v in entry.items()}
            if probe == "/" or "/" not in probe:
                break
            probe = probe.rsplit("/", 1)[0] or "/"
        return {}

    def list_sdn_zones(self, *, timeout_s: Optional[float] = None) -> list:
        data = self.request("GET", "/cluster/sdn/zones",
                            timeout_s=timeout_s, retries=1)
        return [z for z in (data or []) if isinstance(z, dict)]

    def list_sdn_vnets(self) -> list:
        data = self.request("GET", "/cluster/sdn/vnets")
        return [v for v in (data or []) if isinstance(v, dict)]

    def create_sdn_vnet(self, vnet: str, zone: str, *,
                        alias: Optional[str] = None,
                        tag: Optional[int] = None) -> None:
        params: dict = {"vnet": vnet, "zone": zone}
        if alias:
            params["alias"] = alias
        if tag is not None:
            params["tag"] = int(tag)
        self.request("POST", "/cluster/sdn/vnets", params=params)

    def delete_sdn_vnet(self, vnet: str) -> None:
        encoded = urllib.parse.quote(vnet, safe="")
        try:
            self.request("DELETE", f"/cluster/sdn/vnets/{encoded}")
        except ProxmoxNetworkError as exc:
            if exc.status == 404 or "does not exist" in str(exc).lower():
                return
            raise

    def list_sdn_subnets(self, vnet: str) -> list:
        encoded = urllib.parse.quote(vnet, safe="")
        try:
            data = self.request("GET", f"/cluster/sdn/vnets/{encoded}/subnets")
        except ProxmoxNetworkError as exc:
            if exc.status == 404 or "does not exist" in str(exc).lower():
                return []
            raise
        return [s for s in (data or []) if isinstance(s, dict)]

    def create_sdn_subnet(self, vnet: str, cidr: str, *,
                          gateway: Optional[str] = None,
                          snat: bool = True) -> None:
        encoded = urllib.parse.quote(vnet, safe="")
        params: dict = {
            "subnet": cidr,
            "type": "subnet",
            "snat": 1 if snat else 0,
        }
        if gateway:
            params["gateway"] = gateway
        self.request("POST", f"/cluster/sdn/vnets/{encoded}/subnets", params=params)

    def delete_sdn_subnet(self, vnet: str, subnet_id: str) -> None:
        enc_vnet = urllib.parse.quote(vnet, safe="")
        enc_sub = urllib.parse.quote(subnet_id, safe="")
        try:
            self.request("DELETE", f"/cluster/sdn/vnets/{enc_vnet}/subnets/{enc_sub}")
        except ProxmoxNetworkError as exc:
            if exc.status == 404 or "does not exist" in str(exc).lower():
                return
            raise

    def apply_sdn(self, timeout_s: float = 60.0) -> None:
        res = self.request("PUT", "/cluster/sdn")
        if isinstance(res, str) and res:
            self.wait_task(res, timeout_s=timeout_s)
        elif isinstance(res, list):
            for upid in res:
                if isinstance(upid, str) and upid:
                    self.wait_task(upid, timeout_s=timeout_s)

    def get_vm_config(self, vmid: int, *, node: Optional[str] = None) -> dict:
        target_node = node or self.cfg.node
        data = self.request("GET", f"/nodes/{target_node}/qemu/{int(vmid)}/config")
        return data if isinstance(data, dict) else {}

    def set_vm_nic(self, vmid: int, nic: str, spec: str, *,
                   node: Optional[str] = None) -> None:
        target_node = node or self.cfg.node
        self.request(
            "POST", f"/nodes/{target_node}/qemu/{int(vmid)}/config",
            params={nic: spec},
        )


def check_proxmox_access(cfg: Optional[ProxmoxNetworkConfig] = None,
                         client: Optional[ProxmoxApiClient] = None,
                         *, environ: Optional[dict] = None,
                         timeout_s: float = 4.0) -> dict:
    """Read-only check of whether the engine's Proxmox API key can dynamically
    create SDN VNets and attach VMs to them. Never raises and never leaks secrets."""
    checked_at = time.time()
    if cfg is None:
        cfg, missing_vars, invalid_reason = config_state(environ)
        if invalid_reason:
            return {
                "backend": "proxmox",
                "proxmox_configured": False,
                "ready": False,
                "status": "misconfigured",
                "zone": None,
                "zone_type": None,
                "nic": configured_nic(environ),
                "token_id": None,
                "permissions": {p: False for p in ALL_REQUIRED_PRIVS},
                "missing_permissions": list(ALL_REQUIRED_PRIVS),
                "error": invalid_reason,
                "checked_at": checked_at,
            }
        if missing_vars:
            return {
                "backend": "proxmox",
                "proxmox_configured": False,
                "ready": False,
                "status": "misconfigured",
                "zone": (os.environ if environ is None else environ).get("HUITZILOPOCHTLI_PROXMOX_SDN_ZONE") or None,
                "zone_type": None,
                "nic": configured_nic(environ),
                "token_id": None,
                "permissions": {p: False for p in ALL_REQUIRED_PRIVS},
                "missing_permissions": list(ALL_REQUIRED_PRIVS),
                "error": "Incomplete Proxmox API configuration; missing: " + ", ".join(missing_vars),
                "checked_at": checked_at,
            }
        if cfg is None:
            return {
                "backend": "none",
                "proxmox_configured": False,
                "ready": False,
                "status": "unconfigured",
                "zone": None,
                "zone_type": None,
                "nic": configured_nic(environ),
                "token_id": None,
                "permissions": {p: False for p in ALL_REQUIRED_PRIVS},
                "missing_permissions": list(ALL_REQUIRED_PRIVS),
                "error": None,
                "checked_at": checked_at,
            }

    api = client or ProxmoxApiClient(cfg, timeout_s=timeout_s)
    sdn_path = f"/sdn/zones/{cfg.sdn_zone}" if cfg.sdn_zone else "/sdn"
    try:
        sdn_perms = api.permissions_for_path(sdn_path, timeout_s=timeout_s)
        vm_perms = api.permissions_for_path("/vms", timeout_s=timeout_s)
    except ProxmoxNetworkError as exc:
        status = "auth_failed" if exc.status in (401, 403) else "unreachable"
        return {
            "backend": "proxmox",
            "proxmox_configured": True,
            "ready": False,
            "status": status,
            "zone": cfg.sdn_zone or None,
            "zone_type": None,
            "nic": cfg.nic,
            "token_id": cfg.token_id,
            "permissions": {p: False for p in ALL_REQUIRED_PRIVS},
            "missing_permissions": list(ALL_REQUIRED_PRIVS),
            "error": str(exc)[:300],
            "checked_at": checked_at,
        }

    perms = {}
    for priv in REQUIRED_SDN_PRIVS:
        perms[priv] = bool(sdn_perms.get(priv))
    for priv in REQUIRED_VM_PRIVS:
        perms[priv] = bool(vm_perms.get(priv))
    missing_privs = [p for p in ALL_REQUIRED_PRIVS if not perms[p]]

    if missing_privs:
        return {
            "backend": "proxmox",
            "proxmox_configured": True,
            "ready": False,
            "status": "missing_permissions",
            "zone": cfg.sdn_zone or None,
            "zone_type": None,
            "nic": cfg.nic,
            "token_id": cfg.token_id,
            "permissions": perms,
            "missing_permissions": missing_privs,
            "error": (
                f"Proxmox API key {cfg.token_id} lacks required privileges: "
                + ", ".join(missing_privs)
            ),
            "checked_at": checked_at,
        }

    try:
        zones = api.list_sdn_zones(timeout_s=timeout_s)
    except ProxmoxNetworkError as exc:
        return {
            "backend": "proxmox",
            "proxmox_configured": True,
            "ready": False,
            "status": "unreachable",
            "zone": cfg.sdn_zone or None,
            "zone_type": None,
            "nic": cfg.nic,
            "token_id": cfg.token_id,
            "permissions": perms,
            "missing_permissions": [],
            "error": str(exc)[:300],
            "checked_at": checked_at,
        }

    by_zone = {str(z.get("zone")): z for z in zones if z.get("zone")}
    if not cfg.sdn_zone:
        avail = ", ".join(sorted(by_zone)) or "none found"
        return {
            "backend": "proxmox",
            "proxmox_configured": True,
            "ready": False,
            "status": "zone_missing",
            "zone": None,
            "zone_type": None,
            "nic": cfg.nic,
            "token_id": cfg.token_id,
            "permissions": perms,
            "missing_permissions": [],
            "error": f"Set HUITZILOPOCHTLI_PROXMOX_SDN_ZONE (available SDN zones: {avail}).",
            "checked_at": checked_at,
        }
    zone_row = by_zone.get(cfg.sdn_zone)
    if zone_row is None:
        avail = ", ".join(sorted(by_zone)) or "none"
        return {
            "backend": "proxmox",
            "proxmox_configured": True,
            "ready": False,
            "status": "zone_missing",
            "zone": cfg.sdn_zone,
            "zone_type": None,
            "nic": cfg.nic,
            "token_id": cfg.token_id,
            "permissions": perms,
            "missing_permissions": [],
            "error": (
                f"Configured SDN zone {cfg.sdn_zone!r} was not found on Proxmox "
                f"(available: {avail})."
            ),
            "checked_at": checked_at,
        }

    return {
        "backend": "proxmox",
        "proxmox_configured": True,
        "ready": True,
        "status": "ready",
        "zone": cfg.sdn_zone,
        "zone_type": str(zone_row.get("type") or "simple"),
        "nic": cfg.nic,
        "token_id": cfg.token_id,
        "permissions": perms,
        "missing_permissions": [],
        "error": None,
        "checked_at": checked_at,
    }


def create_team_vnet(cfg: ProxmoxNetworkConfig, *, comp_id: str,
                     player_id: str, vnet_id: str,
                     zone_type: Optional[str] = None,
                     tag: Optional[int] = None,
                     subnet: Optional[str] = None,
                     gateway: Optional[str] = None,
                     client: Optional[ProxmoxApiClient] = None) -> dict:
    """Create one Proxmox SDN VNet (plus optional subnet) and apply SDN."""
    if not VNET_ID_RE.match(vnet_id):
        raise ProxmoxNetworkError(f"Invalid Proxmox VNet ID: {vnet_id!r}")
    if not cfg.sdn_zone:
        raise ProxmoxNetworkError("HUITZILOPOCHTLI_PROXMOX_SDN_ZONE is not set.")
    api = client or ProxmoxApiClient(cfg)
    alias = vnet_alias(comp_id, player_id)
    with _SDN_LOCK:
        existing = {v.get("vnet"): v for v in api.list_sdn_vnets() if v.get("vnet")}
        if vnet_id not in existing:
            api.create_sdn_vnet(
                vnet_id, cfg.sdn_zone, alias=alias,
                tag=tag if (zone_type in SDN_TAG_ZONES or tag is not None) else None,
            )
            if subnet:
                api.create_sdn_subnet(vnet_id, subnet, gateway=gateway, snat=cfg.snat)
            api.apply_sdn()
        else:
            existing_alias = existing[vnet_id].get("alias") or ""
            if existing_alias and existing_alias != alias:
                raise ProxmoxNetworkError(
                    f"Proxmox VNet {vnet_id} already exists with a different owner ({existing_alias!r})."
                )
    return {
        "network_id": vnet_id,
        "zone": cfg.sdn_zone,
        "tag": tag,
        "subnet": subnet,
        "nic": cfg.nic,
    }


def attach_vm_to_vnet(cfg: ProxmoxNetworkConfig, vmid: int, vnet_id: str, *,
                      nic: Optional[str] = None,
                      node: Optional[str] = None,
                      client: Optional[ProxmoxApiClient] = None) -> dict:
    """Attach (or rebridge) ``nic`` on ``vmid`` to ``vnet_id`` idempotently."""
    target_nic = validate_nic_name(nic or cfg.nic)
    api = client or ProxmoxApiClient(cfg)
    vm_cfg = api.get_vm_config(vmid, node=node)
    current = vm_cfg.get(target_nic)
    if nic_bridge(current) == vnet_id:
        return {"vmid": int(vmid), "nic": target_nic, "bridge": vnet_id, "changed": False}
    new_spec = format_nic_spec(current, vnet_id, firewall=cfg.firewall)
    api.set_vm_nic(vmid, target_nic, new_spec, node=node)
    return {"vmid": int(vmid), "nic": target_nic, "bridge": vnet_id, "changed": True}


def delete_team_vnets(cfg: ProxmoxNetworkConfig, targets: list, *,
                      client: Optional[ProxmoxApiClient] = None) -> dict:
    """Delete one or more engine-owned Proxmox SDN VNets and apply SDN once.

    ``targets`` is a list of ``(network_id, comp_id, player_id)`` tuples.
    Ownership is verified against the VNet's ``alias`` marker before deleting so
    a manually created VNet is never removed.
    """
    if not targets:
        return {"deleted": [], "errors": {}}
    api = client or ProxmoxApiClient(cfg)
    deleted = []
    errors = {}
    need_apply = False
    with _SDN_LOCK:
        try:
            existing = {v.get("vnet"): v for v in api.list_sdn_vnets() if v.get("vnet")}
        except ProxmoxNetworkError as exc:
            return {"deleted": [], "errors": {nid: str(exc) for nid, _, _ in targets}}
        for nid, comp_id, player_id in targets:
            row = existing.get(nid)
            if row is None:
                deleted.append(nid)
                continue
            expected_alias = vnet_alias(comp_id, player_id)
            actual_alias = str(row.get("alias") or "")
            if actual_alias and actual_alias != expected_alias:
                errors[nid] = (
                    f"VNet {nid} alias {actual_alias!r} does not match expected "
                    f"owner {expected_alias!r}; refusing to delete"
                )
                continue
            try:
                for sub in api.list_sdn_subnets(nid):
                    sub_id = sub.get("id") or sub.get("subnet")
                    if sub_id:
                        api.delete_sdn_subnet(nid, str(sub_id))
                api.delete_sdn_vnet(nid)
                deleted.append(nid)
                need_apply = True
            except ProxmoxNetworkError as exc:
                errors[nid] = str(exc)
        if need_apply:
            try:
                api.apply_sdn()
            except ProxmoxNetworkError as exc:
                # SDN reload failed: treat all deleted items as pending retry
                # until a subsequent apply confirms them gone.
                for nid in deleted:
                    errors[nid] = f"SDN apply failed: {exc}"
                deleted = []
    return {"deleted": deleted, "errors": errors}
