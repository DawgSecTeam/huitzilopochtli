"""Automated Proxmox VM template builder for boxbuilder.

Automates the boxbuilder/DEPLOY.md loop against Proxmox VE's REST API using
stdlib HTTP (no proxmoxer dependency required, and never imported by engine/):
  1. Compile locally (fail fast before touching Proxmox)
  2. Full-clone a clean OS or honor base template, boot, wait for guest agent + IP
  3. Optional pre-deploy-clean snapshot for rollback
  4. Plant (unless --no-bundle) + install (--mode ranked --competition)
  5. Verify (--for-seal) + seal-prepare (truncate /etc/machine-id, disable unit)
  6. Delete snapshot, clean shutdown, convert to template, rename (preserving prior template)
  7. Optional atomic update of /etc/huitzilopochtli/pools.yaml
"""
from dataclasses import dataclass
import json
import os
import re
import socket
import ssl
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Optional

import yaml

from boxbuilder.pipeline import _resolve_provider, compile_box, install_box, plant_box
from boxbuilder.spec import BoxSpec
from boxbuilder.verify import prepare_seal
from common import template_verify

REQUIRED_ENV_VARS = (
    "PROXMOX_URL",
    "PROXMOX_USER",
    "PROXMOX_TOKEN_NAME",
    "PROXMOX_TOKEN_SECRET",
    "PROXMOX_NODE",
)

# Default timeouts baked in from hard-won Proxmox operational experience:
# fresh clones on an overprovisioned LVM-thin pool can stall 25-40 min on first boot.
DEFAULT_CLONE_TIMEOUT_S = 900.0
DEFAULT_AGENT_TIMEOUT_S = 2700.0
DEFAULT_IP_TIMEOUT_S = 300.0
DEFAULT_SSH_TIMEOUT_S = 180.0
DEFAULT_SHUTDOWN_TIMEOUT_S = 180.0
DEFAULT_SNAPSHOT_NAME = "pre-deploy-clean"


class ProxmoxBuildError(RuntimeError):
    """Operational failure during a Proxmox template build."""


@dataclass(frozen=True)
class ProxmoxConfig:
    url: str
    user: str
    token_name: str
    token_secret: str
    node: str
    verify_ssl: bool = False


def _parse_dotenv(path: str) -> dict:
    out = {}
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            if key:
                out[key] = val
    return out


def load_proxmox_config(env_file: Optional[str] = None,
                        environ: Optional[dict] = None) -> ProxmoxConfig:
    """Resolve Proxmox API credentials from process env, then --proxmox-env,
    then tests/proxmox/.env if present."""
    env = dict(os.environ if environ is None else environ)
    file_vars = {}
    candidates = []
    if env_file:
        candidates.append(env_file)
    else:
        candidates.append(os.path.join(os.getcwd(), "tests", "proxmox", ".env"))
    for path in candidates:
        if os.path.isfile(path):
            file_vars = _parse_dotenv(path)
            break

    def _get(key: str) -> str:
        return (env.get(key) or file_vars.get(key) or "").strip()

    missing = [k for k in REQUIRED_ENV_VARS if not _get(k)]
    if missing:
        raise ProxmoxBuildError(
            "Missing Proxmox credentials: " + ", ".join(missing)
            + " (export them or pass --proxmox-env FILE)"
        )
    url = _get("PROXMOX_URL").rstrip("/")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    verify_raw = (_get("PROXMOX_VERIFY_SSL") or "0").lower()
    verify_ssl = verify_raw in ("1", "true", "yes", "on")
    return ProxmoxConfig(
        url=url,
        user=_get("PROXMOX_USER"),
        token_name=_get("PROXMOX_TOKEN_NAME"),
        token_secret=_get("PROXMOX_TOKEN_SECRET"),
        node=_get("PROXMOX_NODE"),
        verify_ssl=verify_ssl,
    )


class ProxmoxClient:
    """Minimal stdlib REST client for Proxmox VE API2 with UPID task polling."""

    def __init__(self, cfg: ProxmoxConfig, timeout_s: float = 30.0):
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
                *, retries: int = 3, retry_delay_s: float = 3.0):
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
        for attempt in range(attempts):
            req = urllib.request.Request(
                base, data=data, method=method.upper(), headers=headers
            )
            try:
                with urllib.request.urlopen(
                    req, timeout=self.timeout_s, context=self._ssl_ctx
                ) as resp:
                    raw = resp.read().decode("utf-8", "replace")
                    parsed = json.loads(raw) if raw else {}
                    return parsed.get("data")
            except urllib.error.HTTPError as exc:
                raw = exc.read().decode("utf-8", "replace")
                raise ProxmoxBuildError(
                    f"Proxmox {method} {path} failed (HTTP {exc.code}): {raw[:300]}"
                ) from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    time.sleep(retry_delay_s)
                    continue
                raise ProxmoxBuildError(
                    f"Proxmox {method} {path} transport error: {exc}"
                ) from exc
        raise ProxmoxBuildError(f"Proxmox {method} {path} failed: {last_exc}")

    def list_vms(self) -> list:
        data = self.request("GET", f"/nodes/{self.cfg.node}/qemu")
        return data if isinstance(data, list) else []

    def get_vm(self, vmid: int) -> Optional[dict]:
        for vm in self.list_vms():
            if int(vm.get("vmid", -1)) == int(vmid):
                return vm
        return None

    def next_vmid(self) -> int:
        used = {int(vm["vmid"]) for vm in self.list_vms() if "vmid" in vm}
        cand = int(self.request("GET", "/cluster/nextid"))
        while cand in used:
            cand += 1
        return cand

    def wait_task(self, upid: str, timeout_s: float = 180.0,
                  poll_s: float = 2.0) -> None:
        encoded = urllib.parse.quote(upid, safe="")
        deadline = time.monotonic() + max(1.0, timeout_s)
        while time.monotonic() < deadline:
            st = self.request(
                "GET", f"/nodes/{self.cfg.node}/tasks/{encoded}/status"
            ) or {}
            if st.get("status") == "stopped":
                if st.get("exitstatus") != "OK":
                    raise ProxmoxBuildError(
                        f"Proxmox task {upid} failed: {st.get('exitstatus')}"
                    )
                return
            time.sleep(poll_s)
        raise ProxmoxBuildError(
            f"Proxmox task {upid} timed out after {int(timeout_s)}s"
        )

    def clone_full(self, from_vmid: int, new_vmid: int, name: str, *,
                   storage: Optional[str] = None,
                   timeout_s: float = DEFAULT_CLONE_TIMEOUT_S) -> None:
        params = {"newid": int(new_vmid), "name": name, "full": 1}
        if storage:
            params["storage"] = storage
        upid = self.request(
            "POST", f"/nodes/{self.cfg.node}/qemu/{int(from_vmid)}/clone",
            params=params,
        )
        if upid:
            self.wait_task(upid, timeout_s=timeout_s)

    def start_vm(self, vmid: int, timeout_s: float = 90.0) -> None:
        upid = self.request(
            "POST", f"/nodes/{self.cfg.node}/qemu/{int(vmid)}/status/start"
        )
        if upid:
            self.wait_task(upid, timeout_s=timeout_s)

    def shutdown_vm(self, vmid: int,
                    timeout_s: float = DEFAULT_SHUTDOWN_TIMEOUT_S) -> None:
        upid = self.request(
            "POST", f"/nodes/{self.cfg.node}/qemu/{int(vmid)}/status/shutdown",
            params={"timeout": int(timeout_s)},
        )
        if upid:
            self.wait_task(upid, timeout_s=timeout_s + 30.0)
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            st = self.request(
                "GET", f"/nodes/{self.cfg.node}/qemu/{int(vmid)}/status/current"
            ) or {}
            if st.get("status") == "stopped":
                return
            time.sleep(2.0)
        raise ProxmoxBuildError(
            f"VM {vmid} did not reach stopped state within {int(timeout_s)}s"
        )

    def stop_vm(self, vmid: int, timeout_s: float = 60.0) -> None:
        upid = self.request(
            "POST", f"/nodes/{self.cfg.node}/qemu/{int(vmid)}/status/stop"
        )
        if upid:
            self.wait_task(upid, timeout_s=timeout_s)

    def destroy_vm(self, vmid: int, timeout_s: float = 120.0) -> None:
        try:
            self.stop_vm(vmid, timeout_s=45.0)
        except Exception:
            pass
        upid = self.request(
            "DELETE", f"/nodes/{self.cfg.node}/qemu/{int(vmid)}",
            params={"purge": 1, "destroy-unreferenced-disks": 1},
        )
        if upid:
            self.wait_task(upid, timeout_s=timeout_s)

    def list_snapshots(self, vmid: int) -> list:
        data = self.request(
            "GET", f"/nodes/{self.cfg.node}/qemu/{int(vmid)}/snapshot"
        )
        return [s for s in (data or []) if isinstance(s, dict)
                and s.get("name") != "current"]

    def snapshot_create(self, vmid: int, snap_name: str,
                        description: str = "clean clone before deploy",
                        timeout_s: float = 180.0) -> None:
        upid = self.request(
            "POST", f"/nodes/{self.cfg.node}/qemu/{int(vmid)}/snapshot",
            params={"snapname": snap_name, "description": description},
        )
        if upid:
            self.wait_task(upid, timeout_s=timeout_s)

    def snapshot_delete(self, vmid: int, snap_name: str,
                        timeout_s: float = 180.0) -> None:
        upid = self.request(
            "DELETE",
            f"/nodes/{self.cfg.node}/qemu/{int(vmid)}/snapshot/{snap_name}",
        )
        if upid:
            self.wait_task(upid, timeout_s=timeout_s)

    def rename_vm(self, vmid: int, name: str) -> None:
        self.request(
            "PUT", f"/nodes/{self.cfg.node}/qemu/{int(vmid)}/config",
            params={"name": name},
        )

    def convert_to_template(self, vmid: int, timeout_s: float = 180.0) -> None:
        snaps = self.list_snapshots(vmid)
        if snaps:
            names = ", ".join(str(s.get("name")) for s in snaps)
            raise ProxmoxBuildError(
                f"Cannot convert VM {vmid} to template while snapshots exist: {names}"
            )
        upid = self.request(
            "POST", f"/nodes/{self.cfg.node}/qemu/{int(vmid)}/template"
        )
        if upid:
            self.wait_task(upid, timeout_s=timeout_s)

    def wait_agent(self, vmid: int,
                   timeout_s: float = DEFAULT_AGENT_TIMEOUT_S,
                   poll_s: float = 5.0) -> None:
        deadline = time.monotonic() + max(1.0, timeout_s)
        while time.monotonic() < deadline:
            try:
                self.request(
                    "POST", f"/nodes/{self.cfg.node}/qemu/{int(vmid)}/agent/ping"
                )
                return
            except ProxmoxBuildError:
                time.sleep(poll_s)
        raise ProxmoxBuildError(
            f"QEMU guest agent on VM {vmid} did not answer within {int(timeout_s)}s"
        )

    def set_guest_password(self, vmid: int, username: str, password: str) -> None:
        """Reset a guest account's password through qemu-guest-agent.

        A fresh Windows clone of a base/golden template carries whatever local
        account password the base had, which boxbuilder cannot know. The guest
        agent's set-user-password call is the one out-of-band way to make the
        provider account answer over SSH (DEPLOY.md "Windows differences")."""
        self.request(
            "POST",
            f"/nodes/{self.cfg.node}/qemu/{int(vmid)}/agent/set-user-password",
            {"username": username, "password": password},
        )

    def wait_ip(self, vmid: int,                timeout_s: float = DEFAULT_IP_TIMEOUT_S,
                poll_s: float = 5.0) -> str:
        deadline = time.monotonic() + max(1.0, timeout_s)
        while time.monotonic() < deadline:
            try:
                data = self.request(
                    "GET",
                    f"/nodes/{self.cfg.node}/qemu/{int(vmid)}/agent/network-get-interfaces",
                ) or {}
                for iface in data.get("result") or []:
                    if iface.get("name") in ("lo", "docker0"):
                        continue
                    for addr in iface.get("ip-addresses") or []:
                        if addr.get("ip-address-type") != "ipv4":
                            continue
                        ip = str(addr.get("ip-address") or "")
                        if ip and not ip.startswith(("127.", "169.254.")):
                            return ip
            except ProxmoxBuildError:
                pass
            time.sleep(poll_s)
        raise ProxmoxBuildError(
            f"VM {vmid} did not report a routable IPv4 within {int(timeout_s)}s"
        )


def wait_tcp(host: str, port: int,
             timeout_s: float = DEFAULT_SSH_TIMEOUT_S,
             poll_s: float = 3.0) -> None:
    deadline = time.monotonic() + max(1.0, timeout_s)
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, int(port)), timeout=5.0):
                return
        except OSError:
            time.sleep(poll_s)
    raise ProxmoxBuildError(
        f"Port {host}:{port} did not open within {int(timeout_s)}s"
    )



def template_description(scenario_name: str, version, manifest_sha: Optional[str],
                         key_sha: Optional[str]) -> str:
    """Proxmox template description: human lineage plus a parseable marker.

    A full clone inherits the template's config, description included, which is
    what lets fleet tooling ("every clone of this box") find competition VMs
    without knowing the portal's clone-name scheme."""
    lines = [
        f"huitz ranked: {scenario_name} (v{version if version is not None else '?'})",
        f"huitz-template: {scenario_name}",
    ]
    if manifest_sha:
        lines.append(f"manifest sha256 {manifest_sha}")
    if key_sha:
        lines.append(f"authoring pubkey sha256 {key_sha}")
    lines.append("built by boxbuilder proxmox-build")
    return "\n".join(lines)


def default_template_name(spec: BoxSpec) -> str:
    slug = re.sub(
        r"[^a-z0-9]+", "-",
        os.path.basename(os.path.normpath(spec.base_dir)).lower()
    ).strip("-") or "box"
    prefix = "huitz-ranked" if spec.mode == "ranked" else "challenge"
    return f"{prefix}-{slug}-template"


def template_attestation(compile_res: dict, *, verified_by: str = None) -> Optional[dict]:
    """Describe the compiled manifest for the pools 'templates' registry.

    The build already verified the on-box manifest hash against this compiled
    artifact (boxbuilder.verify lineage.manifest); this records the scenario
    version and canonical check shape the engine gate compares against.
    Returns None when the build result predates manifest state (e.g. a test
    stub), so callers preserve the old pools-update behaviour.
    """
    manifest_path = (compile_res or {}).get("manifest")
    if not manifest_path or not os.path.isfile(manifest_path):
        return None
    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(manifest, dict):
        return None
    manifest_sha = (compile_res or {}).get("manifest_sha256") or \
        template_verify.file_sha256(manifest_path)
    attestation = template_verify.attestation_from_manifest(
        manifest, manifest_sha256=manifest_sha,
        verified_by=verified_by or "boxbuilder-proxmox-build",
    )
    attestation["verified_at"] = int(time.time())
    return attestation


def update_pools_file(path: str, scenario_name: str, template_vm_id: int, *,
                      access_method: Optional[str] = None,
                      username: Optional[str] = None,
                      password: Optional[str] = None,
                      vm_count: Optional[int] = None,
                      attestation: Optional[dict] = None) -> dict:
    """Atomically update ``scenarios[scenario_name]`` in a pools.yaml file
    with the newly sealed template VMID, preserving mode 0600.

    When an attestation is supplied it is written to the top-level
    ``templates[<vmid>]`` registry in the same atomic replace.
    """
    data = {}
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as f:
            loaded = yaml.safe_load(f.read())
            if isinstance(loaded, dict):
                data = loaded
    scenarios = data.get("scenarios")
    if not isinstance(scenarios, dict):
        scenarios = {}
        data["scenarios"] = scenarios
    entry = dict(scenarios.get(scenario_name) or {})
    entry["template_vm_id"] = int(template_vm_id)
    if access_method:
        entry["template_vm_access_method"] = access_method
    if username:
        entry["template_vm_username"] = username
    if password:
        entry["template_vm_password"] = password
    if vm_count is not None:
        entry["vm_count"] = int(vm_count)
    scenarios[scenario_name] = entry
    if attestation:
        templates = data.get("templates")
        if not isinstance(templates, dict):
            templates = {}
            data["templates"] = templates
        templates[str(int(template_vm_id))] = dict(attestation)

    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".pools.", suffix=".tmp", dir=parent)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            yaml.safe_dump(data, f, sort_keys=False)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return {k: v for k, v in entry.items() if k != "template_vm_password"}


def build_proxmox_template(
    spec: BoxSpec,
    from_vmid: int,
    artifacts_dir: str,
    *,
    client: Optional[ProxmoxClient] = None,
    proxmox_env: Optional[str] = None,
    template_name: Optional[str] = None,
    storage: Optional[str] = None,
    no_bundle: bool = False,
    competition: bool = True,
    init_system: Optional[str] = None,
    checkin_interval: int = 60,
    enrollment_ttl: int = 86400,
    nakon_dir: Optional[str] = None,
    vulndb_url: Optional[str] = None,
    snapshot: bool = True,
    seal: bool = True,
    skip_verify: bool = False,
    expect_total: Optional[int] = None,
    destroy_on_fail: bool = False,
    bootstrap_password: bool = False,
    bootstrap_timeout_s: float = 1800.0,
    pools_file: Optional[str] = None,
    pool_access_method: Optional[str] = None,
    pool_username: Optional[str] = None,
    pool_password: Optional[str] = None,
    pool_vm_count: Optional[int] = None,
    allow_rename_referenced_template: bool = False,
    clone_timeout_s: float = DEFAULT_CLONE_TIMEOUT_S,
    agent_timeout_s: float = DEFAULT_AGENT_TIMEOUT_S,
    ip_timeout_s: float = DEFAULT_IP_TIMEOUT_S,
    ssh_timeout_s: float = DEFAULT_SSH_TIMEOUT_S,
    shutdown_timeout_s: float = DEFAULT_SHUTDOWN_TIMEOUT_S,
    dry_run: bool = False,
    log: Callable = print,
) -> dict:
    """End-to-end automated Proxmox template build from a base/honor VMID."""
    if client is None:
        cfg = load_proxmox_config(env_file=proxmox_env)
        client = ProxmoxClient(cfg)

    source_vm = client.get_vm(from_vmid)
    if source_vm is None:
        raise ProxmoxBuildError(
            f"Source VM/template {from_vmid} was not found on Proxmox node {client.cfg.node}"
        )

    final_name = template_name or default_template_name(spec)
    scenario_name = (spec.scenario.get("scenario") or {}).get("name") or final_name
    plan = {
        "ok": True,
        "dry_run": dry_run,
        "scenario_name": scenario_name,
        "mode": spec.mode,
        "competition": competition,
        "from_vmid": int(from_vmid),
        "from_name": source_vm.get("name"),
        "template_name": final_name,
        "no_bundle": no_bundle,
        "snapshot": snapshot,
        "seal": seal,
        "pools_file": pools_file,
    }
    if dry_run:
        log(f"[proxmox-build] dry-run: would full-clone {from_vmid} "
            f"({source_vm.get('name')}) -> {final_name} "
            f"({'install-only' if no_bundle else 'plant+install'})")
        return plan

    # Validate and compile before allocating a VM.
    log(f"[proxmox-build] compiling {scenario_name} ({spec.mode}) locally...")
    compile_res = compile_box(
        spec,
        artifacts_dir=artifacts_dir,
        nakon_dir=nakon_dir,
        vulndb_url=vulndb_url,
        skip_bundle=no_bundle,
        log=log,
    )

    new_vmid = client.next_vmid()
    cand_name = f"huitz-build-{new_vmid}"
    log(f"[proxmox-build] full-cloning {from_vmid} ({source_vm.get('name')}) -> "
        f"VM {new_vmid} ({cand_name})...")
    client.clone_full(
        from_vmid, new_vmid, cand_name, storage=storage, timeout_s=clone_timeout_s
    )

    try:
        log(f"[proxmox-build] starting VM {new_vmid} and waiting for guest agent...")
        client.start_vm(new_vmid)
        client.wait_agent(new_vmid, timeout_s=agent_timeout_s)
        ip = client.wait_ip(new_vmid, timeout_s=ip_timeout_s)
        log(f"[proxmox-build] VM {new_vmid} booted at {ip}")

        if snapshot:
            log(f"[proxmox-build] taking clean snapshot '{DEFAULT_SNAPSHOT_NAME}'...")
            client.shutdown_vm(new_vmid, timeout_s=shutdown_timeout_s)
            client.snapshot_create(new_vmid, DEFAULT_SNAPSHOT_NAME)
            client.start_vm(new_vmid)
            client.wait_agent(new_vmid, timeout_s=agent_timeout_s)
            ip = client.wait_ip(new_vmid, timeout_s=ip_timeout_s)
            log(f"[proxmox-build] VM {new_vmid} restarted at {ip}")

        spec.provider = dict(spec.provider or {})
        spec.provider["host"] = ip
        ssh_port = int(spec.provider.get("port") or 22)
        if bootstrap_password:
            user = spec.provider.get("user")
            password = spec.provider.get("password")
            if not (user and password):
                raise ProxmoxBuildError(
                    "--bootstrap-password needs provider user and password "
                    "(--provider-user / --provider-password or the env vars)"
                )
            # A freshly booted Windows guest (especially a domain controller)
            # can reject set-user-password for the first minutes: the guest
            # agent answers before NETLOGON/SAM is ready ("the security
            # database has not been started").  Retry instead of failing the
            # whole build on a startup race.
            log(f"[proxmox-build] resetting guest password for {user} via qemu-ga...")
            deadline = time.monotonic() + bootstrap_timeout_s
            while True:
                try:
                    client.set_guest_password(new_vmid, user, password)
                    break
                except ProxmoxBuildError as exc:
                    if time.monotonic() >= deadline:
                        raise
                    log(f"[proxmox-build] guest not ready for password reset "
                        f"({str(exc)[-120:]}); retrying...")
                    time.sleep(20)
            time.sleep(5)
        log(f"[proxmox-build] waiting for SSH on {ip}:{ssh_port}...")
        wait_tcp(ip, ssh_port, timeout_s=ssh_timeout_s)

        plant_res = None
        if not no_bundle:
            log(f"[proxmox-build] planting vulnerabilities on {ip}...")
            plant_res = plant_box(spec, artifacts_dir=artifacts_dir, log=log)

        log(f"[proxmox-build] installing agent ({spec.mode}, competition={competition})...")
        install_res = install_box(
            spec,
            artifacts_dir=artifacts_dir,
            init_kind=init_system,
            checkin_interval_s=checkin_interval,
            enrollment_ttl_s=enrollment_ttl,
            competition_mode=competition,
            log=log,
        )

        log(f"[proxmox-build] verifying and running seal-prepare on {ip}...")
        provider, handle = _resolve_provider(spec.provider, None, log)
        try:
            seal_prep = prepare_seal(
                handle,
                spec,
                artifacts_dir,
                skip_verify=skip_verify,
                expect_total=expect_total,
                competition=competition,
                log=log,
            )
        finally:
            provider.stop(handle)

        if not seal_prep.get("ok"):
            raise ProxmoxBuildError(
                f"seal-prepare failed on VM {new_vmid} ({ip}): "
                + (seal_prep.get("reason") or "verify failed")
            )

        previous_renamed = None
        if seal:
            if snapshot:
                log(f"[proxmox-build] deleting snapshot '{DEFAULT_SNAPSHOT_NAME}'...")
                client.snapshot_delete(new_vmid, DEFAULT_SNAPSHOT_NAME)
            log(f"[proxmox-build] shutting down VM {new_vmid} for template seal...")
            client.shutdown_vm(new_vmid, timeout_s=shutdown_timeout_s)
            log(f"[proxmox-build] converting VM {new_vmid} to template...")
            client.convert_to_template(new_vmid)
            # Preserve any previous template with the same name for rollback.
            referenced = set()
            if pools_file and os.path.isfile(pools_file):
                try:
                    with open(pools_file, "r", encoding="utf-8") as f:
                        saved = yaml.safe_load(f.read()) or {}
                    for pool in (saved.get("scenarios") or {}).values():
                        if isinstance(pool, dict) and pool.get("template_vm_id") is not None:
                            referenced.add(str(pool["template_vm_id"]))
                    for vmid in (saved.get("templates") or {}).keys():
                        referenced.add(str(vmid))
                except (OSError, yaml.YAMLError):
                    referenced = set()
            for existing in client.list_vms():
                if (existing.get("name") == final_name
                        and int(existing.get("vmid", -1)) != new_vmid):
                    old_id = int(existing["vmid"])
                    if (str(old_id) in referenced
                            and not allow_rename_referenced_template):
                        raise ProxmoxBuildError(
                            f"prior template {old_id} is referenced by {pools_file}; "
                            "refusing to rename it automatically (use a distinct "
                            "--template-name or pass --allow-rename-referenced-template "
                            "after an owner-approved cutover)"
                        )
                    backup_name = f"{final_name}-prev-{old_id}"
                    log(f"[proxmox-build] renaming prior template {old_id} -> {backup_name}")
                    client.rename_vm(old_id, backup_name)
                    previous_renamed = {"vmid": old_id, "name": backup_name}
            client.rename_vm(new_vmid, final_name)
            scenario_meta = (spec.scenario.get("scenario") or {})
            description = template_description(
                scenario_name,
                scenario_meta.get("version"),
                compile_res.get("manifest_sha256"),
                compile_res.get("authoring_public_key_sha256"),
            )
            try:
                client.request(
                    "POST", f"/nodes/{client.cfg.node}/qemu/{int(new_vmid)}/config",
                    {"description": description},
                )
                log(f"[proxmox-build] stamped template {new_vmid} with its lineage description")
            except Exception as exc:  # never fail a sealed template over a label
                log(f"[proxmox-build] warning: could not stamp the template description: {exc}")
            log(f"[proxmox-build] sealed template {new_vmid} ({final_name})")

        pools_updated = None
        if pools_file:
            attestation = (template_attestation(compile_res)
                           if seal else None)
            if seal and attestation is None:
                log("[proxmox-build] warning: no compiled manifest available; "
                    "not recording template verification")
            pools_updated = update_pools_file(
                pools_file,
                scenario_name,
                new_vmid,
                access_method=pool_access_method,
                username=pool_username or spec.provider.get("user"),
                password=pool_password or spec.provider.get("password"),
                vm_count=pool_vm_count,
                attestation=attestation,
            )
            log(f"[proxmox-build] updated {pools_file} for {scenario_name} -> VMID {new_vmid}")

        return {
            "ok": True,
            "step": "proxmox-build",
            "vmid": new_vmid,
            "template_name": final_name if seal else cand_name,
            "sealed": seal,
            "ip": ip,
            "scenario_name": scenario_name,
            "mode": spec.mode,
            "competition": competition,
            "from_vmid": int(from_vmid),
            "previous_template": previous_renamed,
            "compile": compile_res,
            "plant": plant_res,
            "install": install_res,
            "seal_prepare": seal_prep,
            "pools_file_entry": pools_updated,
        }
    except Exception:
        if destroy_on_fail:
            log(f"[proxmox-build] --destroy-on-fail: destroying VM {new_vmid}...")
            try:
                client.destroy_vm(new_vmid)
            except Exception as cleanup_exc:
                log(f"[proxmox-build] warning: failed to destroy VM {new_vmid}: {cleanup_exc}")
        else:
            log(f"[proxmox-build] leaving VM {new_vmid} intact for inspection/rollback")
        raise
