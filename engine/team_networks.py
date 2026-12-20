"""Per-team isolated Proxmox network orchestration.

Prefers the workshop portal API when the portal advertises team-network support;
falls back to the engine's direct Proxmox VE SDN API when it does not. All
network state is persisted in SQLite (``team_networks``) so reloads never orphan
dynamically created VNets and teardowns only delete networks owned by the
competition.
"""
import ipaddress
import json
import os
import threading
import time
from typing import Optional

from engine import pools, proxmox_networks, workshop
from engine.store import CompetitionRecord, PlayerRecord, Store, TeamNetworkRecord

ACCESS_CACHE_TTL_S = 30.0

_ACCESS_CACHE_LOCK = threading.Lock()
_ACCESS_CACHE: dict = {"key": None, "at": 0.0, "data": None}


def reset_cache() -> None:
    with _ACCESS_CACHE_LOCK:
        _ACCESS_CACHE["key"] = None
        _ACCESS_CACHE["at"] = 0.0
        _ACCESS_CACHE["data"] = None


def _env_cache_key() -> tuple:
    base, _secret = pools.config()
    pw = pools._admin_password()
    return (
        base,
        bool(pw),
        os.environ.get("HUITZILOPOCHTLI_PROXMOX_URL", ""),
        os.environ.get("HUITZILOPOCHTLI_PROXMOX_USER", ""),
        os.environ.get("HUITZILOPOCHTLI_PROXMOX_TOKEN_NAME", ""),
        bool(os.environ.get("HUITZILOPOCHTLI_PROXMOX_TOKEN_SECRET", "")),
        os.environ.get("HUITZILOPOCHTLI_PROXMOX_NODE", ""),
        os.environ.get("HUITZILOPOCHTLI_PROXMOX_SDN_ZONE", ""),
        os.environ.get("HUITZILOPOCHTLI_TEAM_NETWORK_NIC", ""),
        os.environ.get("HUITZILOPOCHTLI_PROXMOX_SDN_SUBNET_CIDR", ""),
    )


def access_status(*, force_refresh: bool = False) -> dict:
    """Determine which backend (portal vs engine Proxmox API) can manage dynamic
    per-team networks right now, and whether the configured key has access.

    Cached briefly so the admin dashboard never stalls on Proxmox/portal latency;
    never raises.
    """
    now = time.time()
    cache_key = _env_cache_key()
    if not force_refresh:
        with _ACCESS_CACHE_LOCK:
            if (_ACCESS_CACHE["data"] is not None
                    and _ACCESS_CACHE["key"] == cache_key
                    and now - _ACCESS_CACHE["at"] < ACCESS_CACHE_TTL_S):
                return dict(_ACCESS_CACHE["data"])

    base, _secret = pools.config()
    password = pools._admin_password()
    portal_supported = False
    portal_error = None
    if base and password:
        try:
            caps = workshop.portal_capabilities(base, password, timeout=3.0)
            portal_supported = bool(caps.get("team_networks"))
        except workshop.WorkshopError as exc:
            portal_error = str(exc)[:200]

    if portal_supported:
        cfg = proxmox_networks.load_config()
        result = {
            "backend": "portal",
            "portal_supported": True,
            "portal_error": None,
            "proxmox_configured": cfg is not None,
            "ready": True,
            "status": "portal_ready",
            "zone": None,
            "zone_type": None,
            "nic": "portal",
            "token_id": None,
            "permissions": {},
            "missing_permissions": [],
            "error": None,
            "checked_at": now,
        }
    else:
        pve = proxmox_networks.check_proxmox_access(timeout_s=4.0)
        result = dict(pve)
        result["portal_supported"] = False
        result["portal_error"] = portal_error

    with _ACCESS_CACHE_LOCK:
        _ACCESS_CACHE["key"] = cache_key
        _ACCESS_CACHE["at"] = now
        _ACCESS_CACHE["data"] = dict(result)
    return result


def blocker_message(status: Optional[dict] = None) -> Optional[str]:
    """Why a competition with ``separate_team_networks`` cannot run, or None."""
    info = status if status is not None else access_status()
    if info.get("ready"):
        return None
    if info.get("error"):
        return info["error"]
    return (
        "Separate team networks require either a workshop portal with team-network "
        "support or configured Proxmox VE API credentials (HUITZILOPOCHTLI_PROXMOX_*) "
        "with SDN.Audit, SDN.Allocate, SDN.Use, VM.Audit, and VM.Config.Network."
    )


def ensure_team_network(store: Store, comp: CompetitionRecord,
                        player: PlayerRecord) -> Optional[TeamNetworkRecord]:
    """Ensure ``player`` has a dynamically created isolated network in ``comp``.

    All boxes in a multi-box lineup for the same seat share this single network.
    """
    if not comp or not getattr(comp, "separate_team_networks", False):
        return None
    with pools.portal_operation(comp.id) as allowed, pools._player_lock(player.player_id):
        if not allowed:
            raise proxmox_networks.ProxmoxNetworkError(
                "the competition's resources are being cleaned up"
            )
        existing = store.get_team_network(comp.id, player.player_id)
        if existing is not None and existing.status == "ready":
            return existing

        status = access_status()
        if status.get("backend") == "portal" and status.get("ready"):
            rec = _ensure_via_portal(store, comp, player, existing)
            if rec is not None:
                return rec
            # Portal advertised support earlier but answered 404/405/501 at
            # runtime: invalidate capability cache and try Proxmox fallback.
            reset_cache()
            status = access_status(force_refresh=True)

        if status.get("backend") == "proxmox" and status.get("ready"):
            return _ensure_via_proxmox(store, comp, player, existing, status)

        msg = blocker_message(status) or "team network backend unavailable"
        store.add_audit(
            "system", "team_network_error", comp.id, player.player_id,
            details_json=json.dumps({"error": msg[:300], "stage": "ensure"}),
        )
        raise proxmox_networks.ProxmoxNetworkError(msg)


def _ensure_via_portal(store: Store, comp: CompetitionRecord,
                       player: PlayerRecord,
                       existing: Optional[TeamNetworkRecord]) -> Optional[TeamNetworkRecord]:
    base, _secret = pools.config()
    password = pools._admin_password()
    try:
        res = workshop.create_team_network(
            base, password,
            competition_id=comp.id,
            player_id=player.player_id,
            team_name=player.display_name,
            network_id=existing.network_id if existing else None,
        )
    except workshop.WorkshopError as exc:
        if getattr(exc, "status", None) in (404, 405, 501):
            return None
        store.add_audit(
            "system", "team_network_error", comp.id, player.player_id,
            details_json=json.dumps({"backend": "portal", "error": str(exc)[:300]}),
        )
        raise proxmox_networks.ProxmoxNetworkError(str(exc)) from exc

    nid = str(res["network_id"])
    rec = store.upsert_team_network(
        nid, comp.id, player.player_id, "portal",
        zone=res.get("zone"),
        tag=res.get("tag"),
        subnet=res.get("subnet"),
        nic=str(res.get("nic") or "portal"),
        status="ready",
        error=None,
    )
    store.add_audit(
        "system", "team_network_created", comp.id, player.player_id,
        details_json=json.dumps({
            "network_id": nid, "backend": "portal",
            "zone": rec.zone, "tag": rec.tag, "subnet": rec.subnet,
        }),
    )
    return rec


def _ensure_via_proxmox(store: Store, comp: CompetitionRecord,
                        player: PlayerRecord,
                        existing: Optional[TeamNetworkRecord],
                        status: dict) -> TeamNetworkRecord:
    cfg = proxmox_networks.load_config()
    if cfg is None:
        raise proxmox_networks.ProxmoxNetworkError(
            "Proxmox API credentials are not configured."
        )
    api = proxmox_networks.ProxmoxApiClient(cfg)
    active_rows = store.list_active_team_networks()
    try:
        live_vnets = api.list_sdn_vnets()
    except proxmox_networks.ProxmoxNetworkError as exc:
        store.add_audit(
            "system", "team_network_error", comp.id, player.player_id,
            details_json=json.dumps({"backend": "proxmox", "error": str(exc)[:300]}),
        )
        raise

    used_ids = ({r.network_id for r in active_rows}
                | {str(v.get("vnet")) for v in live_vnets if v.get("vnet")})
    used_tags = ({r.tag for r in active_rows if r.tag is not None}
                 | {int(v["tag"]) for v in live_vnets
                    if v.get("tag") is not None and str(v.get("tag")).isdigit()})
    used_subnets = {r.subnet for r in active_rows if r.subnet}

    zone_type = status.get("zone_type") or "simple"
    if existing and existing.network_id and existing.backend == "proxmox":
        vnet_id = existing.network_id
    else:
        vnet_id = proxmox_networks.generate_vnet_id(used_ids)

    tag = existing.tag if (existing and existing.tag is not None) else None
    if tag is None and zone_type in proxmox_networks.SDN_TAG_ZONES:
        tag = proxmox_networks.allocate_tag(used_tags, cfg.tag_start, cfg.tag_end)

    subnet = existing.subnet if (existing and existing.subnet) else None
    gateway = None
    if subnet:
        try:
            gateway = str(next(ipaddress.ip_network(subnet, strict=False).hosts()))
        except (ValueError, StopIteration):
            gateway = None
    elif cfg.subnet_cidr:
        subnet, gateway = proxmox_networks.allocate_subnet(
            cfg.subnet_cidr, cfg.subnet_prefix, used_subnets
        )

    # Persist ownership BEFORE touching Proxmox so an interrupted create is
    # still tracked and cleaned up on teardown.
    rec = store.upsert_team_network(
        vnet_id, comp.id, player.player_id, "proxmox",
        zone=cfg.sdn_zone, tag=tag, subnet=subnet, nic=cfg.nic,
        status="pending", error=None,
    )
    try:
        proxmox_networks.create_team_vnet(
            cfg, comp_id=comp.id, player_id=player.player_id,
            vnet_id=vnet_id, zone_type=zone_type, tag=tag,
            subnet=subnet, gateway=gateway, client=api,
        )
    except proxmox_networks.ProxmoxNetworkError as exc:
        store.update_team_network(vnet_id, status="error", error=str(exc)[:300])
        store.add_audit(
            "system", "team_network_error", comp.id, player.player_id,
            details_json=json.dumps({
                "network_id": vnet_id, "backend": "proxmox",
                "error": str(exc)[:300],
            }),
        )
        raise

    store.update_team_network(vnet_id, status="ready", error=None)
    store.add_audit(
        "system", "team_network_created", comp.id, player.player_id,
        details_json=json.dumps({
            "network_id": vnet_id, "backend": "proxmox",
            "zone": cfg.sdn_zone, "tag": tag, "subnet": subnet, "nic": cfg.nic,
        }),
    )
    return store.get_team_network(comp.id, player.player_id) or rec


def _resolve_slot_vmid(store: Store, comp: CompetitionRecord, slot,
                       claim_result: Optional[dict] = None) -> tuple:
    """Resolve ``(vmid, node)`` for a claimed slot without guessing on ambiguity."""
    if slot.claim_vmid is not None:
        return int(slot.claim_vmid), None
    if isinstance(claim_result, dict) and claim_result.get("vmid") is not None:
        try:
            return int(claim_result["vmid"]), claim_result.get("node")
        except (TypeError, ValueError):
            pass

    base, _secret = pools.config()
    password = pools._admin_password()
    if not base or not password:
        return None, None
    try:
        vms = workshop.list_vms(base, password, timeout=10.0)
    except workshop.WorkshopError:
        return None, None

    uid = slot.claim_uid
    if uid:
        for vm in vms:
            if not isinstance(vm, dict) or vm.get("vmid") is None:
                continue
            if uid in (vm.get("uid"), vm.get("claim_uid"), vm.get("student_id"), vm.get("id")):
                return int(vm["vmid"]), vm.get("node")

    # Fallback when the portal omits uid on /api/admin/pool: match ONLY if
    # there is a single claimed VM in this slot's pool not yet owned by any
    # other active slot in the competition. Never guess when ambiguous.
    multi = pools.is_multi(store, comp)
    pool_code, pool_name = pools._pool_pin(store, comp, slot.scenario_name, multi)
    if not pool_code and not pool_name:
        return None, None
    import re
    student_re = re.compile(re.escape(pool_name) + r"-\d+\Z") if pool_name else None
    already_claimed = store.claimed_vmids_for_competition(comp.id)
    candidates = []
    for vm in vms:
        if not isinstance(vm, dict) or vm.get("vmid") is None:
            continue
        if not vm.get("claimed"):
            continue
        if not pools._vm_in_pool(vm, pool_code, pool_name, student_re):
            continue
        vid = int(vm["vmid"])
        if vid not in already_claimed:
            candidates.append((vid, vm.get("node")))
    if len(candidates) == 1:
        return candidates[0]
    return None, None


def attach_slot_network(store: Store, comp: CompetitionRecord,
                        player: PlayerRecord, slot=None, *,
                        claim_result: Optional[dict] = None) -> dict:
    """Attach one claimed VM slot to its team's isolated Proxmox network."""
    if not comp or not getattr(comp, "separate_team_networks", False):
        return {"ok": True, "skipped": True}
    if slot is None:
        slot = store.get_run_slot(player.player_id, comp.scenario_name)
    else:
        slot = store.get_run_slot(player.player_id, slot.scenario_name)
    if slot is None or slot.box_released_at is not None or slot.status == "removed":
        return {"ok": True, "skipped": True}
    if slot.network_attached_at is not None:
        return {"ok": True, "already_attached": True}

    try:
        net = ensure_team_network(store, comp, player)
    except proxmox_networks.ProxmoxNetworkError as exc:
        store.update_run_slot(slot.slot_id, network_error=str(exc)[:300])
        return {"ok": False, "error": str(exc)}
    if net is None:
        return {"ok": True, "skipped": True}

    if net.backend == "portal":
        store.update_run_slot(
            slot.slot_id,
            network_attached_at=time.time(),
            network_error=None,
        )
        return {"ok": True, "backend": "portal", "network_id": net.network_id}

    cfg = proxmox_networks.load_config()
    if cfg is None:
        msg = "Proxmox API credentials are not configured."
        store.update_run_slot(slot.slot_id, network_error=msg)
        return {"ok": False, "error": msg}

    vmid, node = _resolve_slot_vmid(store, comp, slot, claim_result=claim_result)
    if vmid is None:
        msg = "Could not identify Proxmox VMID for claimed VM; will retry automatically."
        store.update_run_slot(slot.slot_id, network_error=msg)
        return {"ok": False, "error": msg}

    store.update_run_slot(slot.slot_id, claim_vmid=vmid)
    try:
        with pools.portal_operation(comp.id) as allowed:
            if not allowed:
                return {"ok": False, "error": "competition is being cleaned up"}
            res = proxmox_networks.attach_vm_to_vnet(
                cfg, vmid, net.network_id, nic=net.nic, node=node,
            )
    except proxmox_networks.ProxmoxNetworkError as exc:
        store.update_run_slot(slot.slot_id, network_error=str(exc)[:300])
        store.add_audit(
            "system", "team_network_error", comp.id, player.player_id,
            details_json=json.dumps({
                "network_id": net.network_id, "vmid": vmid,
                "scenario": slot.scenario_name, "error": str(exc)[:300],
            }),
        )
        return {"ok": False, "error": str(exc)}

    store.update_run_slot(
        slot.slot_id,
        claim_vmid=vmid,
        network_attached_at=time.time(),
        network_error=None,
    )
    store.add_audit(
        "system", "team_network_attached", comp.id, player.player_id,
        details_json=json.dumps({
            "network_id": net.network_id, "vmid": vmid,
            "nic": res["nic"], "scenario": slot.scenario_name,
        }),
    )
    return {"ok": True, "backend": "proxmox", "network_id": net.network_id,
            "vmid": vmid, "nic": res["nic"]}


def _player_has_active_vms(store: Store, comp_id: str, player_id: str) -> bool:
    slots = store.list_run_slots(player_id)
    for s in slots:
        if s.status != "removed" and (s.claim_uid or s.claim_ticket
                                      or (s.box_id and s.box_released_at is None)):
            return True
    player = store.get_player(player_id)
    if player is not None and player.status != "removed":
        if player.claim_uid or player.claim_ticket:
            return True
        if not slots and player.box_id and player.box_released_at is None:
            return True
    # Queued releases for a removed player may still be destroying the VM.
    if store.queued_workshop_releases(comp_id) or store.queued_workshop_tickets(comp_id):
        return True
    return False


def cleanup_team_network(store: Store, comp_id: str, player_id: str) -> bool:
    """Tear down one team's dynamic network once all of its VMs are released."""
    net = store.get_team_network(comp_id, player_id)
    if net is None or net.status == "deleted":
        return True
    if _player_has_active_vms(store, comp_id, player_id):
        return False

    store.update_team_network(net.network_id, status="deleting")
    if net.backend == "portal":
        base, _secret = pools.config()
        password = pools._admin_password()
        if not base or not password:
            return False
        try:
            workshop.delete_team_network(base, password, net.network_id)
        except workshop.WorkshopError as exc:
            store.update_team_network(net.network_id, error=str(exc)[:300])
            return False
    else:
        cfg = proxmox_networks.load_config()
        if cfg is None:
            return False
        res = proxmox_networks.delete_team_vnets(
            cfg, [(net.network_id, comp_id, player_id)],
        )
        if net.network_id not in res["deleted"]:
            err = res["errors"].get(net.network_id, "VNet deletion pending")
            store.update_team_network(net.network_id, error=str(err)[:300])
            return False

    store.update_team_network(
        net.network_id, status="deleted", deleted_at=time.time(), error=None,
    )
    store.add_audit(
        "system", "team_network_deleted", comp_id, player_id,
        details_json=json.dumps({
            "network_id": net.network_id, "backend": net.backend,
        }),
    )
    return True


def cleanup_competition_networks(store: Store, comp_id: str) -> dict:
    """Tear down every dynamic team network owned by an ended competition.

    Called AFTER all competition VMs have been released/destroyed. Batches all
    Proxmox SDN deletions into a single ``PUT /cluster/sdn`` reload.
    """
    rows = store.list_team_networks(comp_id, include_deleted=False)
    if not rows:
        return {"deleted": 0, "pending": False}

    portal_rows = [r for r in rows if r.backend == "portal"]
    proxmox_rows = [r for r in rows if r.backend != "portal"]
    deleted = 0
    pending = False
    now = time.time()

    if portal_rows:
        base, _secret = pools.config()
        password = pools._admin_password()
        if not base or not password:
            pending = True
        else:
            for r in portal_rows:
                store.update_team_network(r.network_id, status="deleting")
                try:
                    workshop.delete_team_network(base, password, r.network_id)
                except workshop.WorkshopError as exc:
                    store.update_team_network(r.network_id, error=str(exc)[:300])
                    pending = True
                else:
                    store.update_team_network(
                        r.network_id, status="deleted", deleted_at=now, error=None,
                    )
                    store.add_audit(
                        "system", "team_network_deleted", comp_id, r.player_id,
                        details_json=json.dumps({
                            "network_id": r.network_id, "backend": "portal",
                        }),
                    )
                    deleted += 1

    if proxmox_rows:
        cfg = proxmox_networks.load_config()
        if cfg is None:
            pending = True
        else:
            for r in proxmox_rows:
                store.update_team_network(r.network_id, status="deleting")
            targets = [(r.network_id, comp_id, r.player_id) for r in proxmox_rows]
            res = proxmox_networks.delete_team_vnets(cfg, targets)
            deleted_set = set(res["deleted"])
            for r in proxmox_rows:
                if r.network_id in deleted_set:
                    store.update_team_network(
                        r.network_id, status="deleted", deleted_at=now, error=None,
                    )
                    store.add_audit(
                        "system", "team_network_deleted", comp_id, r.player_id,
                        details_json=json.dumps({
                            "network_id": r.network_id, "backend": "proxmox",
                        }),
                    )
                    deleted += 1
                else:
                    err = res["errors"].get(r.network_id, "VNet deletion pending")
                    store.update_team_network(r.network_id, error=str(err)[:300])
                    pending = True

    return {"deleted": deleted, "pending": pending}
