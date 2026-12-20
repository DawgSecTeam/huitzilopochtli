"""Minimal stdlib client for workshop-vm-distribution's claim API. The engine
asks the portal to claim a VM and gets a Guacamole URL back; it never
receives Proxmox credentials."""
import json
import time
import urllib.error
import urllib.request
from typing import Optional


class WorkshopError(Exception):
    pass


#: The production portal sits behind Cloudflare, whose browser-integrity
#: check answers urllib's default "Python-urllib/x" User-Agent with HTTP 403
#: (error 1010). Identify the engine by name on every call.
USER_AGENT = "huitzilopochtli-engine/1.0"


def _call(base_url: str, method: str, path: str, body: Optional[dict] = None,
          timeout: float = 15.0, headers: Optional[dict] = None) -> dict:
    url = base_url.rstrip("/") + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    h = {"User-Agent": USER_AGENT}
    if data:
        h["Content-Type"] = "application/json"
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            try:
                return json.loads(raw) if raw else {}
            except ValueError as exc:
                raise WorkshopError(
                    f"workshop portal returned non-JSON response: {exc}"
                ) from exc
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except ValueError:
            parsed = {}
        detail = parsed.get("detail") if isinstance(parsed, dict) else None
        err = WorkshopError(detail or f"HTTP {exc.code}")
        err.status = exc.code
        raise err from exc
    except (urllib.error.URLError, OSError) as exc:
        raise WorkshopError(f"workshop portal unreachable: {exc}") from exc


def claim_vm(base_url: str, pool_code: str, *, code: Optional[str] = None,
             secret: Optional[str] = None, back_url: str = "",
             network: Optional[str] = None,
             timeout: float = 15.0) -> dict:
    """POST /api/claim. Returns {url,...} or {status:'provisioning',ticket}.
    
    With ``code`` and ``secret`` the claim is pre-bound: the portal keeps the
    one-time join code and runs ``huitz join`` in the guest when the player opens
    the VM link. ``open_url`` is the stable link; ``url`` the short-lived one.
    When ``network`` is supplied (for portals advertising team-network support),
    it asks the portal to attach the claimed VM to that isolated team network."""
    body: dict = {"code": pool_code}
    if network:
        body["network"] = network
    headers = None
    if code and secret:
        body["prebind"] = {"code": code, "back_url": back_url}
        headers = {"X-Huitz-Secret": secret}
    return _call(base_url, "POST", "/api/claim", body, timeout, headers)


def push_prebind(base_url: str, uid: str, code: str, *, secret: str,
                 back_url: str = "", timeout: float = 10.0) -> dict:
    return _call(base_url, "POST", "/api/prebind",
                 {"uid": uid, "code": code, "back_url": back_url},
                 timeout, headers={"X-Huitz-Secret": secret})


def release_vm(base_url: str, uid: str, timeout: float = 10.0) -> dict:
    return _call(base_url, "POST", "/api/release", {"uid": uid}, timeout)


def open_vm(base_url: str, uid: str, timeout: float = 45.0) -> dict:
    """Mint a console session without giving a browser the stable VM UID."""
    from urllib.parse import quote
    return _call(base_url, "POST", f"/api/open/{quote(uid, safe='')}", timeout=timeout)


def poll_ticket(base_url: str, ticket: str, *, secret: Optional[str] = None,
                timeout: float = 15.0) -> dict:
    """GET /api/redeem/<ticket>. The secret identifies the engine so its own
    polling is not counted against the portal's per-IP rate limit."""
    headers = {"X-Huitz-Secret": secret} if secret else None
    return _call(base_url, "GET", f"/api/redeem/{ticket}", timeout=timeout,
                 headers=headers)


def _admin_headers(admin_password: str) -> dict:
    import base64
    token = base64.b64encode(f"admin:{admin_password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


def list_pools(base_url: str, admin_password: str, timeout: float = 10.0) -> list:
    rows = _call(base_url, "GET", "/api/admin/pools", timeout=timeout,
                 headers=_admin_headers(admin_password))
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise WorkshopError("workshop returned an invalid pool listing")
    return rows


def portal_capabilities(base_url: str, admin_password: str,
                        timeout: float = 5.0) -> dict:
    """GET /api/admin/capabilities: detect optional portal features such as
    per-team network isolation. Older portals answer 404/405, which cleanly
    reports ``{"team_networks": False}``."""
    try:
        data = _call(base_url, "GET", "/api/admin/capabilities",
                     timeout=timeout, headers=_admin_headers(admin_password))
    except WorkshopError as exc:
        if getattr(exc, "status", None) in (404, 405, 501):
            return {"team_networks": False}
        raise
    if not isinstance(data, dict):
        return {"team_networks": False}
    features = data.get("features") if isinstance(data.get("features"), dict) else {}
    supported = bool(
        data.get("team_networks")
        or features.get("team_networks")
        or data.get("sdn")
    )
    out = dict(data)
    out["team_networks"] = supported
    return out


def create_team_network(base_url: str, admin_password: str, *,
                        competition_id: str, player_id: str,
                        team_name: str, network_id: Optional[str] = None,
                        timeout: float = 20.0) -> dict:
    """POST /api/admin/networks: ask a capable workshop portal to create (or
    return) a dynamically isolated Proxmox network for one team seat."""
    body: dict = {
        "competition_id": competition_id,
        "player_id": player_id,
        "team_name": team_name,
    }
    if network_id:
        body["network_id"] = network_id
    res = _call(base_url, "POST", "/api/admin/networks", body,
                timeout=timeout, headers=_admin_headers(admin_password))
    if not isinstance(res, dict) or not (res.get("network_id") or res.get("id")):
        raise WorkshopError("workshop portal returned an invalid network response")
    out = dict(res)
    out.setdefault("network_id", out.get("id"))
    return out


def delete_team_network(base_url: str, admin_password: str, network_id: str,
                        timeout: float = 20.0) -> None:
    """DELETE /api/admin/networks/<network_id>. A 404 means already gone."""
    from urllib.parse import quote
    try:
        _call(base_url, "DELETE",
              f"/api/admin/networks/{quote(str(network_id), safe='')}",
              timeout=timeout, headers=_admin_headers(admin_password))
    except WorkshopError as exc:
        if getattr(exc, "status", None) == 404:
            return
        raise


def competition_pool_name(slug: str) -> str:
    """The legacy per-competition pool name, and the reuse key for an
    operator-created pool of that name. The engine names the pools it
    provisions itself with engine.pools.managed_pool_name, which adds the
    competition id and lineup-entry id so two live competitions of the same
    scenario can never share (or steal) each other's pool."""
    return f"huitz-ranked-{slug}"


def find_pool_by_name(pools: list, name: str) -> Optional[dict]:
    for pool in pools:
        if isinstance(pool, dict) and pool.get("name") == name:
            return pool
    return None


def provision_pool(base_url: str, admin_password: str, slug: str, spec: dict,
                   timeout: float = 20.0,
                   pool_name: Optional[str] = None) -> dict:
    """POST /api/admin/provision: a dedicated pool for one competition, with
    field names passed through to the portal. The reply carries only the job id;
    the code is captured by re-listing pools by name. Callers that own the
    name (the admin pre-deploy and claim paths) pass ``pool_name`` -- the
    engine's managed name from ``engine.pools.managed_pool_name``; the
    ``huitz-ranked-<slug>`` default remains for the plain one-pool case."""
    name = pool_name or competition_pool_name(slug)
    missing = [key for key in ("template_vm_id", "template_vm_access_method",
                               "template_vm_username", "template_vm_password")
               if spec.get(key) in (None, "")]
    if missing:
        # A hand-edited pools file can reach here without authoring's
        # validation; name the missing key instead of surfacing a KeyError.
        raise WorkshopError(
            "the scenario's pool block is missing "
            + ", ".join(repr(key) for key in missing))
    body = {
        "pool_name": name,
        "group": spec.get("group") or "Challenge",
        "dispenser": bool(spec.get("dispenser", True)),
        "private": bool(spec.get("private", True)),
        "template_vm_id": spec["template_vm_id"],
        "template_vm_access_method": spec["template_vm_access_method"],
        "template_vm_username": spec["template_vm_username"],
        "template_vm_password": spec["template_vm_password"],
        "vm_count": spec.get("vm_count", 2),
        "guac_link_ttl_seconds": spec.get("guac_link_ttl_seconds", 7200),
    }
    before = {p.get("code") for p in list_pools(base_url, admin_password, timeout)
              if isinstance(p, dict)}
    result = _call(base_url, "POST", "/api/admin/provision", body, timeout,
                   headers=_admin_headers(admin_password))
    # Another engine call may create a same-named pool concurrently, and
    # the portal deletes a config whose provision job was refused. Prefer a
    # code this call did not see before the POST.
    after = list_pools(base_url, admin_password, timeout)
    found = next((p for p in after if isinstance(p, dict)
                  and p.get("name") == name and p.get("code") not in before),
                 None) or find_pool_by_name(after, name)
    if not found:
        raise WorkshopError(
            "the portal accepted the provision request but the pool did not appear")
    result["pool_code"] = found["code"]
    return result


def pool_snapshot(base_url: str, admin_password: str, pool_code: str,
                  timeout: float = 10.0) -> Optional[dict]:
    """One row from /api/admin/pools by code, or None if the pool is gone.

    Used by the admin pre-deploy path to report ``available``/``total`` while
    a provisioning job fills the pool. A missing pool is a normal answer (an
    ended competition deletes its config), not an error."""
    if not pool_code:
        return None
    for pool in list_pools(base_url, admin_password, timeout):
        if isinstance(pool, dict) and pool.get("code") == pool_code:
            return pool
    return None


def provision_more(base_url: str, admin_password: str, pool_code: str,
                   count: int, timeout: float = 20.0) -> dict:
    """POST /api/admin/redeploy: add ``count`` pre-provisioned clones to a pool.

    The portal provisions on a background job (10 clones at a time), so this
    returns the job reply; callers poll ``pool_snapshot`` for progress. The
    portal also records ``count`` as the pool's new ``vm_count``.
    """
    return _call(base_url, "POST", "/api/admin/redeploy",
                 {"code": pool_code, "count": int(count)}, timeout,
                 headers=_admin_headers(admin_password))


def delete_pool(base_url: str, admin_password: str, pool_code: str,
                timeout: float = 10.0) -> None:
    """DELETE /api/admin/pools/<code> (config only; release VMs separately).

    A 404 means the config is already gone; that is the desired end state, not
    a reason to keep the engine's pin alive forever.
    """
    try:
        _call(base_url, "DELETE", f"/api/admin/pools/{pool_code}",
              timeout=timeout, headers=_admin_headers(admin_password))
    except WorkshopError as exc:
        if getattr(exc, "status", None) == 404:
            return
        raise


def list_vms(base_url: str, admin_password: str, timeout: float = 15.0) -> list:
    """GET /api/admin/pool: every VM the portal knows about.

    Each entry carries {vmid, student_id, pool, claimed, expired, ...}. The
    engine uses this only to find the clones belonging to its own competition
    pool at teardown; it never selects a VM for a claim from this list.
    """
    rows = _call(base_url, "GET", "/api/admin/pool", timeout=timeout,
                 headers=_admin_headers(admin_password))
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise WorkshopError("workshop returned an invalid VM listing")
    return rows


def provision_is_running(base_url: str, admin_password: str, pool_code: str,
                         timeout: float = 10.0) -> bool:
    """The portal reports its active provision job ahead of any other job."""
    try:
        job = _call(base_url, "GET", "/api/admin/job", timeout=timeout,
                    headers=_admin_headers(admin_password))
    except WorkshopError as exc:
        if getattr(exc, "status", None) == 404:
            return False
        raise
    if not isinstance(job, dict):
        raise WorkshopError("workshop returned an invalid job")
    return (job.get("kind") == "provision" and job.get("status") == "running"
            and job.get("pool_code") == pool_code)


def extend_vms(base_url: str, admin_password: str, vmids, hours: int,
               timeout: float = 10.0) -> list:
    """POST /api/admin/extend for each VMID: the portal expires VMs on its own
    schedule regardless of the engine's run clocks. Best effort: one outcome per
    VMID, never raises."""
    ids = sorted({int(v) for v in vmids if v is not None})
    hours = int(hours)
    outcomes = []
    for vmid in ids:
        try:
            _call(base_url, "POST", "/api/admin/extend",
                  {"hours": hours, "vmid": vmid}, timeout,
                  headers=_admin_headers(admin_password))
            outcomes.append({"vmid": vmid, "ok": True})
        except WorkshopError as exc:
            outcomes.append({"vmid": vmid, "ok": False,
                             "detail": str(exc)[:200]})
    return outcomes


def _wait_job(base_url: str, admin_password: str, job_id: str, *,
              timeout: float, wait_s: float) -> dict:
    """Poll one portal admin job until it finishes or ``wait_s`` elapses.
    Returns the last snapshot; ``status`` is "done"/"error" when finished and
    still "running" on timeout (the caller keeps its freeze and retries)."""
    deadline = time.monotonic() + max(0.0, wait_s)
    job: dict = {}
    while True:
        job = _call(base_url, "GET", f"/api/admin/job/{job_id}", timeout,
                    headers=_admin_headers(admin_password))
        if not isinstance(job, dict):
            raise WorkshopError("workshop returned an invalid job")
        if job.get("status") in ("done", "error"):
            break
        if time.monotonic() >= deadline:
            job = dict(job)
            job["timed_out"] = True
            break
        time.sleep(1.0)
    return job


def pause_pool(base_url: str, admin_password: str, pool_code: str, *,
               mode: str = "suspend", todisk: bool = True,
               paused_at: Optional[float] = None,
               timeout: float = 30.0, wait_s: float = 180.0) -> dict:
    """POST /api/admin/pools/<code>/pause and wait for the cut job.

    The portal marks the pool paused immediately (claims/opens refused), then
    suspends/stops every VM and freezes claim expiry. ``mode`` is "suspend"
    (default; state preserved) or "stop"; ``todisk`` asks Proxmox to save the
    guest state to storage (a true cut that frees RAM)."""
    body = {"mode": mode, "todisk": bool(todisk)}
    if paused_at is not None:
        body["paused_at"] = float(paused_at)
    from urllib.parse import quote
    result = _call(base_url, "POST",
                   f"/api/admin/pools/{quote(pool_code, safe='')}/pause",
                   body, timeout, headers=_admin_headers(admin_password))
    job_id = result.get("job_id") if isinstance(result, dict) else None
    if not job_id:
        return result if isinstance(result, dict) else {}
    job = _wait_job(base_url, admin_password, str(job_id),
                    timeout=timeout, wait_s=wait_s)
    job["pool_code"] = pool_code
    job["paused_at"] = result.get("paused_at")
    return job


def resume_pool(base_url: str, admin_password: str, pool_code: str, *,
                paused_s: Optional[float] = None,
                timeout: float = 30.0, wait_s: float = 180.0) -> dict:
    """POST /api/admin/pools/<code>/resume and wait for the resume job.

    The portal resumes/starts every paused VM, extends claim expiry by the
    pause, clears its paused flag, and returns the job. The engine applies its
    own deadline/SLA accounting only after this reports done."""
    body: dict = {}
    if paused_s is not None:
        body["paused_s"] = float(paused_s)
    from urllib.parse import quote
    result = _call(base_url, "POST",
                   f"/api/admin/pools/{quote(pool_code, safe='')}/resume",
                   body, timeout, headers=_admin_headers(admin_password))
    job_id = result.get("job_id") if isinstance(result, dict) else None
    if not job_id:
        return result if isinstance(result, dict) else {}
    job = _wait_job(base_url, admin_password, str(job_id),
                    timeout=timeout, wait_s=wait_s)
    job["pool_code"] = pool_code
    return job


def destroy_vms(base_url: str, admin_password: str, vmids,
                timeout: float = 10.0, wait_s: float = 60.0) -> dict:
    """POST /api/admin/destroy (specific VMIDs) and wait for the teardown job:
    when this returns, the competition's own clones are gone (or status != "done"
    and the caller can retry)."""
    ids = [int(v) for v in vmids if v is not None]
    if not ids:
        return {"status": "done", "vmids": [], "job_id": None}
    # A busy portal leaves the pin pending. The caller resubmits only after
    # a fresh ownership listing because VMIDs can be reused between jobs.
    result = _call(base_url, "POST", "/api/admin/destroy",
                   {"mode": "specific", "vmids": ids}, timeout,
                   headers=_admin_headers(admin_password))
    job_id = result.get("job_id")
    if not job_id:
        return {"status": "done", "vmids": ids, "job_id": None}
    deadline = time.monotonic() + max(0.0, wait_s)
    job = {}
    while True:
        job = _call(base_url, "GET", f"/api/admin/job/{job_id}", timeout,
                    headers=_admin_headers(admin_password))
        if job.get("status") in ("done", "error"):
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(1.0)
    job["vmids"] = ids
    return job

