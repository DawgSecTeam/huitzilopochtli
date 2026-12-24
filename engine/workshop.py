"""Minimal stdlib client for workshop-vm-distribution's claim API. The engine
asks the portal to claim a VM and gets a Guacamole URL back; it never
receives Proxmox credentials."""
import ipaddress
import json
import os
import queue
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional


class WorkshopError(Exception):
    pass


class WorkshopTimeout(WorkshopError):
    """The portal did not answer within the call's deadline. The portal may
    still finish the requested job server-side, so callers that can re-attach
    (open_vm_wait) treat this as retryable."""


#: The production portal sits behind Cloudflare, whose browser-integrity
#: check answers urllib's default "Python-urllib/x" User-Agent with HTTP 403
#: (error 1010). Identify the engine by name on every call.
USER_AGENT = "huitzilopochtli-engine/1.0"
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_MAX_JSON_DEPTH = 128

# Keep the original callable so tests and embedders can monkeypatch urlopen
# without also having to provide a complete OpenerDirector.  Real calls use a
# private opener below; monkeypatched calls retain their original contract.
_STDLIB_URLOPEN = urllib.request.urlopen


def _origin(url: str) -> tuple:
    """Return a normalized ``(scheme, hostname, port)`` origin tuple."""
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except (TypeError, ValueError):
        return ("", "", None)
    scheme = parsed.scheme.lower()
    if port is None:
        port = {"https": 443, "http": 80}.get(scheme)
    return (scheme, (parsed.hostname or "").lower(), port)


def _loopback(hostname: Optional[str]) -> bool:
    if not hostname:
        return False
    if hostname.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _local_development_host(hostname: Optional[str]) -> bool:
    """Retain the conventional local ``portal`` hostname used by deployers.

    A single-label hostname is not a public Internet origin.  In particular,
    the development portal is commonly addressed as ``http://portal``; keep
    that local alias without opening HTTP to arbitrary DNS names.
    """
    return bool(hostname and hostname.lower() == "portal")


def _configured_origins(variable: str) -> set:
    return {item.strip().lower() for item in
            os.environ.get(variable, "").split(",") if item.strip()}


def _validate_base_url(base_url: str) -> None:
    try:
        parsed = urllib.parse.urlsplit(base_url)
        parsed.port
    except ValueError as exc:
        raise WorkshopError(f"invalid workshop portal URL: {exc}") from exc
    origin = _origin(base_url)
    allowed = origin in {
        _origin(item) for item in
        _configured_origins("HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS")
    }
    if (parsed.scheme not in ("https", "http") or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment
            or (parsed.scheme == "http"
                and not _loopback(parsed.hostname)
                and not _local_development_host(parsed.hostname)
                and not allowed)):
        raise WorkshopError(
            "workshop portal URL must use HTTPS, loopback, or an explicitly "
            "allowed origin")


def valid_console_url(base_url: str, value) -> bool:
    """Allow portal console links only on the portal or a configured origin."""
    if not isinstance(value, str) or any(
            ord(ch) < 32 or 0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        # Reject lone UTF-16 surrogates before a Location header is encoded.
        return False
    try:
        parsed = urllib.parse.urlsplit(value)
        parsed.port
    except ValueError:
        return False
    if (parsed.scheme not in ("https", "http") or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.fragment):
        return False
    base_origin = _origin(base_url)
    configured = [_origin(item) for item in
                  _configured_origins("HUITZILOPOCHTLI_CONSOLE_ALLOWED_ORIGINS")]
    allowed = {base_origin, *configured}
    origin = _origin(value)
    if origin not in allowed:
        return False
    workshop_origins = {
        _origin(item) for item in
        _configured_origins("HUITZILOPOCHTLI_WORKSHOP_ALLOWED_ORIGINS")
    }
    allowed_http = {item for item in configured if item[0] == "http"}
    # An explicitly allowed (or loopback) HTTP portal is itself a safe console
    # origin; otherwise a non-loopback HTTP base would reject its own link.
    if base_origin[0] == "http" and (
            _loopback(base_origin[1]) or base_origin in workshop_origins):
        allowed_http.add(base_origin)
    return (parsed.scheme == "https" or _loopback(parsed.hostname)
            or origin in allowed_http)


def _json_object(raw: str):
    def reject_constant(value):
        raise ValueError(f"non-finite JSON number {value}")

    value = json.loads(raw, parse_constant=reject_constant)
    if not isinstance(value, (dict, list)):
        raise ValueError("JSON response must be an object or array")
    # Iterative so deeply nested hostile JSON cannot recurse during validation.
    stack = [(value, 1)]
    while stack:
        current, level = stack.pop()
        children = []
        if isinstance(current, dict):
            children = list(current.values())
        elif isinstance(current, list):
            children = current
        for child in children:
            if isinstance(child, (dict, list)):
                if level >= _MAX_JSON_DEPTH:
                    raise ValueError("JSON nesting is too deep")
                stack.append((child, level + 1))
    return value


def _require_dict(value, operation: str) -> dict:
    """Require the object shape consumed by a portal API operation."""
    if not isinstance(value, dict):
        raise WorkshopError(f"workshop returned an invalid {operation} response")
    return value


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise WorkshopTimeout("workshop portal request timed out")
    return remaining


def _check_deadline(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise WorkshopTimeout("workshop portal request timed out")


def _set_response_timeout(resp, deadline: float) -> None:
    """Bound each socket operation by the *remaining* total deadline.

    urllib's timeout is a per-socket-operation timeout.  Updating the socket
    before every read is what makes a drip-fed response obey the total budget
    rather than getting a fresh timeout for every packet.
    """
    try:
        resp.fp.raw._sock.settimeout(_remaining(deadline))
    except (AttributeError, OSError, ValueError):
        # Test doubles and some HTTPResponse implementations do not expose the
        # underlying socket.  The deadline is still checked between reads.
        pass


def _read_up_to(resp, limit: int, deadline: float) -> bytes:
    """Read at most ``limit`` bytes while checking the total deadline.

    A sized read is attempted first for real HTTP responses.  The no-argument
    fallback keeps compatibility with the small response doubles used by the
    existing claims tests; that fallback is deliberately read only once.
    """
    chunks = []
    total = 0
    while total < limit:
        _check_deadline(deadline)
        _set_response_timeout(resp, deadline)
        try:
            chunk = resp.read(min(65536, limit - total))
        except TypeError:
            chunk = resp.read()
            if chunk:
                chunks.append(chunk)
                total += len(chunk)
            break
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)[:limit]


class _WorkshopRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject unsafe redirects and give every redirect the remaining budget."""

    def __init__(self, portal_origin: tuple, deadline: float):
        self._portal_origin = portal_origin
        self._deadline = deadline

    @staticmethod
    def _strip_credentials(req) -> None:
        # HTTPRedirectHandler copies request headers by default.  Do not let a
        # redirect (including a same-origin one) replay either credential.
        for container in (req.headers, req.unredirected_hdrs):
            for key in list(container):
                if key.lower() in ("authorization", "x-portal-secret"):
                    del container[key]

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is None:
            return None
        if _origin(new.full_url) != self._portal_origin:
            try:
                fp.close()
            except OSError:
                pass
            raise WorkshopError("workshop portal returned an unsafe redirect")
        self._strip_credentials(new)
        return new

    def _error(self, req, fp, code, msg, headers):
        # A POST must never be silently changed to a GET by a redirect.  Let
        # the normal HTTPError path attach the status and bounded error body.
        if req.get_method() == "POST":
            raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)
        # HTTPRedirectHandler passes req.timeout to the next opener.open();
        # refresh it so redirects share one deadline rather than renewing it.
        req.timeout = _remaining(self._deadline)
        return super().http_error_302(req, fp, code, msg, headers)

    # These are aliases in HTTPRedirectHandler, so overriding only
    # http_error_302 would leave 301/303/307/308 using the stdlib behavior.
    http_error_301 = _error
    http_error_302 = _error
    http_error_303 = _error
    http_error_307 = _error
    http_error_308 = _error


def _open_request(req, timeout: float, handler: _WorkshopRedirectHandler):
    # Preserve monkeypatched urlopen compatibility.  With the stdlib callable,
    # use our opener so the redirect policy is actually enforced.
    if urllib.request.urlopen is _STDLIB_URLOPEN:
        return urllib.request.build_opener(handler).open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def _call_sync(base_url: str, method: str, path: str, body: Optional[dict] = None,
               timeout: float = 15.0, headers: Optional[dict] = None):
    _validate_base_url(base_url)
    url = base_url.rstrip("/") + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    h = {"User-Agent": USER_AGENT}
    if data:
        h["Content-Type"] = "application/json"
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    deadline = time.monotonic() + max(0.001, timeout)
    handler = _WorkshopRedirectHandler(_origin(url), deadline)
    try:
        with _open_request(req, timeout, handler) as resp:
            _check_deadline(deadline)
            final_url = resp.geturl() if hasattr(resp, "geturl") else url
            if _origin(final_url) != _origin(url) or (data is not None
                                                       and final_url != url):
                raise WorkshopError(
                    "workshop portal returned an unsafe redirect")
            try:
                response_headers = getattr(resp, "headers", None)
                length = (response_headers.get("Content-Length")
                          if response_headers is not None else None)
                parsed_length = int(length) if length is not None else None
                if parsed_length is not None and parsed_length < 0:
                    raise ValueError("negative Content-Length")
            except (TypeError, ValueError, OverflowError) as exc:
                raise WorkshopError(
                    f"workshop portal returned invalid Content-Length: {length}"
                ) from exc
            if parsed_length is not None and parsed_length > MAX_RESPONSE_BYTES:
                raise WorkshopError("workshop portal response is too large")
            payload = _read_up_to(resp, MAX_RESPONSE_BYTES + 1, deadline)
            if len(payload) > MAX_RESPONSE_BYTES:
                raise WorkshopError("workshop portal response is too large")
            _check_deadline(deadline)
            try:
                result = _json_object(payload.decode("utf-8")) if payload else {}
            except (ValueError, RecursionError) as exc:
                raise WorkshopError(
                    f"workshop portal returned invalid JSON: {exc}") from exc
            _check_deadline(deadline)
            return result
    except urllib.error.HTTPError as exc:
        try:
            raw = _read_up_to(exc, 65537, deadline).decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as read_exc:
            raise WorkshopError(
                f"workshop portal unreachable: {read_exc}") from read_exc
        try:
            parsed = _json_object(raw) if raw else {}
        except (ValueError, RecursionError):
            parsed = {}
        detail = parsed.get("detail") if isinstance(parsed, dict) else None
        err = WorkshopError(detail or f"HTTP {exc.code}")
        err.status = exc.code
        raise err from exc
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError):
            raise WorkshopTimeout("workshop portal request timed out") from exc
        raise WorkshopError(f"workshop portal unreachable: {exc}") from exc


def _call(base_url: str, method: str, path: str, body: Optional[dict] = None,
          timeout: float = 15.0, headers: Optional[dict] = None):
    """Run one portal exchange with a wall-clock deadline for the whole call.

    Socket timeouts alone are not a total deadline: a peer can trickle bytes
    before each individual socket timeout expires.  The worker is daemonized so
    a slow portal cannot keep the engine process alive after this call has
    timed out, and its result is handed back through a one-slot queue.
    """
    completed = queue.Queue(maxsize=1)

    def run() -> None:
        try:
            completed.put((True, _call_sync(base_url, method, path, body,
                                            timeout, headers)))
        except BaseException as exc:  # hand exceptions across the thread boundary
            completed.put((False, exc))

    worker = threading.Thread(target=run, name="huitz-workshop-call", daemon=True)
    worker.start()
    try:
        ok, value = completed.get(timeout=max(0.001, timeout))
    except queue.Empty as exc:
        raise WorkshopError("workshop portal request timed out") from exc
    if ok:
        return value
    raise value


#: The portal authenticates trusted callers (prebind, rate-limit exemption)
#: with this header; the value is the portal's PORTAL_API_SECRET.
SECRET_HEADER = "X-Portal-Secret"


def claim_vm(base_url: str, pool_code: str, *, code: Optional[str] = None,
             secret: Optional[str] = None, back_url: str = "",
             timeout: float = 15.0) -> dict:
    """POST /api/claim. Returns {url,...} or {status:'provisioning',ticket}.
    
    With ``code`` and ``secret`` the claim is pre-bound: the portal keeps the
    one-time join code and runs its configured join command in the guest when
    the player opens the VM link. ``open_url`` is the stable link; ``url`` the
    short-lived one. The claim gets the pool's lifetime; the engine keeps a
    bound box alive by renewing its lease (``lease_vms``)."""
    body: dict = {"code": pool_code}
    headers = None
    if code and secret:
        body["prebind"] = {"code": code, "back_url": back_url}
        headers = {SECRET_HEADER: secret}
    result = _call(base_url, "POST", "/api/claim", body, timeout, headers)
    return _require_dict(result, "claim")


def push_prebind(base_url: str, uid: str, code: str, *, secret: str,
                 back_url: str = "", timeout: float = 10.0) -> dict:
    result = _call(base_url, "POST", "/api/prebind",
                   {"uid": uid, "code": code, "back_url": back_url},
                   timeout, headers={SECRET_HEADER: secret})
    return _require_dict(result, "prebind")


def release_vm(base_url: str, uid: str, timeout: float = 10.0) -> dict:
    result = _call(base_url, "POST", "/api/release", {"uid": uid}, timeout)
    return _require_dict(result, "release")


def open_vm(base_url: str, uid: str, timeout: float = 45.0,
            secret: Optional[str] = None) -> dict:
    """Mint a console session without giving a browser the stable VM UID."""
    from urllib.parse import quote
    headers = {SECRET_HEADER: secret} if secret else None
    result = _call(base_url, "POST", f"/api/open/{quote(uid, safe='')}",
                   timeout=timeout, headers=headers)
    return _require_dict(result, "open")


#: Total budget for one console open. The portal answers 503 "still starting"
#: after its own ~40 s wait, but a first claim on a freshly provisioned
#: Windows pool -- clone boot plus the in-guest prebind join -- can outlast a
#: single wait. Repeat POSTs re-attach to the portal's running open job, so
#: each retry buys another wait on the same job. The budget must cover the
#: portal's worst-case open job with headroom: the qga boot wait
#: (guest.py wait_ready, 120 s) + the prebind join window (wvd server.py
#: PREBIND_JOIN_TIMEOUT_S = 240 s, itself sized to the agent join's worst
#: case in agent/join.py) + a 30 s mint margin = 390 s, plus 30 s of
#: headroom. Bounded on purpose: this wait holds an engine request thread.
OPEN_TOTAL_WAIT_S = float(os.environ.get("HUITZILOPOCHTLI_OPEN_TOTAL_WAIT_S", "420"))
#: Per-attempt timeout: the portal's full wait (~40 s) plus minting overhead.
OPEN_ATTEMPT_TIMEOUT_S = 50.0
#: Statuses that mean "the open job is still running server-side; retry".
_OPEN_RETRY_STATUSES = (503, 429)


def open_vm_wait(base_url: str, uid: str, secret: Optional[str] = None,
                 total_timeout: Optional[float] = None) -> dict:
    """open_vm, retrying while the portal reports the VM still starting.

    A single open_vm call fails when the portal's own wait expires (503),
    which on a first Windows claim happens while the prebind join is still
    running -- the player would see "Could not open the VM" even though the
    claim completes seconds later. Retrying re-attaches to the same portal
    job, so the player's browser simply waits for the real answer. Any other
    error (bad credentials, unknown VM, older portal without the job API)
    propagates immediately.
    """
    if total_timeout is None:
        total_timeout = OPEN_TOTAL_WAIT_S
    deadline = time.monotonic() + max(0.001, total_timeout)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WorkshopTimeout("workshop portal request timed out")
        try:
            return open_vm(base_url, uid,
                           timeout=min(OPEN_ATTEMPT_TIMEOUT_S, remaining),
                           secret=secret)
        except WorkshopError as exc:
            retryable = (isinstance(exc, WorkshopTimeout)
                         or getattr(exc, "status", None) in _OPEN_RETRY_STATUSES)
            if not retryable:
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            # Back off briefly: the portal job keeps running server-side, and
            # rapid re-POSTs would only trip its per-route rate limit.
            time.sleep(min(2.0, remaining))


def poll_ticket(base_url: str, ticket: str, *, secret: Optional[str] = None,
                timeout: float = 15.0) -> dict:
    """GET /api/redeem/<ticket>. The secret identifies the engine so its own
    polling is not counted against the portal's per-IP rate limit."""
    headers = {SECRET_HEADER: secret} if secret else None
    result = _call(base_url, "GET", f"/api/redeem/{ticket}", timeout=timeout,
                   headers=headers)
    return _require_dict(result, "ticket")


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


def competition_pool_name(slug: str) -> str:
    """Name used to find existing slug-based pools."""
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
    result = _require_dict(result, "provision")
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
    result = _call(base_url, "POST", "/api/admin/redeploy",
                   {"code": pool_code, "count": int(count)}, timeout,
                   headers=_admin_headers(admin_password))
    return _require_dict(result, "redeploy")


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


def lease_vms(base_url: str, admin_password: str, *, seconds: int,
              pool_code: Optional[str] = None, uids=None,
              timeout: float = 10.0) -> dict:
    """POST /api/admin/lease: renew the lease of a pool's VMs and/or specific
    UIDs, raising each deadline to at least now+seconds. Monotone: it never
    shortens a deadline, and a caller that stops renewing lets them expire.
    This is the engine's heartbeat for boxes it intends to keep in use."""
    body: dict = {"seconds": int(seconds)}
    if pool_code:
        body["pool_code"] = pool_code
    if uids:
        body["uids"] = sorted({str(u) for u in uids if u})
    return _require_dict(
        _call(base_url, "POST", "/api/admin/lease", body, timeout,
              headers=_admin_headers(admin_password)), "lease")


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
    result = _require_dict(result, "pause")
    job_id = result.get("job_id")
    if not job_id:
        return result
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
    result = _require_dict(result, "resume")
    job_id = result.get("job_id")
    if not job_id:
        return result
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
    result = _require_dict(result, "destroy")
    job_id = result.get("job_id")
    if not job_id:
        return {"status": "done", "vmids": ids, "job_id": None}
    deadline = time.monotonic() + max(0.0, wait_s)
    job = {}
    while True:
        job = _call(base_url, "GET", f"/api/admin/job/{job_id}", timeout,
                    headers=_admin_headers(admin_password))
        job = _require_dict(job, "job")
        if job.get("status") in ("done", "error"):
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(1.0)
    job["vmids"] = ids
    return job

