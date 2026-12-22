"""Workshop pool provisioning, pinning, expiry, and teardown."""
import contextlib
import hashlib
import json
import os
import re
import threading
import time
import uuid
from typing import Optional

from engine import (competition, provision_queue as _pqueue,
                    scenario as scenario_mod, template_verify, workshop)
from engine.store import CompetitionRecord, Store


class ClaimsRuntime:
    """Encapsulates per-engine runtime registries for pools, warming, and sweeping."""

    def __init__(self):
        self.warm_jobs: dict = {}
        self.warm_lock = threading.Lock()
        self.pool_locks: dict = {}
        self.pool_locks_lock = threading.Lock()
        self.player_locks: dict = {}
        self.player_locks_lock = threading.Lock()
        self.warm_gate = None
        self.warm_gate_lock = threading.Lock()
        self.pin_cache: dict = {}
        self.pin_cache_lock = threading.Lock()
        self.pool_counts_cache: dict = {"at": 0.0, "data": {}}
        self.autowarm_last: dict = {}
        self.autowarm_last_lock = threading.Lock()
        self.sweep_backoff: dict = {}
        self.sweep_backoff_lock = threading.Lock()
        self.sweep_cursor: dict = {}
        self.sweep_cursor_lock = threading.Lock()
        self.headroom_last: dict = {}
        self.headroom_last_lock = threading.Lock()
        self.portal_lock = threading.Lock()
        self.portal_operations: dict = {}
        self.cleaning: set = set()

    def pool_lock(self, comp_id: str) -> threading.Lock:
        with self.pool_locks_lock:
            lock = self.pool_locks.get(comp_id)
            if lock is None:
                lock = threading.RLock()
                self.pool_locks[comp_id] = lock
            return lock

    def player_lock(self, player_id: str) -> threading.RLock:
        with self.player_locks_lock:
            lock = self.player_locks.get(player_id)
            if lock is None:
                lock = threading.RLock()
                self.player_locks[player_id] = lock
            return lock

    def portal_busy(self) -> dict:
        """Portal work the engine has outstanding, from the gates that already
        serialise it.

        A claim started from the join page keeps running after its HTTP request
        has answered (``routes/public.py`` hands it to a detached thread), so
        connection slots alone cannot tell a reload that work is still in the
        air. ``operations`` is claims and releases in flight, ``cleaning`` the
        competitions being torn down — both held across the portal call itself
        by ``portal_operation``."""
        with self.portal_lock:
            return {"operations": sum(self.portal_operations.values()),
                    "cleaning": len(self.cleaning)}

    def evict_stale_caches(self, *, max_pin_age: float = 300.0,
                           max_autowarm_age: float = 3600.0) -> None:
        now = time.time()
        with self.pin_cache_lock:
            for k in [k for k, v in self.pin_cache.items()
                      if now - v[0] > max_pin_age]:
                self.pin_cache.pop(k, None)
        with self.autowarm_last_lock:
            for k in [k for k, ts in self.autowarm_last.items()
                      if now - ts > max_autowarm_age]:
                self.autowarm_last.pop(k, None)

    def prune_competition(self, comp_id: str) -> None:
        """Drop per-competition runtime entries when a competition ends or is deleted."""
        if not comp_id:
            return
        with self.warm_lock:
            self.warm_jobs.pop(comp_id, None)
        with self.pool_locks_lock:
            for key in tuple(self.pool_locks):
                if key == comp_id or key.startswith(f"{comp_id}|"):
                    self.pool_locks.pop(key)
        with self.pin_cache_lock:
            for k in [k for k in self.pin_cache if isinstance(k, tuple) and k and k[0] == comp_id]:
                self.pin_cache.pop(k, None)
        with self.autowarm_last_lock:
            for key in tuple(self.autowarm_last):
                if key == comp_id or key.startswith(f"{comp_id}|"):
                    self.autowarm_last.pop(key)
        with self.sweep_backoff_lock:
            self.sweep_backoff.pop(comp_id, None)
        with self.sweep_cursor_lock:
            self.sweep_cursor.pop(comp_id, None)
        with self.headroom_last_lock:
            self.headroom_last.pop(comp_id, None)


DEFAULT_RUNTIME = ClaimsRuntime()

_POOL_LOCKS = DEFAULT_RUNTIME.pool_locks
_POOL_LOCKS_LOCK = DEFAULT_RUNTIME.pool_locks_lock
_PIN_CACHE = DEFAULT_RUNTIME.pin_cache
_PIN_CACHE_LOCK = DEFAULT_RUNTIME.pin_cache_lock
_POOL_COUNTS_CACHE = DEFAULT_RUNTIME.pool_counts_cache

POST_RUN_GRACE_DEFAULT = 1800.0
PORTAL_MISSING = ("The workshop portal is not configured "
                  "(HUITZILOPOCHTLI_WORKSHOP_URL), so there is nowhere to "
                  "pre-deploy boxes to.")
PORTAL_PASSWORD_MISSING = (
    "The workshop portal admin password "
    "(HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD) is not set, so the engine "
    "cannot ask the portal to clone boxes.")
POOL_SOURCE_MISSING_SHORT = "No pool to pre-deploy from"


def prune_competition_runtime(comp_id: str, runtime: Optional[ClaimsRuntime] = None) -> None:
    (runtime or DEFAULT_RUNTIME).prune_competition(comp_id)


def _pool_lock(comp_id: str, runtime: Optional[ClaimsRuntime] = None) -> threading.Lock:
    return (runtime or DEFAULT_RUNTIME).pool_lock(comp_id)


def _player_lock(player_id: str, runtime: Optional[ClaimsRuntime] = None) -> threading.RLock:
    return (runtime or DEFAULT_RUNTIME).player_lock(player_id)


def evict_stale_caches(runtime: Optional[ClaimsRuntime] = None) -> None:
    (runtime or DEFAULT_RUNTIME).evict_stale_caches()


def config() -> tuple:
    base = os.environ.get("HUITZILOPOCHTLI_WORKSHOP_URL", "").rstrip("/")
    secret = os.environ.get("HUITZILOPOCHTLI_WORKSHOP_SECRET", "")
    return base, secret


def enabled() -> bool:
    return bool(config()[0])


def post_run_grace_s() -> float:
    try:
        return max(0.0, float(os.environ.get(
            "HUITZILOPOCHTLI_POST_RUN_GRACE_S", POST_RUN_GRACE_DEFAULT)))
    except (TypeError, ValueError):
        return POST_RUN_GRACE_DEFAULT


#: The portal's own claim clock when a pool config carries nothing:
#: ``guac_link_ttl_seconds`` defaults to 7200 in workshop-vm-distribution. It
#: stays the FLOOR here -- a run-aware TTL may lengthen a claim, never shorten
#: what an operator configured.
PORTAL_DEFAULT_CLAIM_TTL_S = 7200
#: Headroom on top of (run length + the release grace the sweeper waits), so a
#: portal clock can't lapse between two sweeps of the same deadline.
CLAIM_TTL_SLACK_S = 300
#: A ``duration_s`` this long is a bad value, not an event; refuse to park a
#: box for it. Far beyond any real run, so it never bites a legitimate clock.
CLAIM_TTL_MAX_S = 30 * 24 * 3600
#: How far past a run deadline a bound box must still be alive for the portal
#: clock to count as having headroom.
CLAIM_TTL_MARGIN_S = 300.0


def _ttl_seconds(value, fallback: int = PORTAL_DEFAULT_CLAIM_TTL_S) -> int:
    """A TTL out of a hand-editable config: an int, or the fallback."""
    if isinstance(value, bool) or not isinstance(value, int):
        try:
            value = int(float(value))
        except (TypeError, ValueError):
            return fallback
    return value if value > 0 else fallback


def claim_ttl_floor_s(comp: Optional[CompetitionRecord],
                      ends_at: Optional[float] = None,
                      *, now: Optional[float] = None) -> int:
    """The claim TTL a bound box needs to survive its whole run.

    The portal expires every claimed VM on a clock of its own
    (``guac_link_ttl_seconds``, 2h by default) and its reaper destroys whatever
    is past it -- bound boxes included, with the engine's run clock still
    showing time left (the Dec-12 tryout: VM 1038 purged mid-run). The engine
    is the only side that knows the run length, so it says so at claim time:
    the time this seat still has to run, plus the post-run grace the sweeper
    waits before releasing the box, plus slack.

    ``ends_at`` is a seat clock that already started (a second box claimed
    mid-run); with no started clock the box needs one full fixed-length run.
    With neither usable -- no competition row, a clock the engine never
    validated -- this returns the portal default, so the claim is exactly what
    it was before. A run shorter than a pool's configured TTL is unchanged as
    well: that TTL is the floor, never the ceiling."""
    grace = int(post_run_grace_s()) + CLAIM_TTL_SLACK_S
    duration = getattr(comp, "duration_s", None)
    if isinstance(ends_at, (int, float)) and not isinstance(ends_at, bool):
        remaining = int(ends_at - (time.time() if now is None else now))
        if remaining > 0:
            return max(PORTAL_DEFAULT_CLAIM_TTL_S,
                       min(remaining + grace, CLAIM_TTL_MAX_S))
    if isinstance(duration, bool) or not isinstance(duration, int) or duration <= 0:
        return PORTAL_DEFAULT_CLAIM_TTL_S
    needed = duration + grace
    return max(PORTAL_DEFAULT_CLAIM_TTL_S, min(needed, CLAIM_TTL_MAX_S))


def pool_claim_ttl_s(spec: Optional[dict],
                     comp: Optional[CompetitionRecord]) -> int:
    """The link TTL to create a pool with: never below what the scenario (or an
    admin override) asked for, and never below one full run of this
    competition. Provisions pools that stay correct even for a claim that comes
    through the portal's own page instead of the engine."""
    configured = _ttl_seconds((spec or {}).get("guac_link_ttl_seconds"))
    return max(configured, claim_ttl_floor_s(comp))


def public_base() -> str:
    return os.environ.get("HUITZILOPOCHTLI_PUBLIC_URL", "").rstrip("/")


def _admin_password() -> str:
    return os.environ.get("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "")


def _back_url(comp: CompetitionRecord, base: Optional[str] = None) -> str:
    base = public_base() if base is None else base
    return f"{base}/c/{comp.slug}/me" if base else ""


def lineup_of(store: Store, comp: CompetitionRecord) -> list:
    entries = store.get_competition_scenarios(comp.id)
    return entries or [(comp.scenario_name, comp.scenario_version)]


def is_multi(store: Store, comp: CompetitionRecord) -> bool:
    return len(store.get_competition_scenarios(comp.id)) > 1


def scenario_pool_name(comp_slug: str, scenario_name: str,
                       multi: bool) -> str:
    """The portal pool name for one lineup entry: the exact legacy slug name for
    single-scenario competitions; multi-scenario entries append the scenario slug
    so each name is pairwise distinct and anchored on its own full name."""
    legacy = workshop.competition_pool_name(comp_slug)
    if not multi:
        return legacy
    suffix = re.sub(r"[^a-z0-9]+", "-", (scenario_name or "").lower()).strip("-")
    return f"{legacy}-{(suffix or 'box')[:40]}"


def managed_pool_name(comp: CompetitionRecord, scenario_name: str) -> str:
    """The name of a pool the engine provisions itself.

    Keyed on the competition id + a digest of the lineup entry, not the
    scenario slug: any number of competitions may be live at once, so two
    rounds of the same scenario must never derive the same name -- a slug
    name would make one round's pre-deploy fill, and its teardown destroy,
    the other's boxes. Readable enough to grep in the portal, and never
    rendered in a player-facing UI.
    """
    entry_id = hashlib.sha256(scenario_name.encode("utf-8")).hexdigest()[:16]
    return f"huitz-ranked-{comp.id}-{entry_id}"


def _pool_lock_key(store: Store, comp: CompetitionRecord, scenario_name: str) -> str:
    return f"{comp.id}|{scenario_name}" if is_multi(store, comp) else comp.id


@contextlib.contextmanager
def portal_operation(comp_id: str, *, cleanup: bool = False):
    runtime = DEFAULT_RUNTIME
    with runtime.portal_lock:
        count = runtime.portal_operations.get(comp_id, 0)
        acquired = comp_id not in runtime.cleaning and (not cleanup or not count)
        if acquired:
            if cleanup:
                runtime.cleaning.add(comp_id)
            else:
                runtime.portal_operations[comp_id] = count + 1
    try:
        yield acquired
    finally:
        if acquired:
            with runtime.portal_lock:
                if cleanup:
                    runtime.cleaning.remove(comp_id)
                elif runtime.portal_operations[comp_id] == 1:
                    del runtime.portal_operations[comp_id]
                else:
                    runtime.portal_operations[comp_id] -= 1


def retire_pool(store: Store, comp: CompetitionRecord, scenario_name: str) -> bool:
    with portal_operation(comp.id) as allowed, _pool_lock(_pool_lock_key(store, comp, scenario_name)):
        fresh = store.get_competition(comp.id)
        if not allowed or fresh is None or fresh.status == "ended":
            return False
        store.retire_competition_pool(comp.id, scenario_name)
        return True


def _reserve_managed_pool(store: Store, comp: CompetitionRecord, scenario_name: str) -> str:
    row = store.get_competition_pool_row(comp.id, scenario_name)
    if row and row["pool_name"]:
        return row["pool_name"]
    name = managed_pool_name(comp, scenario_name)
    if store.pool_pin_conflict(comp.id, scenario_name, None, name, include_same_entry=True):
        name = f"{name[:46]}-{uuid.uuid4().hex[:16]}"
    store.pin_competition_pool(comp.id, scenario_name, None, name)
    return name


def _pool_pin(store: Store, comp: CompetitionRecord, scenario_name: str,
              multi: bool) -> tuple:
    row = store.get_competition_pool(comp.id, scenario_name)
    if row:
        return row
    if not multi:
        return comp.workshop_pool_code, comp.workshop_pool_name
    return None, None


def _pool_clear(store: Store, comp: CompetitionRecord, scenario_name: str,
                multi: bool) -> None:
    store.pin_competition_pool(comp.id, scenario_name, None, None, owned=True)
    if not multi:
        store.update_competition(comp.id, workshop_pool_code=None,
                                 workshop_pool_name=None)


def effective_pool_spec(store: Store, comp: CompetitionRecord,
                        scenario_name: str,
                        scenario_version: int) -> Optional[dict]:
    """Resolved pool provisioning spec for one competition lineup entry:
    per-competition override merged over the scenario/pools.yaml spec."""
    base = scenario_mod.load_pool_spec(store, scenario_name, scenario_version)
    row = (store.get_competition_pool_row(comp.id, scenario_name)
           if store is not None else None)
    override = row.get("pool_spec") if row else None
    if not base and not override:
        return None
    merged = dict(base or {})
    if override:
        merged.update(override)
    return merged or None


def _is_pin_owned(store: Store, comp: CompetitionRecord,
                  scenario_name: str) -> bool:
    """False when an admin explicitly pinned an external workshop pool."""
    if store is None:
        return True
    row = store.get_competition_pool_row(comp.id, scenario_name)
    if row is not None and not row.get("owned", True):
        return False
    return True


def pin_existing_pool(store: Store, comp: CompetitionRecord,
                      scenario_name: str, pool_code: str) -> dict:
    code = str(pool_code or "").strip().upper()
    if not code:
        raise ValueError("Pool code is required.")
    versions = dict(lineup_of(store, comp))
    if scenario_name not in versions:
        raise ValueError(f"Scenario {scenario_name!r} is not in this competition.")
    base, _secret = config()
    password = _admin_password()
    if not base or not password:
        raise ValueError("The workshop portal is not configured.")
    with portal_operation(comp.id) as allowed, _pool_lock(_pool_lock_key(store, comp, scenario_name)):
        fresh = store.get_competition(comp.id)
        if not allowed or fresh is None or fresh.status == "ended":
            raise ValueError("This competition has ended.")
        snap = workshop.pool_snapshot(base, password, code)
        if snap is None:
            raise ValueError(f"Workshop pool {code!r} was not found on the portal.")
        name = snap.get("name") or code
        portal_spec = snap.get("config") or {}
        template = portal_spec.get("template_vm_id")
        if portal_spec.get("private") is not True or portal_spec.get("dispenser") is not True:
            raise ValueError("An existing pool must be a private dispenser.")
        spec = effective_pool_spec(store, fresh, scenario_name, versions[scenario_name])
        if template is None or not spec or str(template) != str(spec.get("template_vm_id")):
            raise ValueError(f"Pool {code} does not certify the ranked template for {scenario_name}.")
        old_code, _old_name = _pool_pin(store, fresh, scenario_name, is_multi(store, fresh))
        with store.atomic():
            if store.pool_pin_conflict(comp.id, scenario_name, code, name):
                raise ValueError(f"Pool {code} is reserved by another lineup entry.")
            if old_code != code:
                if any(r["pool_code"] == code or r["pool_name"] == name
                       for r in store.retired_competition_pools(comp.id)):
                    raise ValueError(f"Pool {code} is pending teardown.")
                store.retire_competition_pool(comp.id, scenario_name)
                store.pin_competition_pool(comp.id, scenario_name, code, name, owned=False)
    with _PIN_CACHE_LOCK:
        _PIN_CACHE.pop(code, None)
        _PIN_CACHE.pop((comp.id, base, code), None)
        _POOL_COUNTS_CACHE["at"] = 0.0
    return {"pool_code": code, "pool_name": name, "template_vm_id": template,
            "template_mismatch": None}


def ensure_pool(store: Store, comp: CompetitionRecord, scenario=None, *,
                minimum_boxes: Optional[int] = None, report_provisioned: bool = False) -> tuple:
    name, version = scenario or (comp.scenario_name, comp.scenario_version)
    with portal_operation(comp.id) as allowed, _pool_lock(_pool_lock_key(store, comp, name)):
        comp = store.get_competition(comp.id)
        if not allowed or comp is None or comp.status == "ended":
            result = (None, "this competition has ended", False)
        else:
            result = _ensure_pool_locked(store, comp, name, version, minimum_boxes=minimum_boxes)
        return result if report_provisioned else result[:2]


def _pin_is_alive(base: str, password: str, pool_code: str,
                  max_age: float = 8.0) -> bool:
    now = time.time()
    with _PIN_CACHE_LOCK:
        hit = _PIN_CACHE.get(pool_code)
        if hit is not None and now - hit[0] < max_age:
            return hit[1]
    try:
        alive = workshop.pool_snapshot(base, password, pool_code,
                                       timeout=5.0) is not None
    except workshop.WorkshopError:
        return True
    with _PIN_CACHE_LOCK:
        _PIN_CACHE[pool_code] = (now, alive)
    return alive


def _ensure_pool_locked(store: Store, comp: CompetitionRecord,
                        scenario_name: str, scenario_version: int, *,
                        minimum_boxes: Optional[int] = None) -> tuple:
    multi = is_multi(store, comp)
    pinned, pinned_name = _pool_pin(store, comp, scenario_name, multi)
    base = config()[0]
    password = _admin_password()
    spec = effective_pool_spec(store, comp, scenario_name, scenario_version)
    if pinned:
        if store.pool_pin_conflict(comp.id, scenario_name, pinned, pinned_name):
            return None, "the workshop pool is reserved by multiple lineup entries", False
        owned = _is_pin_owned(store, comp, scenario_name)
        if not base or not password:
            return ((pinned, None, False) if owned
                    else (None, "the external workshop pool cannot be verified", False))
        try:
            cache_key = (comp.id, base, pinned)
            with _PIN_CACHE_LOCK:
                cached = _PIN_CACHE.get(cache_key)
            if cached is not None and time.time() - cached[0] < 8.0:
                snap = cached[1]
            else:
                snap = workshop.pool_snapshot(base, password, pinned, timeout=5.0)
                with _PIN_CACHE_LOCK:
                    _PIN_CACHE[cache_key] = (time.time(), snap)
        except workshop.WorkshopError as exc:
            return None, str(exc), False
        if snap is not None:
            portal_spec = snap.get("config") or {}
            actual_name = snap.get("name")
            primary_legacy = (owned and scenario_name == comp.scenario_name
                              and actual_name == workshop.competition_pool_name(comp.slug)
                              and pinned_name == scenario_pool_name(comp.slug, scenario_name, multi))
            if actual_name and pinned_name and actual_name != pinned_name and not primary_legacy:
                return None, f"workshop pool {pinned} no longer has its recorded name", False
            template = portal_spec.get("template_vm_id")
            if (spec and template is not None
                    and str(template) != str(spec.get("template_vm_id"))):
                return None, f"workshop pool {pinned} clones the wrong ranked template", False
            if not owned and (template is None or not spec or portal_spec.get("private") is not True
                              or portal_spec.get("dispenser") is not True):
                return None, f"workshop pool {pinned} is no longer a verified ranked dispenser", False
            return pinned, None, False
        store.retire_competition_pool(comp.id, scenario_name)
        store.add_audit("system", "competition_pool_stale", comp.id,
                        details_json=json.dumps({"pool": pinned, "scenario": scenario_name}))
    if not spec:
        return None, ("the scenario has no pool provisioning block; add a "
                      "'pool:' section to the ranked scenario (or override it "
                      "on the competition's Boxes & pool tab)"), False
    gate = template_verify.gate_blocker_for_specs(
        [(scenario_name, spec, scenario_name, scenario_version)],
        subject=f"competition {comp.slug} pool {scenario_name}")
    if gate:
        return None, gate, False
    if not base or not password:
        return None, "the workshop admin password is not configured", False
    if minimum_boxes is not None:
        spec = {**spec, "vm_count": max(minimum_boxes, int(spec.get("vm_count") or 2))}
    name = _reserve_managed_pool(store, comp, scenario_name)
    try:
        matches = [p for p in workshop.list_pools(base, password)
                   if isinstance(p, dict) and p.get("name") == name]
        if matches:
            if len(matches) != 1:
                return None, f"multiple workshop pools use the reserved name {name}", False
            existing = matches[0]
            code = existing["code"]
            template = (existing.get("config") or {}).get("template_vm_id")
            if template is None or str(template) != str(spec.get("template_vm_id")):
                return None, f"workshop pool {code} clones template {template}, expected {spec.get('template_vm_id')}", False
            source = "reused"
        else:
            # Creating a pool *is* a provisioning request: it clones the
            # scenario's whole ``vm_count``. It goes through the queue like any
            # other, so a fresh pool cannot jump the global VM budget.
            # The pool's link TTL is raised to cover this competition's run:
            # the portal reaps whatever passes that clock, bound boxes
            # included, so a pool cloned for a 3h run must not expire at 2h.
            code = _pqueue.DEFAULT_QUEUE.create(
                comp.id, base, password, comp.slug,
                {**spec, "guac_link_ttl_seconds": pool_claim_ttl_s(spec, comp)},
                name)
            source = "provisioned"
        with store.atomic():
            if store.pool_pin_conflict(comp.id, scenario_name, code, name):
                return None, f"workshop pool {code} is reserved by another lineup entry", False
            _pin_pool(store, comp, code, source, scenario_name=scenario_name, name=name)
        return code, None, source == "provisioned"
    except (workshop.WorkshopError, _pqueue.ProvisionError) as exc:
        return None, str(exc), False


def _pin_pool(store: Store, comp: CompetitionRecord, pool_code: str,
              source: str, *, scenario_name: Optional[str] = None,
              multi: Optional[bool] = None,
              name: Optional[str] = None) -> None:
    if scenario_name is None:
        scenario_name = comp.scenario_name
    if multi is None:
        multi = is_multi(store, comp)
    if name is None:
        name = managed_pool_name(comp, scenario_name)
    # The row write also maintains the competition-level mirror for the
    # position-0 entry (the only entry, pre-multi-box).
    store.pin_competition_pool(comp.id, scenario_name, pool_code, name)
    store.add_audit("system", "competition_pool", comp.id,
                    details_json=json.dumps({"pool": pool_code,
                                             "pool_name": name,
                                             "scenario": scenario_name,
                                             "source": source}))
    print(f"competition {comp.slug}: workshop pool {pool_code} "
          f"({name}, {source})", flush=True)


def pool_name_for(comp: Optional[CompetitionRecord]) -> Optional[str]:
    """The portal pool name this competition owns; teardown matches it exactly,
    never by slug prefix (legacy rows derive it)."""
    if comp is None:
        return None
    return comp.workshop_pool_name or workshop.competition_pool_name(comp.slug)



def live_pool_status(comp: CompetitionRecord, store=None) -> dict:
    """The competition pool's usable-box counts from the portal; never raises
    (portal trouble reads as ``{"status": "unavailable"}``)."""
    pins = []
    if store is not None and is_multi(store, comp):
        pins = [code for _n, code, _nm
                in store.list_competition_pools(comp.id) if code]
        if not pins:
            return {"status": "unpinned"}
    else:
        if not comp.workshop_pool_code:
            return {"status": "unpinned"}
        pins = [comp.workshop_pool_code]
    base, _secret = config()
    password = _admin_password()
    if not base or not password:
        return {"status": "unavailable", "error": "the workshop portal is not configured"}
    available = total = 0
    pinned_seen = False
    templates = {}
    per_pool = []
    for code in pins:
        try:
            snap = workshop.pool_snapshot(base, password, code)
        except workshop.WorkshopError as exc:
            return {"status": "unavailable", "error": str(exc)[:200]}
        if snap is None:
            continue
        pinned_seen = True
        avail = int(snap.get("available") or 0)
        tot = int(snap.get("total") or 0)
        available += avail
        total += tot
        templates[code] = (snap.get("config") or {}).get("template_vm_id")
        per_pool.append({"pool_code": code, "available": avail, "total": tot})
    if not pinned_seen:
        return {"status": "unpinned"}
    return {"status": "ok", "available": available, "total": total,
            "templates": templates,
            **({"pools": len(pins), "per_pool": per_pool}
               if len(pins) > 1 else {})}


def _redact_spec(spec: Optional[dict]) -> Optional[dict]:
    """Copy a pool spec without exposing ``template_vm_password``."""
    if not spec:
        return None
    out = {k: v for k, v in spec.items() if k != "template_vm_password"}
    out["has_password"] = bool(spec.get("template_vm_password"))
    return out


def pool_details(store: Store, comp: CompetitionRecord) -> dict:
    """Full read-only view of a competition's pool(s) for the admin UI & API.

    Returns per-lineup-entry pin state, effective (redacted) provisioning spec,
    live portal snapshot, VMs belonging to each pool, and the list of all
    workshop portal pools for the admin picker. Never raises on portal errors.
    """
    base, _secret = config()
    password = _admin_password()
    portal_configured = bool(base and password)
    portal_ok = False
    portal_err = None
    portal_pools_raw: list = []
    portal_vms_raw: list = []
    if portal_configured:
        try:
            portal_pools_raw = workshop.list_pools(base, password, timeout=5.0)
            if not isinstance(portal_pools_raw, list):
                portal_pools_raw = []
            portal_ok = True
        except workshop.WorkshopError as exc:
            portal_err = str(exc)[:200]
        if portal_ok:
            try:
                portal_vms_raw = workshop.list_vms(base, password, timeout=5.0)
                if not isinstance(portal_vms_raw, list):
                    portal_vms_raw = []
            except workshop.WorkshopError:
                portal_vms_raw = []

    by_code = {
        p["code"]: p for p in portal_pools_raw
        if isinstance(p, dict) and p.get("code")
    }
    lineup = lineup_of(store, comp)
    multi = len(lineup) > 1
    rows_by_scen = {
        r["scenario_name"]: r
        for r in store.list_competition_pool_rows(comp.id)
    }

    entries = []
    for idx, (s_name, s_ver) in enumerate(lineup):
        row = rows_by_scen.get(s_name)
        pool_code = row["pool_code"] if row else None
        pool_name = row["pool_name"] if row else None
        owned = row["owned"] if row is not None else True
        has_override = bool(row and row.get("pool_spec"))
        if not multi and idx == 0 and not pool_code and comp.workshop_pool_code:
            pool_code = comp.workshop_pool_code
            pool_name = comp.workshop_pool_name or pool_name_for(comp)
        base_spec = scenario_mod.load_pool_spec(store, s_name, s_ver)
        eff_spec = effective_pool_spec(store, comp, s_name, s_ver)
        snap = by_code.get(pool_code) if pool_code else None
        if not pool_code:
            status = "unpinned"
        elif not portal_configured or not portal_ok:
            status = "unavailable"
        elif snap is None:
            status = "stale"
        else:
            status = "ok"

        cfg = (snap.get("config") or {}) if snap else {}
        live_tpl = cfg.get("template_vm_id")
        mismatch = None
        if (snap is not None and eff_spec and live_tpl is not None
                and live_tpl != eff_spec.get("template_vm_id")):
            mismatch = (f"pool {pool_code} clones template {live_tpl}, "
                        f"whereas {s_name} expects "
                        f"{eff_spec.get('template_vm_id')}")

        vms = []
        if pool_code and portal_vms_raw:
            match_name = (snap or {}).get("name") or pool_name
            student_re = (re.compile(re.escape(match_name) + r"-\d+\Z")
                          if match_name else None)
            for v in portal_vms_raw:
                if not isinstance(v, dict):
                    continue
                student = str(v.get("student_id") or "")
                if _vm_in_pool(v, pool_code, match_name, student_re):
                    vms.append({
                        "vmid": v.get("vmid"),
                        "student_id": student,
                        "claimed": bool(v.get("claimed")),
                        "expired": bool(v.get("expired")),
                    })
            vms.sort(key=lambda x: (x.get("vmid") is None, x.get("vmid") or 0))

        entries.append({
            "scenario_name": s_name,
            "scenario_version": s_ver,
            "pool_code": pool_code,
            "pool_name": (snap.get("name") if snap else None) or pool_name,
            "owned": owned,
            "status": status,
            "available": int(snap.get("available") or 0) if snap else 0,
            "total": int(snap.get("total") or 0) if snap else 0,
            "in_use": int(snap.get("in_use") or 0) if snap else 0,
            "live_template_vm_id": live_tpl,
            "live_access_method": cfg.get("template_vm_access_method"),
            "live_group": cfg.get("group"),
            "live_dispenser": cfg.get("dispenser"),
            "effective_spec": _redact_spec(eff_spec),
            "base_spec": _redact_spec(base_spec),
            "has_override": has_override,
            "template_mismatch": mismatch,
            "vms": vms,
        })

    portal_pools = [
        {
            "code": p.get("code"),
            "name": p.get("name") or p.get("code"),
            "template_vm_id": (p.get("config") or {}).get("template_vm_id"),
            "access_method": (p.get("config") or {}).get("template_vm_access_method"),
            "available": int(p.get("available") or 0),
            "total": int(p.get("total") or 0),
            "in_use": int(p.get("in_use") or 0),
        }
        for p in portal_pools_raw
        if isinstance(p, dict) and p.get("code")
    ]
    portal_pools.sort(key=lambda p: (str(p.get("name") or "").lower(),
                                     str(p.get("code") or "")))
    return {
        "portal_configured": portal_configured,
        "portal_available": portal_ok,
        "portal_error": portal_err,
        "entries": entries,
        "portal_pools": portal_pools,
    }



def portal_pool_counts(max_age: float = 10.0) -> dict:
    now = time.time()
    with _PIN_CACHE_LOCK:
        if now - _POOL_COUNTS_CACHE["at"] < max_age:
            return dict(_POOL_COUNTS_CACHE["data"])
    base, _secret = config()
    password = _admin_password()
    data = {}
    if base and password:
        try:
            pools = workshop.list_pools(base, password, timeout=3.0)
        except workshop.WorkshopError:
            pools = []
        for p in pools:
            if isinstance(p, dict) and p.get("code"):
                data[p["code"]] = {"available": int(p.get("available") or 0),
                                   "total": int(p.get("total") or 0)}
    with _PIN_CACHE_LOCK:
        _POOL_COUNTS_CACHE["at"] = now
        _POOL_COUNTS_CACHE["data"] = data
    return dict(data)


AUTOWARM_TARGET_DEFAULT = 2
AUTOWARM_COOLDOWN_S = 120.0

def no_pool_message(scenario_name: str) -> str:
    return (f"No pool to pre-deploy from: the scenario '{scenario_name}' "
            "carries no pool block, so the engine has no ranked template to "
            "clone. Add a 'pool:' section to the ranked scenario (or an entry "
            "for it in the engine's pools file), recompile and re-upload the "
            "scenario, then reload this page.")


def _pool_template_mismatch(store: Store, comp: CompetitionRecord,
                            pool: dict) -> Optional[str]:
    """The first pinned pool cloning the wrong ranked template, or ``None``."""
    templates = pool.get("templates") or {}
    if store is not None and is_multi(store, comp):
        pin_pairs = [(name, code) for name, code, _nm
                     in store.list_competition_pools(comp.id) if code]
        versions = dict(store.get_competition_scenarios(comp.id))
    else:
        pin_pairs = [(comp.scenario_name, comp.workshop_pool_code)]
        versions = {comp.scenario_name: comp.scenario_version}
    for name, code in pin_pairs:
        if not code:
            continue
        spec = effective_pool_spec(
            store, comp, name, versions.get(name, comp.scenario_version))
        if not spec:
            continue
        template = templates.get(code)
        if (template is not None
                and template != spec.get("template_vm_id")):
            return (f"workshop pool {code} clones template "
                    f"{template}, not {name}'s "
                    f"{spec.get('template_vm_id')}; remove that pool "
                    "from the portal and retry")
    return None


def _template_verification_entries(store: Store,
                                   comp: CompetitionRecord) -> list:
    lineup = (store.get_competition_scenarios(comp.id)
              if store is not None and is_multi(store, comp) else None)
    if not lineup:
        lineup = [(comp.scenario_name, comp.scenario_version)]
    return [(name, effective_pool_spec(store, comp, name, version),
             name, version) for name, version in lineup]


def template_verification_blocker(store: Store,
                                  comp: CompetitionRecord) -> str:
    """Apply the configured template gate to every lineup entry's pool spec."""
    return template_verify.gate_blocker_for_specs(
        _template_verification_entries(store, comp),
        subject=f"competition {comp.slug}")


def predeploy_blocker(store: Store, comp: CompetitionRecord, *,
                      pool: Optional[dict] = None,
                      check_pin: bool = True) -> Optional[str]:
    """Why there is no pool to pre-deploy from right now, or ``None``; a portal
    that is merely unreachable never reads as blocked."""
    base, _secret = config()
    if not base:
        return PORTAL_MISSING
    password = _admin_password()
    if not password:
        return PORTAL_PASSWORD_MISSING
    if comp.status != "live":
        gate = template_verification_blocker(store, comp)
        if gate:
            return gate
    pinned = comp.workshop_pool_code
    if not pinned and is_multi(store, comp):
        # A lineup may have per-entry pins while the mirror lagged; a stale
        # mirror must not read as nothing to pre-deploy from.
        pinned = next((c for _n, c, _nm
                       in store.list_competition_pools(comp.id) if c), None)
    if pinned:
        if not check_pin:
            return None
        if pool is not None:
            gone = pool.get("status") == "unpinned"
        else:
            gone = not _pin_is_alive(base, password, pinned)
        if not gone:
            snap_pool = pool if pool is not None else live_pool_status(
                comp, store)
            if isinstance(snap_pool, dict) and snap_pool.get("status") == "ok":
                return _pool_template_mismatch(
                    store, comp, snap_pool)
            return None
    lineup = store.get_competition_scenarios(comp.id) or [
        (comp.scenario_name, comp.scenario_version)
    ]
    for s_name, s_ver in lineup:
        if not effective_pool_spec(store, comp, s_name, s_ver):
            return no_pool_message(s_name)
    return None


def start_template_blocker(store: Store, comp: CompetitionRecord) -> Optional[str]:
    """The start gate: why the competition must not open, or ``None``. Never
    demands a portal; refuses a verified template mismatch."""
    gate = template_verification_blocker(store, comp)
    if gate:
        return gate
    if not config()[0] or not _admin_password():
        return None
    if not (comp.workshop_pool_code
            or (is_multi(store, comp)
                and any(c for _n, c, _nm
                        in store.list_competition_pools(comp.id) if c))):
        return None
    pool = live_pool_status(comp, store)
    if pool.get("status") != "ok":
        # No pool or portal trouble: the claim path reports those; neither is
        # a proven wrong-template setup.
        return None
    return _pool_template_mismatch(store, comp, pool)


def _vm_in_pool(vm: dict, pool_code: Optional[str], pool_name: Optional[str],
                student_pattern) -> bool:
    if vm.get("pool_code"):
        return bool(pool_code and vm["pool_code"] == pool_code)
    label = vm.get("pool")
    if pool_code and label == pool_code:
        return True
    # Workshop's current VM listing exposes a display label in "pool".
    return bool((not label or label == pool_name) and student_pattern
                and student_pattern.fullmatch(str(vm.get("student_id") or "")))


def _pool_vmids(base: str, password: str, pool_name: str, pool_code: str,
                expected: int, attempts: Optional[int] = None) -> list:
    """VMIDs the portal lists for exactly this competition's pool: the pool code
    or a ``<pool name>-<n>`` student id ANCHORED on the full pool name -- never a
    slug prefix (``demo`` must not destroy ``demo-2``'s clones)."""
    student_re = re.compile(re.escape(pool_name) + r"-\d+\Z") if pool_name else None
    tries = attempts if attempts is not None else (5 if expected else 1)
    for attempt in range(tries):
        vms = workshop.list_vms(base, password)
        vmids = []
        for v in vms:
            if not isinstance(v, dict):
                continue
            if v.get("vmid") is not None and _vm_in_pool(v, pool_code, pool_name, student_re):
                vmids.append(v["vmid"])
        if vmids:
            return vmids
        if attempt + 1 < tries:
            time.sleep(2.0)
    return []


def extend_pool_expiry(store: Store, comp: CompetitionRecord,
                       extension_s: Optional[int], *,
                       margin_s: float = 300.0) -> dict:
    """Bump the portal's reclaim clock when overtime would outlive it (the
    portal expires VMs on its own schedule, independent of the engine's clocks).
    With ``extension_s`` None the bump is sized to the deadlines at risk."""
    with portal_operation(comp.id) as allowed:
        fresh = store.get_competition(comp.id)
        if not allowed or fresh is None or fresh.status != "live":
            return {"bumped": False, "reason": "the competition has ended"}
        return _extend_pool_expiry(store, fresh, extension_s, margin_s)


#: Portal retry floor after an attempt that found work to do: a sweep tick is
#: seconds apart, a claim clock that needs a bump is measured in hours.
HEADROOM_RETRY_S = 300.0


def _headroom_deferred(comp_id: str, now: float,
                       runtime: Optional[ClaimsRuntime] = None) -> bool:
    """True when this competition already asked the portal for a bump recently."""
    runtime = runtime or DEFAULT_RUNTIME
    with runtime.headroom_last_lock:
        last = runtime.headroom_last.get(comp_id, 0.0)
    return bool(last) and now - last < HEADROOM_RETRY_S


def _headroom_note(comp_id: str, now: float,
                   runtime: Optional[ClaimsRuntime] = None) -> None:
    """Record that this competition touched the portal for a clock bump."""
    runtime = runtime or DEFAULT_RUNTIME
    with runtime.headroom_last_lock:
        if len(runtime.headroom_last) > 512:
            runtime.headroom_last.clear()
        runtime.headroom_last[comp_id] = now


def ensure_bound_claim_headroom(store: Store, comp: CompetitionRecord, *,
                                now: Optional[float] = None,
                                margin_s: float = CLAIM_TTL_MARGIN_S) -> dict:
    """Sweep-time safety net under the run-aware claim TTL: bump the portal
    clock of any *bound* box that would otherwise expire before its seat's run
    ends.

    A claim now carries a TTL derived from the competition's own clock
    (``claim_ttl_floor_s``), so on a current portal nothing is ever tight and
    this returns without touching the portal at all. It exists for the pools
    that predate that -- a pool created with the 2h default behind a 3h run
    clock, which is how a tryout box got reaped mid-run -- and for a portal
    that has not picked up the claim-time hint yet. Local checks only until
    something actually needs extending, then at most once per
    ``HEADROOM_RETRY_S`` per competition so a failing portal is not hammered
    every tick."""
    now = time.time() if now is None else now
    if _headroom_deferred(comp.id, now):
        return {"bumped": False, "reason": "headroom check deferred"}
    with portal_operation(comp.id) as allowed:
        fresh = store.get_competition(comp.id)
        if not allowed or fresh is None or fresh.status != "live":
            return {"bumped": False, "reason": "the competition is not live"}
        if competition.paused(fresh):
            return {"bumped": False, "reason": "the competition is paused"}
        result = _extend_pool_expiry(store, fresh, None, margin_s)
    if result.get("reason") != "portal reclaim clocks have headroom":
        _headroom_note(comp.id, now)
    if result.get("bumped"):
        store.add_audit("system", "competition_claim_headroom_bumped", comp.id,
                        details_json=json.dumps({"hours": result.get("hours")}))
    return result


def _extend_pool_expiry(store, comp, extension_s, margin_s):
    base, _secret = config()
    password = _admin_password()
    multi = is_multi(store, comp)
    if multi:
        pins = [(s_name, code, name) for s_name, code, name
                in store.list_competition_pools(comp.id) if code]
    else:
        pins = ([(comp.scenario_name, comp.workshop_pool_code,
                  pool_name_for(comp))] if comp.workshop_pool_code else [])
    pins.extend((r["scenario_name"], r["pool_code"], r["pool_name"])
                for r in store.retired_competition_pools(comp.id) if r["pool_code"])
    if not (base and password) or not pins:
        return {"bumped": False,
                "reason": "portal not configured or no pinned pool"}
    tight = []
    for p in store.list_players(comp.id):
        if p.box_released_at or p.ends_at is None:
            continue
        for s in store.list_run_slots(p.player_id):
            if (s.box_id and not s.box_released_at
                    and s.claim_expires_at is not None
                    and p.ends_at + margin_s > s.claim_expires_at):
                tight.append((p, s))
    if not tight:
        legacy = [p for p in store.list_players(comp.id)
                  if p.box_id and p.ends_at is not None
                  and p.claim_expires_at is not None
                  and p.ends_at + margin_s > p.claim_expires_at]
        if not legacy:
            return {"bumped": False, "reason": "portal reclaim clocks have headroom"}
        tight = [(p, None) for p in legacy]
    # Whole hours, and never fewer than the seconds that put the latest tight
    # deadline (plus margin) behind us: an overtime bump must not leave a bound
    # box expiring before the run it just extended.
    seconds = int(extension_s) if extension_s else 0
    seconds = max(seconds, int(max(p.ends_at for p, _s in tight)
                               + margin_s - time.time()))
    hours = max(1, -(-seconds // 3600))
    outcomes = []
    entries = {slot.scenario_name if slot else comp.scenario_name for _player, slot in tight}
    for s_name, code, stored_name in pins:
        if s_name not in entries or store.pool_pin_conflict(comp.id, s_name, code, stored_name):
            continue
        pool_name = stored_name or workshop.competition_pool_name(comp.slug)
        expected = int(getattr(store.get_competition(comp.id),
                               "max_players", 0) or 0) or len(tight)
        vmids = _pool_vmids(base, password, pool_name, code, expected,
                            attempts=2)
        if vmids:
            outcomes.extend(workshop.extend_vms(base, password, vmids, hours))
    if not outcomes:
        return {"bumped": False,
                "reason": "no portal VMs found for the pool",
                "needed_by": sorted({p.display_name for p, _s in tight})}
    return {"bumped": True, "hours": hours, "outcomes": outcomes}


def pause_mode() -> str:
    value = (os.environ.get("HUITZILOPOCHTLI_PAUSE_MODE") or "suspend").strip().lower()
    return value if value in ("suspend", "stop") else "suspend"


def pause_todisk() -> bool:
    raw = (os.environ.get("HUITZILOPOCHTLI_PAUSE_TODISK") or "1").strip().lower()
    return raw not in ("0", "false", "no", "off")


def _pause_wait_s() -> float:
    try:
        return max(5.0, float(os.environ.get("HUITZILOPOCHTLI_PAUSE_WAIT_S", "180")))
    except (TypeError, ValueError):
        return 180.0


def _active_pool_codes(store: Store, comp: CompetitionRecord) -> list:
    """Every portal pool this competition currently uses, in lineup order.
    A pinned external pool is included: the players use its VMs, so it must be
    cut and restored like a managed pool (teardown ownership is unchanged)."""
    codes = [code for _name, code, _pool_name
             in store.list_competition_pools(comp.id) if code]
    if not codes and comp.workshop_pool_code:
        codes = [comp.workshop_pool_code]
    return list(dict.fromkeys(str(code) for code in codes if code))


def pause_competition_pools(store: Store, comp: CompetitionRecord, *,
                            now: Optional[float] = None,
                            wait_s: Optional[float] = None) -> dict:
    """Ask the portal to pause every pool this competition uses.

    The portal marks each pool paused (claims/opens refused), suspends/stops its
    VMs (severing sessions), and freezes claim expiry. The engine sets its own
    scoring freeze BEFORE calling this; this function only performs the cut.
    Returns {complete, pools[], error}. A timeout/error leaves complete=False
    and the engine keeps the freeze while the sweeper retries."""
    base, _secret = config()
    password = _admin_password()
    if not base or not password:
        return {"complete": False, "pools": [],
                "error": "the workshop portal admin credentials are not configured"}
    codes = _active_pool_codes(store, comp)
    if not codes:
        return {"complete": True, "pools": [], "error": None}
    results = []
    for code in codes:
        try:
            job = workshop.pause_pool(
                base, password, code,
                mode=pause_mode(), todisk=pause_todisk(),
                paused_at=time.time() if now is None else now,
                wait_s=_pause_wait_s() if wait_s is None else wait_s)
        except workshop.WorkshopError as exc:
            results.append({
                "pool_code": code, "ok": False, "job_id": None,
                "status": getattr(exc, "status", None),
                "error": str(exc)[:300],
            })
            continue
        status = job.get("status")
        ok = status == "done" and not job.get("timed_out")
        results.append({
            "pool_code": code, "ok": ok, "job_id": job.get("id"),
            "status": status, "timed_out": bool(job.get("timed_out")),
            "error": (job.get("error") or None),
            "log": [str(line)[:300] for line in (job.get("log") or [])[-20:]],
        })
    complete = bool(results) and all(row["ok"] for row in results)
    error = None
    if not complete:
        failures = [row for row in results if not row["ok"]]
        error = "; ".join(
            f"pool {row['pool_code']}: {row.get('error') or row.get('status') or 'cut incomplete'}"
            for row in failures)[:500]
    return {"complete": complete, "pools": results, "error": error}


def resume_competition_pools(store: Store, comp: CompetitionRecord, *,
                             paused_s: Optional[float] = None,
                             wait_s: Optional[float] = None) -> dict:
    """Ask the portal to resume every pool. The engine applies its deadline/
    SLA/grace accounting only after this reports complete."""
    base, _secret = config()
    password = _admin_password()
    if not base or not password:
        return {"complete": False, "pools": [],
                "error": "the workshop portal admin credentials are not configured"}
    codes = _active_pool_codes(store, comp)
    if not codes:
        return {"complete": True, "pools": [], "error": None}
    results = []
    for code in codes:
        try:
            job = workshop.resume_pool(
                base, password, code, paused_s=paused_s,
                wait_s=_pause_wait_s() if wait_s is None else wait_s)
        except workshop.WorkshopError as exc:
            text = str(exc).lower()
            if getattr(exc, "status", None) == 409 and "not paused" in text:
                # The portal already finished a resume -- possibly a slow job
                # the engine stopped waiting on. Its pool is unpaused, so the
                # VMs are restored; treat it as complete and clear the freeze.
                results.append({
                    "pool_code": code, "ok": True, "job_id": None,
                    "status": "done", "timed_out": False, "error": None,
                    "already_resumed": True,
                })
                continue
            results.append({
                "pool_code": code, "ok": False, "job_id": None,
                "status": getattr(exc, "status", None),
                "error": str(exc)[:300],
            })
            continue
        status = job.get("status")
        ok = status == "done" and not job.get("timed_out")
        results.append({
            "pool_code": code, "ok": ok, "job_id": job.get("id"),
            "status": status, "timed_out": bool(job.get("timed_out")),
            "error": (job.get("error") or None),
            "log": [str(line)[:300] for line in (job.get("log") or [])[-20:]],
        })
    complete = bool(results) and all(row["ok"] for row in results)
    error = None
    if not complete:
        failures = [row for row in results if not row["ok"]]
        error = "; ".join(
            f"pool {row['pool_code']}: {row.get('error') or row.get('status') or 'resume incomplete'}"
            for row in failures)[:500]
    return {"complete": complete, "pools": results, "error": error}


def cleanup_pool(store: Store, comp: Optional[CompetitionRecord]) -> dict:
    """Retry recorded VM releases and pool teardown until the portal confirms it."""
    stats = {"released": 0, "destroyed": 0, "deleted": False, "legacy": False,
             "pool_missing": False, "destroy_pending": False}
    if comp is None:
        return stats
    with portal_operation(comp.id, cleanup=True) as allowed:
        if not allowed:
            stats["destroy_pending"] = True
            return stats
        fresh = store.get_competition(comp.id)
        if fresh is not None:
            _cleanup_competition_pools(store, fresh, stats)
    return stats


def _cleanup_competition_pools(store: Store, comp: CompetitionRecord, stats: dict) -> None:
    from engine.claims import drain_workshop_releases, release_seat_claims

    multi = is_multi(store, comp)
    pins = [row for row in store.list_competition_pool_rows(comp.id)
            if row["pool_code"] or row["pool_name"]]
    if comp.workshop_pool_code and not any(row["scenario_name"] == comp.scenario_name for row in pins):
        pins.append({"scenario_name": comp.scenario_name, "pool_code": comp.workshop_pool_code,
                     "pool_name": pool_name_for(comp), "owned": True})
    pins.extend(store.retired_competition_pools(comp.id))
    stats["released"], pending = drain_workshop_releases(store, comp.id)
    for player in store.list_players(comp.id):
        count, seat_pending = release_seat_claims(store, player)
        stats["released"] += count
        pending = pending or seat_pending
    if pending:
        stats["destroy_pending"] = True
        return

    base, _secret = config()
    password = _admin_password()
    for row in pins:
        name, code = row["scenario_name"], row["pool_code"]
        one = {"destroyed": 0, "deleted": False, "legacy": False, "pool_missing": False}
        done = _cleanup_pool_pin(store, comp, row, multi, base, password, one)
        stats["destroyed"] += one["destroyed"]
        for key in ("deleted", "legacy", "pool_missing"):
            stats[key] = stats[key] or one[key]
        if done:
            if "id" in row:
                store.forget_retired_pool(row["id"])
            else:
                _pool_clear(store, comp, name, multi)
            store.add_audit("system", "competition_pool_cleanup", comp.id,
                            details_json=json.dumps({"pool": code, "scenario": name, **one}))
        else:
            stats["destroy_pending"] = True


def _cleanup_pool_pin(store, comp, row, multi, base, password, stats) -> bool:
    if not row["owned"]:
        stats["legacy"] = True
        return True
    if not (base and password):
        return False
    scenario_name, code, name = row["scenario_name"], row["pool_code"], row["pool_name"]
    if store.pool_pin_conflict(comp.id, scenario_name, code, name):
        return False
    try:
        pools = workshop.list_pools(base, password)
        entries = [p for p in pools if isinstance(p, dict) and
                   ((code and p.get("code") == code) or (not code and p.get("name") == name))]
        if len(entries) > 1:
            return False
        entry = entries[0] if entries else None
        if entry is not None:
            actual = entry.get("name")
            legacy_names = {scenario_pool_name(comp.slug, scenario_name, multi)}
            if scenario_name == comp.scenario_name:
                legacy_names.add(workshop.competition_pool_name(comp.slug))
            if actual != name and (name is None or name in legacy_names) and actual in legacy_names:
                name = actual
            if actual != name:
                if name and name.startswith(f"huitz-ranked-{comp.id}-"):
                    return False
                # A portal code may be recycled or may have been inherited from
                # an old operator pool. It confers no ownership by itself.
                stats["legacy"] = True
                return True
            code = entry.get("code")
            if store.pool_pin_conflict(comp.id, scenario_name, code, name):
                return False
        elif not code and time.time() - (row.get("pinned_at") or 0) < 60:
            # An interrupted provision may still be registering its pool.
            return False

        same_name = [p for p in pools if isinstance(p, dict) and
                     p.get("name") == name and p.get("code") != code]
        if same_name and entry is None:
            return False
        if same_name:
            # The code is authoritative. Name-only records cannot be assigned
            # safely while a different pool actively uses the same name.
            name = None

        if code and workshop.provision_is_running(base, password, code):
            return False
        expected = int((entry or {}).get("count") or (entry or {}).get("total") or 0)
        vmids = _pool_vmids(base, password, name, code, expected,
                            attempts=None if entry is not None else 3)
        if vmids:
            if workshop.destroy_vms(base, password, vmids).get("status") != "done":
                return False
            stats["destroyed"] += len(vmids)
        if entry is not None:
            workshop.delete_pool(base, password, code)
            stats["deleted"] = True
        else:
            stats["pool_missing"] = True
        late = _pool_vmids(base, password, name, code, expected=0)
        if late:
            if workshop.destroy_vms(base, password, late).get("status") != "done":
                return False
            stats["destroyed"] += len(late)
            return not _pool_vmids(base, password, name, code, expected=0)
        return True
    except workshop.WorkshopError:
        return False
