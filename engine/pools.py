"""Workshop pool provisioning, pinning, expiry, and teardown (extracted from engine/claims.py)."""
import json
import os
import re
import threading
import time
from typing import Optional

from engine import competition, scenario as scenario_mod, workshop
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
        self.pool_counts_lock = threading.Lock()
        self.autowarm_last: dict = {}
        self.autowarm_last_lock = threading.Lock()
        self.sweep_backoff: dict = {}
        self.sweep_backoff_lock = threading.Lock()
        self.sweep_cursor: dict = {}
        self.sweep_cursor_lock = threading.Lock()

    def pool_lock(self, comp_id: str) -> threading.Lock:
        with self.pool_locks_lock:
            lock = self.pool_locks.get(comp_id)
            if lock is None:
                lock = threading.Lock()
                self.pool_locks[comp_id] = lock
            return lock

    def player_lock(self, player_id: str) -> threading.RLock:
        with self.player_locks_lock:
            lock = self.player_locks.get(player_id)
            if lock is None:
                lock = threading.RLock()
                self.player_locks[player_id] = lock
            return lock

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

    def get_warm_gate(self, max_jobs: int) -> threading.BoundedSemaphore:
        with self.warm_gate_lock:
            if self.warm_gate is None:
                self.warm_gate = threading.BoundedSemaphore(max_jobs)
            return self.warm_gate

    def prune_competition(self, comp_id: str) -> None:
        """Drop per-competition runtime entries when a competition ends or is deleted."""
        if not comp_id:
            return
        with self.warm_lock:
            self.warm_jobs.pop(comp_id, None)
        with self.pool_locks_lock:
            self.pool_locks.pop(comp_id, None)
        with self.pin_cache_lock:
            for k in [k for k in self.pin_cache if isinstance(k, tuple) and k and k[0] == comp_id]:
                self.pin_cache.pop(k, None)
        with self.autowarm_last_lock:
            self.autowarm_last.pop(comp_id, None)
        with self.sweep_backoff_lock:
            self.sweep_backoff.pop(comp_id, None)
        with self.sweep_cursor_lock:
            self.sweep_cursor.pop(comp_id, None)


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


POST_RUN_GRACE_DEFAULT = 1800.0


def post_run_grace_s() -> float:
    try:
        return max(0.0, float(os.environ.get(
            "HUITZILOPOCHTLI_POST_RUN_GRACE_S", POST_RUN_GRACE_DEFAULT)))
    except (TypeError, ValueError):
        return POST_RUN_GRACE_DEFAULT


def public_base() -> str:
    return os.environ.get("HUITZILOPOCHTLI_PUBLIC_URL", "").rstrip("/")


def _admin_password() -> str:
    return os.environ.get("HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD", "")


def _back_url(comp: CompetitionRecord) -> str:
    base = public_base()
    return f"{base}/c/{comp.slug}/join/success" if base else ""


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


def _pool_pin(store: Store, comp: CompetitionRecord, scenario_name: str,
              multi: bool) -> tuple:
    if not multi:
        return comp.workshop_pool_code, pool_name_for(comp)
    row = store.get_competition_pool(comp.id, scenario_name)
    return (row[0], row[1]) if row else (None, None)


def _pool_clear(store: Store, comp: CompetitionRecord, scenario_name: str,
                multi: bool) -> None:
    if multi:
        store.pin_competition_pool(comp.id, scenario_name, None, None)
    else:
        store.update_competition(comp.id, workshop_pool_code=None,
                                 workshop_pool_name=None)


def ensure_pool(store: Store, comp: CompetitionRecord,
                scenario=None) -> tuple:
    """Serialize first-claim pool provisioning for one competition (per
    competition, never process-wide, so events starting at once cannot queue)."""
    if scenario is None:
        with _pool_lock(comp.id):
            return _ensure_pool_locked(store, comp, comp.scenario_name,
                                       comp.scenario_version)
    name, version = scenario
    multi = is_multi(store, comp)
    with _pool_lock(comp.id if not multi else f"{comp.id}|{name}"):
        return _ensure_pool_locked(store, comp, name, version)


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
                        scenario_name: str,
                        scenario_version: int) -> tuple:
    """The competition's dedicated pool, cloned on demand from the scenario's
    ``pool`` block -- never chosen among the portal's existing pools. Returns
    ``(pool_code, error)``; the error is a player-presentable retry string."""
    multi = is_multi(store, comp)
    pinned, _pinned_name = _pool_pin(store, comp, scenario_name, multi)
    if pinned:
        base = config()[0]
        password = _admin_password()
        if not base or not password or _pin_is_alive(base, password, pinned):
            return pinned, None
        _pool_clear(store, comp, scenario_name, multi)
        store.add_audit("system", "competition_pool_stale", comp.id,
                        details_json=json.dumps(
                            {"pool": pinned, "scenario": scenario_name}))
        print(f"competition {comp.slug}: pinned pool {pinned} is gone; "
              "provisioning a fresh one", flush=True)
        comp = store.get_competition(comp.id)
    spec = scenario_mod.load_pool_spec(store, scenario_name, scenario_version)
    if not spec:
        return None, ("the scenario has no pool provisioning block; add a "
                      "'pool:' section to the ranked scenario, recompile, and "
                      "re-upload the engine record")
    base = config()[0]
    password = _admin_password()
    if not password:
        return None, "the workshop admin password is not configured"
    name = scenario_pool_name(comp.slug, scenario_name, multi)
    try:
        existing = workshop.find_pool_by_name(workshop.list_pools(base, password), name)
        if existing is not None:
            template = (existing.get("config") or {}).get("template_vm_id")
            if template is not None and template != spec.get("template_vm_id"):
                return None, (f"workshop pool {existing['code']} clones template "
                              f"{template}, not the scenario's "
                              f"{spec.get('template_vm_id')}; remove that pool "
                              "from the portal and retry")
            _pin_pool(store, comp, existing["code"], "reused",
                      scenario_name=scenario_name, multi=multi, name=name)
            return existing["code"], None
        result = workshop.provision_pool(base, password, comp.slug, spec,
                                         pool_name=name)
    except workshop.WorkshopError as exc:
        # The portal runs one provision job at a time: "already running" is a
        # transient queue -- wait, then reuse the pool that appeared.
        if "already running" not in str(exc).lower():
            return None, str(exc)
        for _ in range(10):
            time.sleep(1.0)
            try:
                existing = workshop.find_pool_by_name(
                    workshop.list_pools(base, password), name)
            except workshop.WorkshopError:
                existing = None
            if existing is not None:
                template = (existing.get("config") or {}).get("template_vm_id")
                if template is not None and \
                        template != spec.get("template_vm_id"):
                    return None, (f"workshop pool {existing['code']} clones "
                                  f"template {template}, not the scenario's "
                                  f"{spec.get('template_vm_id')}")
                _pin_pool(store, comp, existing["code"], "reused_pending",
                          scenario_name=scenario_name, multi=multi, name=name)
                return existing["code"], None
        return None, ("the workshop portal is still provisioning another "
                      "pool; the claim will retry")
    _pin_pool(store, comp, result["pool_code"], "provisioned",
              scenario_name=scenario_name, multi=multi, name=name)
    return result["pool_code"], None


def _pin_pool(store: Store, comp: CompetitionRecord, pool_code: str,
              source: str, *, scenario_name: Optional[str] = None,
              multi: Optional[bool] = None,
              name: Optional[str] = None) -> None:
    if scenario_name is None:
        scenario_name = comp.scenario_name
    if multi is None:
        multi = is_multi(store, comp)
    if name is None:
        name = scenario_pool_name(comp.slug, scenario_name, multi)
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
        spec = scenario_mod.load_pool_spec(
            store, name, versions.get(name, comp.scenario_version))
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
                return _pool_template_mismatch(store, comp, snap_pool)
            return None
    lineup = store.get_competition_scenarios(comp.id) or [
        (comp.scenario_name, comp.scenario_version)
    ]
    for s_name, s_ver in lineup:
        if not scenario_mod.load_pool_spec(store, s_name, s_ver):
            return no_pool_message(s_name)
    return None


def start_template_blocker(store: Store, comp: CompetitionRecord) -> Optional[str]:
    """The start gate: why the competition must not open, or ``None``. Never
    demands a portal; refuses only a verified wrong-template pool."""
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
            student = str(v.get("student_id") or "")
            if v.get("pool") == pool_code or (
                    student_re is not None and student_re.match(student)):
                vmids.append(v.get("vmid"))
        if vmids:
            return vmids
        if attempt + 1 < tries:
            time.sleep(2.0)
    return []


def extend_pool_expiry(store: Store, comp: CompetitionRecord,
                       extension_s: int, *, margin_s: float = 300.0) -> dict:
    """Bump the portal's reclaim clock when overtime would outlive it (the
    portal expires VMs on its own schedule, independent of the engine's clocks)."""
    base, _secret = config()
    password = _admin_password()
    multi = is_multi(store, comp)
    if multi:
        pins = [(s_name, code, name) for s_name, code, name
                in store.list_competition_pools(comp.id) if code]
    else:
        pins = ([(comp.scenario_name, comp.workshop_pool_code,
                  pool_name_for(comp))] if comp.workshop_pool_code else [])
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
    hours = max(1, -(-int(extension_s) // 3600))
    outcomes, needed = [], []
    for s_name, code, stored_name in pins:
        pool_name = stored_name or workshop.competition_pool_name(comp.slug)
        expected = int(getattr(store.get_competition(comp.id),
                               "max_players", 0) or 0) or len(tight)
        vmids = _pool_vmids(base, password, pool_name, code, expected,
                            attempts=2)
        needed.extend(vmids)
        if vmids:
            outcomes.extend(workshop.extend_vms(base, password, vmids, hours))
    if not outcomes:
        return {"bumped": False,
                "reason": "no portal VMs found for the pool",
                "needed_by": sorted({p.display_name for p, _s in tight})}
    return {"bumped": True, "hours": hours, "outcomes": outcomes}


def cleanup_pool(store: Store, comp: Optional[CompetitionRecord]) -> dict:
    """Release a competition's VMs and drop its pool(s); only pools this engine
    provisioned (names anchored on this competition's slug) are deleted, and a
    pin whose work failed is kept for the next sweep."""
    stats = {"released": 0, "destroyed": 0, "deleted": False,
             "legacy": False, "pool_missing": False,
             "destroy_pending": False}
    if comp is None:
        return stats
    multi = is_multi(store, comp)
    if multi:
        pins = [(s_name, code, name) for s_name, code, name
                in store.list_competition_pools(comp.id) if code]
    else:
        if not comp.workshop_pool_code:
            return stats
        pins = [(comp.scenario_name, comp.workshop_pool_code,
                 pool_name_for(comp))]
    if not pins:
        return stats
    base, _secret = config()
    password = _admin_password()
    # Release claimed VMs once, before any pool is destroyed: the uids are
    # the competition's, not per-pool.
    released = 0
    if base and password:
        for p in store.list_players(comp.id):
            slots = store.list_run_slots(p.player_id)
            uids = {s.claim_uid for s in slots if s.claim_uid}
            if p.claim_uid:
                uids.add(p.claim_uid)  # the mirror's uid (deduped)
            for uid in sorted(uids):
                try:
                    workshop.release_vm(base, uid)
                    released += 1
                except workshop.WorkshopError:
                    pass
    for s_name, pinned, owned_name in pins:
        one = {"released": released if s_name == pins[0][0] else 0,
               "destroyed": 0, "deleted": False,
               "legacy": False, "pool_missing": False,
               "destroy_pending": False}
        done = _cleanup_pool_pin(store, comp, s_name, pinned, owned_name,
                                 multi, base, password, one)
        for key in ("released", "destroyed"):
            stats[key] += one[key]
        for key in ("deleted", "legacy", "pool_missing", "destroy_pending"):
            stats[key] = stats[key] or one[key]
        if done:
            _pool_clear(store, comp, s_name, multi)
            store.add_audit(
                "system", "competition_pool_cleanup", comp.id,
                details_json=json.dumps(
                    {"pool": pinned,
                     **({"scenario": s_name} if multi else {}), **one}))
            print(f"competition {comp.slug}: pool {pinned} cleaned up {one}",
                  flush=True)
    return stats


def _cleanup_pool_pin(store, comp, s_name, pinned, owned_name, multi,
                      base, password, stats) -> bool:
    if not (base and password):
        return True
    try:
        pools = workshop.list_pools(base, password)
    except workshop.WorkshopError:
        return False
    entry = next((p for p in pools if isinstance(p, dict)
                  and p.get("code") == pinned), None)
    # The anchored name is the ownership proof: anything not ours is the
    # operator's pool -- drop the pin, leave it alone.
    ours = (owned_name, workshop.competition_pool_name(comp.slug))
    if entry is not None and entry.get("name") not in ours:
        stats["legacy"] = True
        return True
    # Anchor the clone sweep on the pool's ACTUAL name: a legacy-named pool
    # lists its clones as <legacy-name>-<n>, not <per-entry-name>-<n>.
    pool_vm_name = (entry or {}).get("name") or owned_name
    # The claimed VMs were already released; destroy every clone that
    # belongs to this pool, whether or not the config still exists.
    expected = int((entry or {}).get("count")
                   or (entry or {}).get("total") or 0)
    try:
        vmids = _pool_vmids(base, password, pool_vm_name, pinned, expected,
                            attempts=None if entry is not None else 3)
    except workshop.WorkshopError:
        return False
    if vmids:
        try:
            job = workshop.destroy_vms(base, password, vmids)
        except workshop.WorkshopError:
            return False
        if job.get("status") == "error":
            return False
        stats["destroyed"] += len(vmids)
        if job.get("status") != "done":
            stats["destroy_pending"] = True
            # Keep the pin: the destroy job is still running and the next sweep
            # must verify the clones are actually gone.
            print(f"competition {comp.slug}: pool {pinned} destroy "
                  f"pending {stats}", flush=True)
            return False
    if entry is not None:
        try:
            workshop.delete_pool(base, password, pinned)
            stats["deleted"] = True
        except workshop.WorkshopError:
            return False
    else:
        stats["pool_missing"] = True
        # Deleting the config can race a clone registering itself. Sweep once
        # more; the portal keeps the VM entry (and its pool code) even without
        # a saved config.
    try:
        late = _pool_vmids(base, password, pool_vm_name, pinned, expected=0,
                           attempts=1)
    except workshop.WorkshopError:
        late = []
    if late:
        try:
            job = workshop.destroy_vms(base, password, late)
        except workshop.WorkshopError:
            return False
        if job.get("status") == "error":
            return False
        stats["destroyed"] += len(late)
        if job.get("status") != "done":
            stats["destroy_pending"] = True
            print(f"competition {comp.slug}: pool {pinned} late destroy "
                  f"pending {stats}", flush=True)
            return False
    return True

