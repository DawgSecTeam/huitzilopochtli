"""Pool pre-deployment and autowarm workers (extracted from engine/claims.py)."""
import json
import os
import threading
import time
from uuid import uuid4
from typing import Optional

from engine import (competition, pools as _pools_mod, provision_queue as _pqueue,
                    scenario as scenario_mod, workshop)
from engine.pools import (
    DEFAULT_RUNTIME,
    _admin_password,
    _pin_is_alive,
    _pin_pool,
    _pool_clear,
    _pool_lock,
    _pool_pin,
    config,
    enabled,
    ensure_pool,
    is_multi,
    lineup_of,
    live_pool_status,
    pool_name_for,
    predeploy_blocker,
    scenario_pool_name,
)
from engine.store import CompetitionRecord, Store

WARM_MAX = 200
WARM_WAIT_S = 2400.0
MAX_WARM_JOBS_DEFAULT = 2
AUTOWARM_TARGET_DEFAULT = 2
AUTOWARM_COOLDOWN_S = 120.0

_WARM_JOBS = DEFAULT_RUNTIME.warm_jobs
_WARM_LOCK = DEFAULT_RUNTIME.warm_lock
_WARM_GATE = DEFAULT_RUNTIME.warm_gate
_WARM_GATE_LOCK = DEFAULT_RUNTIME.warm_gate_lock
_AUTOWARM_LAST_LOCK = DEFAULT_RUNTIME.autowarm_last_lock
_AUTOWARM_LAST = DEFAULT_RUNTIME.autowarm_last


def max_warm_jobs() -> int:
    """Concurrent pre-deploy cap (env: HUITZILOPOCHTLI_MAX_WARM_JOBS)."""
    try:
        return max(1, int(os.environ.get("HUITZILOPOCHTLI_MAX_WARM_JOBS",
                                         MAX_WARM_JOBS_DEFAULT)))
    except (TypeError, ValueError):
        return MAX_WARM_JOBS_DEFAULT


def _warm_gate() -> threading.BoundedSemaphore:
    global _WARM_GATE
    size = max_warm_jobs()
    with _WARM_GATE_LOCK:
        if _WARM_GATE is None or _WARM_GATE[0] != size:
            _WARM_GATE = (size, threading.BoundedSemaphore(size))
        return _WARM_GATE[1]


def _warm_job_update(comp_id: str, **fields) -> None:
    with _WARM_LOCK:
        job = _WARM_JOBS.get(comp_id)
        if job is not None:
            job.update(fields)


def warm_status(comp_id: str) -> dict:
    with _WARM_LOCK:
        job = _WARM_JOBS.get(comp_id)
        return dict(job) if job is not None else {"status": "idle"}


def autowarm_target() -> int:
    try:
        return max(0, int(os.environ.get("HUITZILOPOCHTLI_AUTOWARM_TARGET",
                                         AUTOWARM_TARGET_DEFAULT)))
    except (TypeError, ValueError):
        return AUTOWARM_TARGET_DEFAULT


def autowarm_enabled() -> bool:
    raw = os.environ.get("HUITZILOPOCHTLI_AUTOWARM", "1").strip().lower()
    return raw not in ("0", "false", "no", "off")


def autowarm_tick(store: Store, comp: CompetitionRecord, *,
                  now: Optional[float] = None, stats: Optional[dict] = None,
                  force: bool = False) -> int:
    target = autowarm_target()
    if not autowarm_enabled() or target < 1 or comp.status != "live":
        return 0
    base, _secret = config()
    password = _admin_password()
    if not (base and password):
        return 0
    now = time.time() if now is None else now
    multi = is_multi(store, comp)
    pins = [(s_name, code) for s_name, code, _nm
            in store.list_competition_pools(comp.id) if code]
    if not multi and comp.workshop_pool_code and \
            not any(code == comp.workshop_pool_code for _n, code in pins):
        pins.append((comp.scenario_name, comp.workshop_pool_code))
    total_deficit = 0
    for s_name, pool_code in pins:
        key = comp.id if not multi else f"{comp.id}|{s_name}"
        with _AUTOWARM_LAST_LOCK:
            if not force and now - _AUTOWARM_LAST.get(key, 0.0) \
                    < AUTOWARM_COOLDOWN_S:
                continue
            _AUTOWARM_LAST[key] = now
        try:
            snap = workshop.pool_snapshot(base, password, pool_code)
            if snap is None:
                continue
            # Boxes already on their way count against the deficit: without
            # this, a pre-deploy and the next autowarm tick both ask for the
            # same boxes and the portal refuses the second call.
            deficit = (target - int(snap.get("available") or 0)
                       - _pqueue.DEFAULT_QUEUE.outstanding(comp.id, pool_code))
            if deficit > 0:
                with _pools_mod.portal_operation(comp.id) as allowed:
                    fresh = store.get_competition(comp.id)
                    if (not allowed or fresh is None or fresh.status != "live"
                            or _pool_pin(store, fresh, s_name, multi)[0] != pool_code):
                        continue
                    _pqueue.DEFAULT_QUEUE.grow(comp.id, base, password,
                                               pool_code, deficit)
                store.add_audit("system", "competition_autowarm", comp.id,
                                details_json=json.dumps(
                                    {"deficit": deficit, "target": target,
                                     "scenario": s_name}))
                if stats is not None:
                    stats["autowarmed"] = stats.get("autowarmed", 0) + 1
                total_deficit += deficit
        except workshop.WorkshopError as exc:
            print(f"competition {comp.slug}: auto-warm failed: {exc}", flush=True)
    return total_deficit


PORTAL_MISSING = ("The workshop portal is not configured "
                  "(HUITZILOPOCHTLI_WORKSHOP_URL), so there is nowhere to "
                  "pre-deploy boxes to.")
PORTAL_PASSWORD_MISSING = (
    "The workshop portal admin password "
    "(HUITZILOPOCHTLI_WORKSHOP_ADMIN_PASSWORD) is not set, so the engine "
    "cannot ask the portal to clone boxes.")

POOL_SOURCE_MISSING_SHORT = "No pool to pre-deploy from"


def start_warm(store: Store, comp: CompetitionRecord, count) -> dict:
    try:
        count = int(count)
    except (TypeError, ValueError):
        return {"status": "error", "error": "Box count must be a number."}
    if count < 1 or count > WARM_MAX:
        return {"status": "error",
                "error": f"Box count must be between 1 and {WARM_MAX}."}
    extended = None
    with _WARM_LOCK:
        _prune_warm_jobs_locked()
        existing = _WARM_JOBS.get(comp.id)
        if existing is not None and existing.get("status") in ("running",
                                                               "queued"):
            extended = _extend_warm_job_locked(existing, count)
    if extended is not None:
        if extended.get("status") != "error":
            store.add_audit("admin", "competition_warm_extended", comp.id,
                            details_json=json.dumps(
                                {"added": int(count),
                                 "requested": extended.get("requested")}))
        return extended
    blocker = predeploy_blocker(store, comp)
    if blocker:
        store.add_audit("system", "competition_warm_blocked", comp.id,
                        details_json=json.dumps(
                            {"requested": count, "reason": blocker[:300]}))
        return {"status": "error", "requested": count, "blocked": True,
                "error": blocker}
    with _WARM_LOCK:
        _prune_warm_jobs_locked()
        existing = _WARM_JOBS.get(comp.id)
        if existing is not None and existing.get("status") in ("running",
                                                               "queued"):
            return dict(existing)
        job = {
            "job_id": uuid4().hex,
            "status": "queued", "requested": count,
            "pool_code": comp.workshop_pool_code,
            "available": 0, "total": 0, "in_use": 0,
            "started_at": time.time(), "finished_at": None, "error": None,
        }
        _WARM_JOBS[comp.id] = job
    threading.Thread(target=_warm_worker, name=f"warm-{comp.slug}",
                     args=(store, comp.id, count), daemon=True).start()
    return dict(job)


def _extend_warm_job_locked(job: dict, count: int) -> dict:
    """Add ``count`` boxes to a running pre-deploy. Caller holds _WARM_LOCK.

    Pressing the button again means "two more", not "cancel and start over":
    the job's requested total grows, and every pool in the job re-derives its
    target from it on the next poll. The queue serves the extra boxes in their
    own right, so they arrive after anything requested in between."""
    extra = int(job.get("extra") or 0) + int(count)
    requested = int(job.get("count") or job.get("requested") or 0) + extra
    if requested > WARM_MAX:
        return {"status": "error", "requested": requested,
                "error": f"A competition pre-deploys at most {WARM_MAX} "
                         f"boxes at a time."}
    job["extra"] = extra
    job["requested"] = requested
    job["count"] = requested
    return dict(job)


def _prune_warm_jobs_locked(max_age: float = 3600.0) -> None:
    now = time.time()
    for cid, job in list(_WARM_JOBS.items()):
        if job.get("status") in ("running", "queued"):
            continue
        done = job.get("finished_at") or job.get("started_at") or 0
        if now - float(done) > max_age:
            _WARM_JOBS.pop(cid, None)


def _warm_worker(store: Store, comp_id: str, count: int) -> None:
    gate = _warm_gate()
    gate.acquire()
    try:
        _warm_job_update(comp_id, status="running", started_at=time.time())
        comp = store.get_competition(comp_id)
        if comp is None:
            raise RuntimeError("competition disappeared before pre-deploy")
        result = warm_boxes(store, comp, count)
        result["finished_at"] = time.time()
        _warm_job_update(comp_id, **result)
    except Exception as exc:
        _warm_job_update(comp_id, status="error", error=str(exc)[:300],
                         finished_at=time.time())
        print(f"competition {comp_id}: pre-deploy failed: {exc}", flush=True)
    finally:
        gate.release()


def warm_requested(comp_id: str, base_count: int):
    """How many boxes this competition's running job currently asks for.

    A second "pre-deploy N" click while the job runs adds to the job's
    ``extra`` instead of being refused, so the total the card shows (and the
    target every pool of the job converges on) grows by N."""

    def wanted() -> int:
        job = _WARM_JOBS.get(comp_id) or {}
        return int(job.get("extra") or 0) + int(base_count)

    return wanted


def warm_boxes(store: Store, comp: CompetitionRecord, count: int, *,
               wait_s: Optional[float] = None) -> dict:
    """Fill every pool of the competition with ``count`` boxes (one pool per
    lineup entry); never raises (status ``ready`` | ``timeout`` | ``error``)."""
    lineup = store.get_competition_scenarios(comp.id)
    wanted = warm_requested(comp.id, count)
    if not lineup or len(lineup) <= 1:
        return _warm_one(store, comp, count, wait_s=wait_s, wanted=wanted)
    states: dict = {}
    lock = threading.Lock()

    def progress(state: dict) -> None:
        with lock:
            states[state["scenario_name"]] = state
            _warm_job_update(comp.id, **warm_aggregate(states))

    def work(name: str, version: int) -> None:
        try:
            result = _warm_one(store, comp, count, wait_s=wait_s,
                               scenario_name=name, scenario_version=version,
                               multi=True, on_progress=progress, wanted=wanted)
        except Exception as exc:
            result = {"status": "error", "requested": count,
                      "scenario_name": name, "error": str(exc)[:300]}
        with lock:
            states[name] = {**result, "scenario_name": name}

    threads = [threading.Thread(target=work, args=(name, version),
                                name=f"warm-{comp.slug}-{name[:20]}",
                                daemon=True)
               for name, version in lineup]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    with lock:
        out = warm_aggregate(states)
    errors = [v.get("error") for v in states.values()
              if v.get("status") == "error"]
    timeouts = [v for v in states.values() if v.get("status") == "timeout"]
    if errors:
        out.update(status="error", requested=count, error=errors[0])
    elif timeouts:
        out.update(status="timeout", requested=count,
                   error="not every lineup entry was ready before the deadline")
    else:
        out.update(status="ready", requested=wanted())
    return out


def warm_aggregate(states: dict) -> dict:
    values = list(states.values())
    return {
        "available": sum(int(v.get("available") or 0) for v in values),
        "total": sum(int(v.get("total") or 0) for v in values),
        "in_use": sum(int(v.get("in_use") or 0) for v in values),
        "target": sum(int(v.get("target") or 0) for v in values),
        "pool_code": values[0].get("pool_code") if values else None,
        "pools": [
            {"scenario_name": v.get("scenario_name"),
             "pool_code": v.get("pool_code"),
             "available": v.get("available"),
             "total": v.get("total"),
             "in_use": v.get("in_use"),
             "target": v.get("target"),
             "status": v.get("status"),
             "error": v.get("error")}
            for v in values],
    }


def _warm_one(store: Store, comp: CompetitionRecord, count: int, *,
              wait_s: Optional[float] = None,
              scenario_name: Optional[str] = None,
              scenario_version: Optional[int] = None,
              multi: bool = False,
              on_progress=None,
              wanted=None) -> dict:
    """Warm one pool to ``count`` boxes (or to whatever ``wanted()`` says now).

    ``wanted`` is how a second "pre-deploy N" click while this job is running
    extends the target instead of being refused: the caller bumps the job's
    requested total and this loop re-reads it on every poll."""
    scenario_name = scenario_name or comp.scenario_name
    scenario_version = (scenario_version if scenario_version is not None
                        else comp.scenario_version)
    pool_name = None
    try:
        count = int(count)
    except (TypeError, ValueError):
        return {"status": "error", "error": "Box count must be a number.",
                "requested": count, "scenario_name": scenario_name}
    if count < 1 or count > WARM_MAX:
        return {"status": "error",
                "error": f"Box count must be between 1 and {WARM_MAX}.",
                "requested": count, "scenario_name": scenario_name}
    base, _secret = config()
    password = _admin_password()
    if not base:
        return {"status": "error", "requested": count,
                "scenario_name": scenario_name,
                "error": "the workshop portal is not configured"}
    if not password:
        return {"status": "error", "requested": count,
                "scenario_name": scenario_name,
                "error": "the workshop admin password is not configured"}
    known, _ = _pool_pin(store, comp, scenario_name, multi)
    for attempt in range(31):
        pool_code, error, provisioned = ensure_pool(
            store, comp, (scenario_name, scenario_version), minimum_boxes=count,
            report_provisioned=True)
        if pool_code or "already running" not in (error or "").lower() or attempt == 30:
            break
        time.sleep(10)
    if not pool_code:
        return {"status": "error", "requested": count,
                "scenario_name": scenario_name, "error": error}
    comp = store.get_competition(comp.id) or comp
    pool_name = _pool_pin(store, comp, scenario_name, multi)[1]
    created = known != pool_code
    started = time.time()
    deadline = started + (WARM_WAIT_S if wait_s is None else max(1.0, wait_s))
    available = total = in_use = 0
    target = None
    available0 = None
    total0 = None
    while True:
        current = store.get_competition(comp.id)
        if current is None or current.status == 'ended':
            return {"status": "error", "scenario_name": scenario_name,
                    "error": "the competition has ended"}
        try:
            snap = workshop.pool_snapshot(base, password, pool_code)
        except workshop.WorkshopError as exc:
            return {"status": "error", "requested": count,
                    "scenario_name": scenario_name, "pool_code": pool_code,
                    "available": available, "total": total, "in_use": in_use,
                    "error": str(exc)}
        if snap is None:
            return {"status": "error", "requested": count,
                    "scenario_name": scenario_name, "pool_code": pool_code,
                    "available": available, "total": total, "in_use": in_use,
                    "error": "the portal no longer lists the competition's pool"}
        available = int(snap.get("available") or 0)
        total = int(snap.get("total") or 0)
        in_use = int(snap.get("in_use") or 0)
        want = int(wanted() if wanted is not None else count)
        if available0 is None:
            available0 = available
        if total0 is None:
            total0 = total
        # A pool this run created had no boxes to start from, so its target is
        # the requested total; an existing pool grows by the requested amount.
        target = want if created else available0 + want
        # Dispatching is measured against the pool's own size, not against
        # what is currently claimable: a clone landing raises ``total`` even
        # when a player claims it a second later, so a busy pool cannot look
        # like it still needs boxes it already has.
        target_total = total0 + want
        state = {"status": "running", "scenario_name": scenario_name,
                 "pool_code": pool_code, "available": available,
                 "total": total, "in_use": in_use, "target": target,
                 "requested": want}
        if on_progress is not None:
            on_progress(state)
        else:
            _warm_job_update(comp.id, pool_code=pool_code,
                             available=available, total=total,
                             in_use=in_use, target=target,
                             requested=want)
        if available >= target:
            return {"status": "ready", "requested": want,
                    "scenario_name": scenario_name, "pool_name": pool_name,
                    "pool_code": pool_code, "available": available,
                    "total": total, "in_use": in_use, "target": target,
                    "waited_s": round(time.time() - started, 1)}
        now = time.time()
        if now >= deadline:
            return {"status": "timeout", "requested": count,
                    "scenario_name": scenario_name, "pool_code": pool_code,
                    "available": available, "total": total, "in_use": in_use,
                    "target": target, "waited_s": round(now - started, 1),
                    "error": (f"only {available} of {target} boxes were ready "
                              f"after {int(now - started)} s")}
        # Ask for what is missing and not already on its way. Repeating this
        # every poll is what makes a second click additive, and asking the
        # queue (never the portal directly) is what keeps the engine from
        # walking into "a provision job is already running".
        shortfall = (target_total - total
                     - _pqueue.DEFAULT_QUEUE.outstanding(comp.id, pool_code))
        if shortfall > 0:
            with _pools_mod.portal_operation(comp.id) as allowed:
                current = store.get_competition(comp.id)
                if (not allowed or current is None or current.status == "ended"
                        or _pool_pin(store, current, scenario_name, multi)[0] != pool_code):
                    return {"status": "error", "scenario_name": scenario_name,
                            "error": "the competition pool is no longer active"}
                _pqueue.DEFAULT_QUEUE.grow(comp.id, base, password,
                                           pool_code, shortfall)
        time.sleep(3.0)


def autowarm_thread_entry(store: Store, competition_id: str) -> None:
    comp = store.get_competition(competition_id)
    if comp is not None:
        autowarm_tick(store, comp)


