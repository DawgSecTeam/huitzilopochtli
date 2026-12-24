"""Shared admin lifecycle operations and persisted workflow jobs."""
import json
import logging
import threading
import time

from engine import competition, scenario as scenario_mod, web
from engine import pools, warmer
from engine.warmer import WARM_MAX


def _strict_int(body, key, default):
    """JSON numbers only: no bool (an int subclass), no float truncation,
    no numeric strings -- the caller's type confusion must not silently
    become a different value."""
    v = body.get(key, default)
    if type(v) is not int:
        raise ValueError(f"{key} must be an integer.")
    return v


def create_draft(store, body):
    """Create a draft using the same input contract as the admin JSON API."""
    theme = json.dumps({"accent": web.sanitize_accent(body.get("accent") or "#5f4a38")})
    slug = str(body.get("slug", "")).strip()
    if not slug:
        slug = competition.derive_slug(
            str(body.get("name", "")),
            {c.slug for c in store.list_competitions()})
    scenario_name = str(body.get("scenario_name", ""))
    scenario_mod.sync_box_scenarios(store)
    raw_scenarios = body.get("scenarios")
    lineup = None
    if isinstance(raw_scenarios, list) and raw_scenarios:
        lineup = []
        for entry in raw_scenarios:
            if isinstance(entry, dict):
                e_name = str(entry.get("name", ""))
                e_ver = entry.get("version")
            else:
                e_name, _, v = str(entry).rpartition("|")
                e_ver = int(v) if v.strip().isdigit() else None
            if not e_name:
                raise ValueError("scenario entries need a name")
            if e_ver is None:
                cur = scenario_mod.current_box_scenario(e_name)
                if cur is None:
                    raise ValueError(
                        f"scenario {e_name!r} is not in the box "
                        "folder; pass its version explicitly")
                e_ver = cur[0]
            if type(e_ver) is not int:
                raise ValueError(
                    f"scenario {e_name!r}: version must be an integer.")
            lineup.append((e_name, e_ver))
        scenario_name = lineup[0][0]
        scenario_version = lineup[0][1]
        if any(store.get_scenario(n, v) is None
               for n, v in lineup):
            raise ValueError(
                "a lineup scenario is not on the engine; sync the "
                "box folder or upload the record")
    else:
        raw_version = body.get("scenario_version")
        current = scenario_mod.current_box_scenario(scenario_name)
        if raw_version is None:
            if current is None:
                raise ValueError(
                    f"scenario {scenario_name!r} is not in the engine's "
                    f"box folder; pass scenario_version explicitly")
            scenario_version = current[0]
        else:
            if type(raw_version) is not int:
                raise ValueError("scenario_version must be an integer.")
            scenario_version = raw_version
            if current is not None and scenario_version != current[0]:
                raise ValueError(
                    f"Scenario {scenario_name} v{scenario_version} is not "
                    f"current (engine has v{current[0]}). There is no migrate "
                    f"step: discard this competition and create it again from the "
                    f"current scenario (New competition on the admin console at /admin).")
        if store.get_scenario(scenario_name, scenario_version) is None:
            raise ValueError(
                f"Scenario {scenario_name} v{scenario_version} is not on "
                f"the engine; the engine's box folder has no such "
                f"scenario.")
    # Pools are provisioned per competition at claim time; no caller-chosen
    # pool is accepted.
    auto_end = body.get("auto_end", False)
    if type(auto_end) is not bool:
        raise ValueError("auto_end must be true or false.")
    join_instructions = body.get("join_instructions")
    if join_instructions is not None and not isinstance(join_instructions, str):
        raise ValueError("join_instructions must be a string.")
    comp = competition.create_competition(
        store, slug=slug,
        name=body.get("name", ""),
        scenario_name=(lineup[0][0] if lineup else scenario_name),
        scenario_version=(lineup[0][1] if lineup
                          else scenario_version),
        max_players=_strict_int(body, "max_players", 32),
        duration_s=_strict_int(body, "duration_s", 7200),
        theme_json=theme,
        join_instructions=join_instructions,
        auto_end=auto_end,
        max_team_members=_strict_int(body, "max_team_members", 10),
        scenarios=lineup,
    )
    return comp


class OperationConflict(ValueError):
    """The current engine state prevents this admin operation."""


def record_create(store, comp, actor, remote_addr):
    store.add_audit(
        actor, "competition_create", comp.id,
        details_json=json.dumps({
            "slug": comp.slug, "name": comp.name,
            "scenario_name": comp.scenario_name,
            "scenario_version": comp.scenario_version,
            "max_players": comp.max_players,
            "max_team_members": comp.max_team_members,
        }),
        remote_addr=remote_addr,
    )


def start_competition(store, comp, actor, remote_addr, *, operation_id=None, warmed=None):
    """Apply the same checks and transition for console, API and workflow starts."""
    lineup = store.get_competition_scenarios(comp.id) or [
        (comp.scenario_name, comp.scenario_version)
    ]
    for name, version in lineup:
        current = scenario_mod.current_box_scenario(name)
        if current is not None and version != current[0]:
            return False, "Scenario version moved on", (
                f"Scenario {name} v{version} is not current (engine has v{current[0]}). "
                "There is no migrate step: discard this competition and create it again from "
                "the current scenario (New competition on the admin console at /admin), then start that one."
            )

    blocker = pools.start_template_blocker(store, comp) if comp.status == "draft" else None
    with store.atomic():
        fresh = store.get_competition(comp.id)
        if fresh is None or fresh.status != "draft":
            status = fresh.status if fresh else "missing"
            message = f"Only a draft competition can be started; this one is {status}."
            store.add_audit(actor, "competition_start_refused", comp.id,
                            details_json=json.dumps({"status": status, "refused": True}),
                            remote_addr=remote_addr)
            return False, "Cannot start", message
        if blocker:
            store.add_audit(actor, "competition_start_blocked", comp.id,
                            details_json=json.dumps({"reason": blocker[:300]}),
                            remote_addr=remote_addr)
            return False, "Cannot start", blocker
        if warmed is not None:
            pinned = {name: code for name, code, _ in store.list_competition_pools(comp.id) if code}
            if not pinned and len(lineup) == 1 and fresh.workshop_pool_code:
                pinned[fresh.scenario_name] = fresh.workshop_pool_code
            if set(warmed) != {name for name, _ in lineup} or warmed != pinned:
                return False, "Cannot start", "The ready pools changed before start. Check pool status."
        store.start_competition(comp.id)
        cleared = fresh.scheduled_end_at is not None and fresh.scheduled_end_at <= time.time()
        if cleared:
            store.update_competition(comp.id, scheduled_end_at=None)
            store.add_audit(actor, "competition_schedule_end_cleared", comp.id,
                            details_json=json.dumps({
                                "scheduled_end_at": fresh.scheduled_end_at,
                                "reason": "start after the scheduled end had passed",
                            }), remote_addr=remote_addr)
        store.add_audit(actor, "competition_start", comp.id, remote_addr=remote_addr)
        if operation_id:
            store.update_admin_operation(operation_id, "succeeded", "live")
        return cleared, None, None


def end_competition(store, competition_id, actor, remote_addr):
    """End once; duplicate End requests neither audit nor redo player updates."""
    with store.atomic():
        changed = store.end_competition(competition_id)
        if changed:
            store.add_audit(actor, "competition_end", competition_id,
                            remote_addr=remote_addr)
        return changed


def operation_status(store, operation_id):
    with store.atomic():
        row = store.get_admin_operation(operation_id)
        if row is None:
            return None
        competition_id = row["competition_id"]
        if (row["kind"] == "teardown" and row["status"] == "pending"
                and not store.has_pool_cleanup(competition_id)
                and warmer.warm_status(competition_id).get("status") not in ("queued", "running")):
            store.update_admin_operation(operation_id, "succeeded", "cleaned")
            row = store.get_admin_operation(operation_id)
        return {"operation_id": row["id"], **{
            key: row[key] for key in ("kind", "competition_id", "status", "step", "error")
        }}


def deploy(store, body, actor, remote_addr):
    slug = body.get("slug")
    count = body.get("warm_count")
    if not isinstance(slug, str) or competition.validate_slug(slug):
        raise ValueError("Supply a valid explicit competition slug.")
    if type(count) is not int or not 1 <= count <= WARM_MAX:
        raise ValueError(f"warm_count must be between 1 and {WARM_MAX}.")
    request = json.dumps(body, sort_keys=True)
    with store.atomic():
        existing = store.find_admin_operation("deploy", slug)
        if existing:
            if request != existing["request_json"]:
                raise OperationConflict("This deployment slug already has a different request.")
            return operation_status(store, existing["id"])
        comp = create_draft(store, body)
        record_create(store, comp, actor, remote_addr)
        job = store.create_admin_operation("deploy", slug, request, comp.id, "draft_created")
        store.add_audit(actor, "competition_deploy_requested", comp.id, remote_addr=remote_addr)
    worker = threading.Thread(
        target=_run_deployment, args=(store, comp.id, job["id"], count, actor, remote_addr),
        name=f"deploy-{slug}", daemon=True,
    )
    try:
        worker.start()
    except RuntimeError:
        store.update_admin_operation(job["id"], "failed", "draft_created",
                                     "Could not start deployment worker. Inspect the draft.")
    return operation_status(store, job["id"])


def _run_deployment(store, competition_id, operation_id, count, actor, remote_addr):
    step = "draft_created"
    try:
        comp = store.get_competition(competition_id)
        if comp is None or comp.status != "draft":
            raise OperationConflict("Deployment requires a draft competition.")
        result = warmer.start_warm(store, comp, count)
        if result["status"] == "error":
            raise OperationConflict(result.get("error") or "Could not warm the competition.")
        warm_job_id = result["job_id"]
        step = "warming"
        store.update_admin_operation(operation_id, "pending", step)
        while result["status"] in ("queued", "running"):
            time.sleep(0.25)
            comp = store.get_competition(competition_id)
            if comp is None or comp.status != "draft":
                raise OperationConflict("Competition left draft while warming.")
            result = warmer.warm_status(competition_id)
            if result.get("job_id") != warm_job_id:
                raise OperationConflict("The warm job changed before start. Check warm status.")
        if result["status"] != "ready":
            raise OperationConflict(result.get("error") or f"Warm finished with {result['status']}.")
        step = "starting"
        store.update_admin_operation(operation_id, "pending", step)
        comp = store.get_competition(competition_id)
        if comp is None:
            raise OperationConflict("Competition was removed before start.")
        ready = result.get("pools") or [result]
        warmed = {entry["scenario_name"]: entry["pool_code"]
                  for entry in ready if entry["status"] == "ready"}
        _, _, error = start_competition(store, comp, actor, remote_addr,
                                        operation_id=operation_id, warmed=warmed)
        if error:
            raise OperationConflict(error)
    except Exception as exc:
        error = str(exc)[:400] if isinstance(exc, OperationConflict) else "Deployment failed inside the engine."
        if not isinstance(exc, OperationConflict):
            logging.getLogger(__name__).exception("Deployment %s failed", operation_id)
        store.update_admin_operation(operation_id, "failed", step, error)
        store.add_audit(actor, "competition_deploy_failed", competition_id,
                        details_json=json.dumps({"step": step}), remote_addr=remote_addr)


def teardown(store, competition_id, actor, remote_addr):
    with store.atomic():
        existing = store.find_admin_operation("teardown", competition_id)
        if existing:
            return operation_status(store, existing["id"])
        comp = store.get_competition(competition_id)
        if comp is None:
            return None
        end_competition(store, competition_id, actor, remote_addr)
        job = store.create_admin_operation("teardown", competition_id, "{}",
                                           competition_id, "cleanup")
        return operation_status(store, job["id"])
