"""POST /checkin handler logic. See architecture.md §14.2."""
import base64
import dataclasses
import json
import sqlite3
import time
from typing import Optional

import engine.sla as sla
import engine.adversary_oracle as adversary_oracle
import engine.claims as claims
import engine.competition as competition
from common import canon
from common.evaluator import evaluate
from common.matchers import evaluate_matcher
from common.schema import (
    Bundle, Category, CheckinResponse, CheckResult, CollectorStatus,
    Directive, Rubric, SCHEMA_VERSION, SLA_HISTORY_MAX, ScoreBreakdown,
    SlaStatus, scoring_component,
)
from common.version import AGENT_VERSION
from engine import scenario as scenario_mod
from engine import verify_gate
from engine.store import Store
from engine.wire import (
    WireError,
    agent_version_compatible as _agent_version_compatible,
)


class CheckinError(WireError):
    """Raised by handle_checkin() on any fail-closed verification step; the HTTP
    layer maps status_code/message (and last_seq) onto the wire response."""

    def __init__(self, status_code, message, last_seq=None):
        extra = {"last_seq": last_seq} if last_seq is not None else None
        super().__init__(status_code, message, extra=extra)
        self.last_seq = last_seq


def _forensics_check_ids(rubric: Optional[Rubric]) -> set:
    """The rubric's forensics ids: its ``answer_equals`` entries. The ``fq-`` id
    prefix is author convention, not contract -- discriminate on the matcher tag."""
    if rubric is None:
        return set()
    return {entry.check_id for entry in rubric.entries
            if scoring_component(entry.matcher, entry.sla) == "forensics"}


def _redact_for_box(score, evidence_by_check_id: dict,
                    *, hide_forensics: bool = False,
                    forensics_ids: Optional[set] = None,
                    titles: Optional[dict] = None) -> None:
    """Reduce the score to the positive-only facts the box may see: matcher
    reasons embed expected values (the answer key), so they are replaced with the
    box's own evidence reason, and a failed zero-point check is itself a spoiler."""
    def _is_forensics(check_id: str) -> bool:
        if forensics_ids is not None:
            return check_id in forensics_ids
        return check_id.startswith("fq-")

    visible = []
    for result in score.results:
        if hide_forensics and _is_forensics(result.check_id):
            continue
        if not (result.passed or result.awarded_points != 0):
            continue
        ev = evidence_by_check_id.get(result.check_id)
        result.reason = ev.reason if ev is not None and ev.reason else ""
        result.title = (titles or {}).get(result.check_id, "")
        visible.append(result)
    score.results = visible


def _entry_matcher(rubric: Rubric, check_id: str) -> dict:
    for entry in rubric.entries:
        if entry.check_id == check_id:
            return entry.matcher
    return {"tag": "equals", "value": None}


class _Clock:
    """Trivial Clock fixed to the engine's authoritative received_at."""

    def __init__(self, received_at: float):
        self._received_at = received_at

    def now(self) -> float:
        return self._received_at


def _stored_sla_status(data: dict) -> list:
    """Rehydrate the safe part of a stored score for a finished run: the stored
    score_json still contains matcher reasons (the answer key), so only service
    state and tick history are replayed to the box."""
    out = []
    for entry in data.get("sla_status") or []:
        if not isinstance(entry, dict):
            continue
        check_id = entry.get("check_id")
        if not isinstance(check_id, str) or not check_id:
            continue
        try:
            accrued = int(entry.get("accrued_points", 0) or 0)
        except (TypeError, ValueError):
            accrued = 0
        history = [
            str(state).upper() for state in (entry.get("history") or [])
            if str(state).upper() in ("UP", "DOWN")
        ][-SLA_HISTORY_MAX:]
        out.append(SlaStatus(
            check_id=check_id,
            state=str(entry.get("state", "") or "").upper(),
            accrued_points=accrued,
            history=history,
        ))
    return out


def _frozen_score(store: Store, box_id: str, scenario_name: str,
                  scenario_version: int, received_at: float,
                  forensics_ids: Optional[set] = None,
                  titles: Optional[dict] = None) -> ScoreBreakdown:
    """Return the last stored authoritative score, or a zero placeholder. The
    stored score_json embeds the answer key, so reasons are blanked; forensics
    results (which never carry the expected value) are carried in full."""
    forensics_ids = forensics_ids or set()
    stored = store.get_score(box_id)
    if stored and stored.get("score_json"):
        try:
            data = json.loads(stored["score_json"])
            results = []
            for raw in data.get("results") or []:
                if not isinstance(raw, dict):
                    continue
                check_id = raw.get("check_id")
                if not isinstance(check_id, str) or not check_id:
                    continue
                passed = bool(raw.get("passed"))
                try:
                    awarded = int(raw.get("awarded_points", 0) or 0)
                    category = Category(str(raw.get("category", "")))
                except (TypeError, ValueError):
                    continue
                is_forensics = check_id in forensics_ids
                if not passed and awarded == 0 and not is_forensics:
                    continue
                results.append(CheckResult(
                    check_id=check_id, category=category,
                    awarded_points=awarded, passed=passed,
                    reason=str(raw.get("reason", "")) if is_forensics else "",
                    title=(titles or {}).get(check_id, ""),
                ))
            return ScoreBreakdown(
                scenario_name=data.get("scenario_name", scenario_name),
                scenario_version=data.get("scenario_version", scenario_version),
                total=int(data.get("total", stored["total"])),
                results=results, sla_status=_stored_sla_status(data),
                computed_at=float(data.get("computed_at", received_at)),
                forensics_points=int(data.get("forensics_points", 0) or 0),
            )
        except (ValueError, TypeError, KeyError):
            pass
    return ScoreBreakdown(
        scenario_name=scenario_name, scenario_version=scenario_version,
        total=int(stored["total"]) if stored else 0,
        results=[], sla_status=[], computed_at=received_at,
        forensics_points=0,
    )


def _run_over_message(grace_s: float) -> str:
    minutes = int(round(grace_s / 60))
    if minutes < 1:
        return ("Scoring has stopped. This box will be shut down and "
                "deleted shortly.")
    return (f"Scoring has stopped. You have {minutes} more minutes to "
            "investigate this box; it will then be shut down and deleted "
            "automatically. An admin can release it sooner.")


def _run_over_wall_directive(store: Store, box_id: str, player, now: float,
                             comp=None) -> Optional[Directive]:
    """The one run-over wall notice for this run epoch, or None if already
    issued: keeps ``run-over-<player_id>`` on first expiry, and mints an
    epoch-suffixed id if an admin overtime extension resumed a finished run."""
    grace = claims.post_run_grace_s()
    eff_end = competition.effective_run_end(comp, player)
    base_id = f"run-over-{player.player_id}"
    prior = [
        d for d in store.get_issued_directives(box_id)
        if str(d.get("event_id") or "") == base_id
        or str(d.get("event_id") or "").startswith(base_id + "-")
    ]
    event_id = base_id
    if prior:
        if not eff_end:
            return None
        # Check if any prior run-over wall was already issued at/after current ends_at
        if any(
            float((d.get("params") or {}).get("run_end_epoch") or 0) >= float(eff_end)
            or str(d.get("event_id")) == f"{base_id}-{int(eff_end)}"
            for d in prior
        ):
            return None
        # First wall had no run_end_epoch or was from an earlier pre-overtime deadline:
        # check its access_ends_at - access_s (the anchor when it fired).
        first_params = prior[0].get("params") or {}
        first_anchor = float(first_params.get("access_ends_at") or 0) - float(
            first_params.get("access_s") or 0
        )
        if len(prior) == 1 and first_anchor >= float(eff_end) - 1.0:
            return None
        event_id = f"{base_id}-{int(eff_end)}"
    anchor = getattr(player, "finished_at", None) or eff_end or now
    params = {"message": _run_over_message(grace), "access_s": grace,
              "access_ends_at": anchor + grace}
    if event_id != base_id and eff_end:
        params["run_end_epoch"] = float(eff_end)
    if store.log_adversary_event(box_id, event_id, "wall_message", now, params):
        return Directive(event_id=event_id, action="wall_message",
                         params=params)
    return None


def run_state_for(player, comp, now: float) -> "tuple[bool, str]":
    """(finished, run_status) for a check-in from ``player`` right now.
    Disqualification is a board exclusion, not an eviction: a DQ'd run keeps its
    VM, clock and check-ins, flagged via the response's ``disqualified`` flag."""
    if player is None:
        return False, "running"
    if player.status == "removed":
        return True, "disqualified"
    if comp is not None and comp.status == "ended":
        return True, "ended"
    if player.status == "finished":
        return True, "finished"
    if player.ends_at is not None and now >= player.ends_at:
        return True, "finished"
    # A scheduled competition end hard-stops every live run at the wall
    # time, not at the sweeper's persist. "ended", not "finished": no
    # per-run post-run access window is promised.
    if getattr(comp, "scheduled_end_at", None) is not None and comp.status == "live" \
            and now >= comp.scheduled_end_at:
        return True, "ended"
    if comp is not None and comp.status != "live":
        return True, "ended"
    return False, "running"


def handle_checkin(store: Store, bundle: Bundle, sig: bytes,
                    rubric: Optional[Rubric] = None,
                    server_secret: bytes = b"", event_pool: Optional[list] = None,
                    next_checkin_s: int = 60,
                    remote_addr: Optional[str] = None) -> CheckinResponse:
    """Fail-closed handler order (§14.2): protocol version, then signature, then
    scenario checks, then seq; evaluation, SLA and the scheduler run in one
    transaction so a retry is scored, not 409-rejected."""
    # Verify, store, and evaluate the same canonical bundle.  In particular,
    # NFC normalization must happen before lookup and evaluation rather than
    # leaving the raw wire representation in the database.
    try:
        canonical_bytes = canon.canonicalize(dataclasses.asdict(bundle))
        bundle = Bundle.from_dict(json.loads(canonical_bytes.decode("utf-8")))
    except Exception as exc:
        raise CheckinError(400, "malformed bundle") from exc
    box = store.get_box(bundle.box_id)
    if box is None:
        raise CheckinError(403, "unknown box")

    # §14.2/§14.3 ordering: protocol-version checks come before signature
    # work — cheap, leak no enrollment info, and rejecting an incompatible
    # wire format early is fail-closed.
    if bundle.schema_version != SCHEMA_VERSION:
        raise CheckinError(
            400,
            f"incompatible bundle schema_version {bundle.schema_version!r} "
            f"(engine supports {SCHEMA_VERSION!r})",
        )
    if not _agent_version_compatible(bundle.agent_version):
        raise CheckinError(
            400,
            f"incompatible agent_version {bundle.agent_version!r} "
            f"(engine expects major version {AGENT_VERSION.split('.')[0]})",
        )

    public_key = base64.b64decode(box.public_key)
    verified = verify_gate.verify(public_key, canonical_bytes, sig)
    if verified is None:
        raise CheckinError(503, "engine busy verifying signatures; retry")
    if not verified:
        raise CheckinError(403, "bad signature")

    # Signature verified before scenario checks: an unauthenticated caller
    # must not learn enrollment state.
    if box.scenario_name != bundle.scenario_name:
        raise CheckinError(400, "scenario_name does not match the box's enrolled scenario")

    # §14.2: every 409 carries the authoritative last_seq.
    if box.scenario_version != bundle.scenario_version:
        raise CheckinError(409, "scenario_version does not match the box's enrolled version",
                           last_seq=box.last_seq)

    # Load the rubric only after signature verification: an unauthenticated
    # caller must not learn whether a scenario exists or force a JSON parse.
    # The record is keyed by the *enrolled* version, so a v2 upload cannot
    # silently rescore a v1 box.
    rubric_error = None
    if rubric is None:
        try:
            rubric, event_pool = scenario_mod.load_scenario(
                store, box.scenario_name, box.scenario_version)
        except scenario_mod.ScenarioNotFound as exc:
            rubric_error = CheckinError(409, str(exc), last_seq=box.last_seq)
        except scenario_mod.ScenarioError:
            rubric_error = CheckinError(
                500, "stored scenario record is invalid", last_seq=box.last_seq)
    forensics_ids = _forensics_check_ids(rubric)
    titles = ({e.check_id: e.display_title for e in rubric.entries if e.display_title}
              if rubric is not None else {})

    with store.atomic():
        received_at = time.time()
        binding = store.get_player_slot_by_box(bundle.box_id)
        slot, player = binding if binding else (None, store.get_player_by_box(bundle.box_id))
        comp_id = box.competition_id or (player.competition_id if player else None)
        comp = store.get_competition(comp_id) if comp_id else None
        run_ends_at = competition.effective_run_end(comp, player)
        finished, run_status = run_state_for(player, comp, received_at)
        if comp_id and (comp is None or player is None):
            finished, run_status = True, "ended"
        released = (slot.box_released_at is not None or slot.status == "releasing"
                    if slot else player is not None and player.box_released_at is not None)
        if released and not finished:
            finished, run_status = True, "ended"
        if rubric_error is not None and not finished:
            raise rubric_error

        if not store.update_box_seq(bundle.box_id, bundle.seq, bundle.boot_id):
            fresh = store.get_box(bundle.box_id)
            last = fresh.last_seq if fresh is not None else box.last_seq
            raise CheckinError(409, "replay/stale seq", last_seq=last)
        try:
            store.save_checkin(
                bundle.box_id, bundle.seq, received_at,
                canonical_bytes.decode("utf-8"), sig=sig,
            )
        except sqlite3.IntegrityError:
            fresh = store.get_box(bundle.box_id)
            last = fresh.last_seq if fresh is not None else box.last_seq
            raise CheckinError(409, "replay/stale seq", last_seq=last)
        store.add_audit(
            "system", "checkin", comp_id,
            player.player_id if player is not None else None,
            details_json=json.dumps({
                "box_id": bundle.box_id,
                "seq": bundle.seq,
                "boot_id": bundle.boot_id,
                "agent_version": bundle.agent_version,
                "schema_version": bundle.schema_version,
                "scenario_name": bundle.scenario_name,
                "scenario_version": bundle.scenario_version,
            }),
            remote_addr=remote_addr,
        )

        # Competition-wide pause: acknowledge the check-in (seq already
        # advanced, evidence saved) but evaluate nothing. No score/SLA write,
        # no finish/wall, no directives, no forensics in the response. This
        # deliberately overrides a deadline/scheduled end that fell inside
        # the pause: resume shifts them forward instead of penalizing.
        if (competition.paused(comp) and player is not None
                and player.status not in ("finished", "removed")
                and not released):
            frozen = _frozen_score(store, bundle.box_id, box.scenario_name,
                                   box.scenario_version, received_at,
                                   forensics_ids=forensics_ids, titles=titles)
            frozen.results = [r for r in frozen.results
                              if r.check_id not in forensics_ids]
            rank, rank_total = competition.rank_for_player(
                store, comp, player, received_at)
            return CheckinResponse(
                server_time=received_at, score=frozen,
                directives=[], next_checkin_s=max(1, int(next_checkin_s)),
                last_seq=bundle.seq, issued_directives=[],
                run_status="running", run_ends_at=None,
                player_name=player.display_name if player is not None else None,
                competition_name=comp.name if comp is not None else None,
                rank=rank, rank_total=rank_total,
                disqualified=(player is not None
                              and player.status == "disqualified"),
            )

        if finished:
            wall = None
            if player is not None and player.status == "running" and not released:
                store.update_player(player.player_id, status="finished",
                                    finished_at=received_at)
                player = store.get_player(player.player_id)
            if player is not None and run_status == "finished":
                wall = _run_over_wall_directive(store, bundle.box_id, player,
                                                received_at, comp=comp)
            directives = [
                Directive(event_id=d["event_id"], action=d["action"], params=d["params"])
                for d in store.get_issued_directives(bundle.box_id)
            ]
            frozen = _frozen_score(store, bundle.box_id, box.scenario_name,
                                   box.scenario_version, received_at,
                                   forensics_ids=forensics_ids, titles=titles)
            rank, rank_total = competition.rank_for_player(store, comp, player, received_at)
            return CheckinResponse(
                server_time=received_at, score=frozen,
                directives=[wall] if wall is not None else [],
                next_checkin_s=max(1, int(next_checkin_s)), last_seq=bundle.seq,
                issued_directives=directives, run_status=run_status,
                run_ends_at=run_ends_at, rank=rank, rank_total=rank_total,
                player_name=player.display_name if player is not None else None,
                competition_name=comp.name if comp is not None else None,
                disqualified=player is not None and player.status == "disqualified",
            )

        if player is not None and player.started_at is not None:
            t0_to_use = player.started_at
            store.set_t0_if_unset(bundle.box_id, t0_to_use)
        else:
            t0_to_use = store.get_or_set_t0(bundle.box_id, received_at)

        # The evaluator's total mixes hardening and forensics; separate them so
        # total = hardening + forensics + SLA (§11.4).
        clock = _Clock(received_at)
        score = evaluate(bundle.evidence, rubric, clock)
        forensics_total = sum(
            r.awarded_points for r in score.results
            if r.check_id in forensics_ids
        )
        evidence_by_check_id = {e.check_id: e for e in bundle.evidence}

        # Run the scheduler before the SLA ledger so a directive issued by
        # THIS check-in can dock the mapped SLA immediately (§12.1). A seat's
        # accumulated pause overlap shifts its schedule anchor: windows that
        # fell inside a pause fire on the shifted timeline, not as a burst at
        # resume.
        schedule_t0 = t0_to_use + float(
            getattr(player, "pause_offset_s", 0.0) or 0.0)
        directives = adversary_oracle.due_directives(
            store, bundle.box_id, server_secret, event_pool or [], schedule_t0, received_at
        )

        # The engine caused the disruption and knows the outage floor: force
        # the mapped SLA DOWN until a LATER check-in reports the check healthy.
        sla_ids = {e.check_id for e in rubric.entries if e.sla is not None}
        forced_down = {}
        for effect in store.get_active_adversary_effects(bundle.box_id, received_at):
            check_id = effect["affects_check"]
            if check_id not in sla_ids:
                continue
            ev = evidence_by_check_id.get(check_id)
            currently_up = False
            if ev is not None and ev.status == CollectorStatus.OK:
                currently_up, _reason = evaluate_matcher(
                    _entry_matcher(rubric, check_id), ev.raw)
            if (currently_up
                    and float(effect["issued_at"] or 0) < received_at):
                store.mark_adversary_restored(
                    bundle.box_id, effect["event_id"], received_at)
            else:
                ft = effect.get("fire_time")
                if check_id not in forced_down or (
                    ft is not None and (forced_down[check_id] is None or ft < forced_down[check_id])
                ):
                    forced_down[check_id] = ft

        sla_statuses = []
        sla_accrued_total = 0
        for entry in rubric.entries:
            if entry.sla is None:
                continue
            ev = evidence_by_check_id.get(entry.check_id)
            if ev is not None and ev.status == CollectorStatus.OK:
                is_up, _reason = evaluate_matcher(entry.matcher, ev.raw)
            else:
                # Missing/failed SLA evidence counts as DOWN: hysteresis must keep
                # advancing, so a broken collection cannot hold a prior UP forever.
                is_up = False
            is_forced = entry.check_id in forced_down
            sla_rec = sla.update_sla(
                store, bundle.box_id, entry.check_id, entry.sla, is_up,
                received_at, force_down=is_forced,
                force_down_at=forced_down.get(entry.check_id) if is_forced else None,
            )
            sla_statuses.append(
                SlaStatus(
                    check_id=sla_rec.check_id,
                    state=sla_rec.state,
                    accrued_points=sla_rec.accrued_points,
                    history=list(sla_rec.history),
                )
            )
            sla_accrued_total += sla_rec.accrued_points
        score.sla_status = sla_statuses

        # At-least-once delivery: re-send everything issued so far (this
        # check-in's included) so a lost response cannot lose a directive.
        issued_directives = [
            Directive(event_id=d["event_id"], action=d["action"], params=d["params"])
            for d in store.get_issued_directives(bundle.box_id)
        ]

        hardening_total = score.total - forensics_total
        final_total = hardening_total + sla_accrued_total + forensics_total
        score.total = final_total
        score.forensics_points = forensics_total

        rubric_check_ids = {entry.check_id for entry in rubric.entries}
        ungraded = len({
            e.check_id for e in bundle.evidence
            if e.status == CollectorStatus.UNAVAILABLE
            and e.check_id in rubric_check_ids
        })

        store.upsert_score(
            bundle.box_id, rubric.scenario_name, final_total,
            hardening_points=hardening_total,
            service_points=sla_accrued_total,
            forensics_points=forensics_total,
            score_json=json.dumps(dataclasses.asdict(score), default=str),
            ungraded_count=ungraded, updated_at=received_at,
        )

    _redact_for_box(score, evidence_by_check_id,
                    hide_forensics=(run_status == "running"),
                    forensics_ids=forensics_ids, titles=titles)

    # Scoreboard position is presentation, not a scoring input: derive it
    # after the score write so it reflects this check-in, including ties.
    rank, rank_total = competition.rank_for_player(
        store, comp, player, received_at)

    # next_checkin_s is the engine's collect/report cadence, NOT the SLA
    # granularity: accrual is elapsed-based and capped per check-in.
    return CheckinResponse(
        server_time=received_at,
        score=score,
        directives=directives,
        next_checkin_s=max(1, int(next_checkin_s)),
        last_seq=bundle.seq,
        issued_directives=issued_directives,
        run_status=run_status,
        run_ends_at=run_ends_at,
        player_name=player.display_name if player is not None else None,
        competition_name=comp.name if comp is not None else None,
        rank=rank,
        rank_total=rank_total,
        disqualified=(player is not None
                      and player.status == "disqualified"),
    )
