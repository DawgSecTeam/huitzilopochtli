"""Ranked competition domain logic: competitions, players, runs, join. All
state lives in engine.store; this module is pure business logic except the
signed /join verification and the leaderboard shaping the HTTP layer uses."""
import base64
import datetime
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import time
from typing import Optional

from common import canon
from common.schema import scoring_component
from common.version import AGENT_VERSION
from engine import scenario as scenario_mod
from engine import verify_gate
from engine.store import (CompetitionRecord, JoinCodeCollision, PlayerRecord,
                          Store, normalize_name)

_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
# Six characters keep a full online sweep comfortably outside one 30-minute
# code lifetime (and make the old ~19.8-bit space unnecessary).
_CODE_LEN = 6
_NAME_MAX = 40
_MEMBER_MAX = 60
_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
_WS_RE = re.compile(r"\s+")

ACTIVE_PLAYER_STATUSES = ("invited", "running")


def is_active_player(player: Optional[PlayerRecord],
                     comp: Optional[CompetitionRecord]) -> bool:
    """True while ``player`` is competing in a live competition.

    "Competing" covers both the reserved-but-not-yet-bound slot (invited) and
    the running clock. A player whose competition has ended (or whose slot was
    removed/disqualified/finished) is free to join another competition.
    """
    return (player is not None and comp is not None
            and comp.status == "live"
            and player.status in ACTIVE_PLAYER_STATUSES)


def validate_display_name(name) -> Optional[str]:
    if not isinstance(name, str):
        return "Name must be text."
    cleaned = _WS_RE.sub(" ", name.strip())
    if not cleaned:
        return "Name is required."
    if len(cleaned) > _NAME_MAX:
        return f"Name must be at most {_NAME_MAX} characters."
    if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in cleaned):
        return "Name contains control characters."
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in cleaned):
        # JSON form decoding can produce lone surrogates.  Reject them before
        # SQLite or UTF-8 rendering ever sees the value.
        return "Name contains lone surrogates."
    return None


def validate_slug(slug) -> Optional[str]:
    if not isinstance(slug, str) or not _SLUG_RE.match(slug):
        return "Slug must be lowercase letters, digits and hyphens (2-64 chars)."
    return None


def generate_join_code() -> str:
    return "".join(secrets.choice(_CODE_ALPHABET) for _ in range(_CODE_LEN))


def hash_join_code(server_secret: bytes, code: str) -> str:
    return hmac.new(server_secret, code.strip().upper().encode("utf-8"),
                    hashlib.sha256).hexdigest()



def validate_member_handle(raw) -> Optional[str]:
    """A teammate handle: one line, capped, empty/control chars rejected. None = invalid."""
    if not isinstance(raw, str):
        return None
    if any(ord(ch) < 32 and ch not in (" ", "\t") or 0x7F <= ord(ch) <= 0x9F for ch in raw):
        return None
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in raw):
        # Reject lone JSON surrogates before SQLite or an HTML response tries
        # to encode the handle as strict UTF-8.
        return None
    cleaned = _WS_RE.sub(" ", raw.strip())
    if not cleaned or len(cleaned) > _MEMBER_MAX:
        return None
    return cleaned


def team_total_slots(comp: CompetitionRecord) -> int:
    """The competition's team-size cap, captain included, floored at 1."""
    return max(1, comp.max_team_members)


def named_member_slots(comp: CompetitionRecord) -> int:
    """Roster rows a seat may still hold: the cap counts the captain, who is
    the seat itself and never has a team_members row, so they own one slot."""
    return team_total_slots(comp) - 1


def team_roster_full(store: Store, comp: CompetitionRecord,
                     player: PlayerRecord) -> bool:
    """True when the seat is at the competition's max_team_members cap —
    counting the captain (self-serve joins and hand adds share it)."""
    return len(store.list_team_members(player.player_id)) >= named_member_slots(comp)


def generate_team_token() -> str:
    """URL-safe shared-link secret. Unlike the typed join code this is never
    read off a screen: it lives only in a link, so it carries full entropy."""
    return secrets.token_urlsafe(16)


def hash_team_token(server_secret: bytes, token: str) -> str:
    """Domain-separated so a join-code hash can never double as a token hash."""
    return hmac.new(server_secret, b"huitz-team:" + token.encode("utf-8"),
                    hashlib.sha256).hexdigest()


def rotate_team_token(store: Store, player: PlayerRecord,
                      server_secret: bytes) -> Optional[str]:
    """Mint a fresh team link; the old one stops resolving. Returns the plain
    token to show once (the dashboard's Team card shows the live one)."""
    for _ in range(5):
        token = generate_team_token()
        try:
            store.update_player(
                player.player_id,
                team_token_hash=hash_team_token(server_secret, token),
                team_token_plain=token,
            )
        except JoinCodeCollision:
            continue
        return token
    return None


def _remaining_from(end: Optional[float], now: float) -> int:
    return max(0, int((end or 0) - now))


def effective_run_end(comp: Optional[CompetitionRecord],
                      player: PlayerRecord) -> Optional[float]:
    """When this run actually stops: the run clock, or an earlier scheduled end.
    A scheduled end is a hard ceiling on every run in progress, and only a live
    competition's schedule binds."""
    end = player.ends_at if player is not None else None
    scheduled = getattr(comp, "scheduled_end_at", None) if comp is not None else None
    if (comp is not None and comp.status == "live"
            and scheduled is not None and (end is None or scheduled < end)):
        return scheduled
    return end


def _service_rows(store: Store, comp: CompetitionRecord,
                  box_id: Optional[str]) -> list:
    return _service_rows_for(store, comp, box_id,
                             comp.scenario_name, comp.scenario_version)


def _service_rows_for(store: Store, comp: CompetitionRecord,
                      box_id: Optional[str], scenario_name: str,
                      scenario_version: int, *,
                      sla_by_box: Optional[dict] = None) -> list:
    services = scenario_mod.load_services(store, scenario_name,
                                          scenario_version)
    if not services:
        return []
    states = {}
    if box_id:
        if sla_by_box is not None:
            states = sla_by_box.get(box_id) or {}
        else:
            for svc in services:
                cid = svc.get("check_id")
                rec = store.get_sla_state(box_id, cid)
                if rec is not None:
                    states[cid] = rec
    out = []
    for svc in services:
        cid = svc.get("check_id")
        rec = states.get(cid)
        out.append({
            "id": svc.get("id"),
            "display": svc.get("display") or svc.get("id"),
            "check_id": cid,
            "state": rec.state if rec is not None else "PENDING",
            "accrued_points": rec.accrued_points if rec is not None else 0,
            "last_changed_at": rec.last_changed_at if rec is not None else None,
            "history": list(rec.history) if rec is not None else [],
        })
    return out


def service_rows(store: Store, comp: CompetitionRecord,
                 box_id: Optional[str] = None,
                 player: Optional[PlayerRecord] = None) -> list:
    """Public service rows for a player, including before their box joins (every
    scored service shows PENDING so the uptime strip has real names)."""
    if player is not None:
        boxes = _seat_boxes(store, comp, player)
        if len(store.get_competition_scenarios(comp.id)) > 1:
            return _seat_service_rows(store, comp, boxes, player)
        box_id = player.box_id
    return _service_rows(store, comp, box_id)


def seat_boxes_view(store: Store, comp: CompetitionRecord, p) -> list:
    """Per-lineup-entry box state for the player pages:
    {scenario_name, box_id, bound, claim_url, claim_uid, claim_expires_at,
    pending, error}."""
    lineup = store.get_competition_scenarios(comp.id)
    if len(lineup) <= 1:
        return []
    slots = {s.scenario_name: s for s in store.list_run_slots(p.player_id)}
    out = []
    for s_name, _ver in lineup:
        s = slots.get(s_name)
        out.append({
            "scenario_name": s_name,
            "box_id": s.box_id if s else None,
            "bound": bool(s.box_id) if s else False,
            "claim_url": (s.claim_url if s else None),
            "claim_uid": (s.claim_uid if s else None),
            "claim_expires_at": (s.claim_expires_at if s else None),
            "pending": bool(s.claim_ticket) if s else False,
            "error": (s.claim_error if s else None),
            "released_at": (s.box_released_at if s else None),
            "releasing": bool(s and s.status == "releasing"),
        })
    return out


def _seat_boxes(store: Store, comp: CompetitionRecord,
                p, *, slots_by_player: Optional[dict] = None) -> list:
    slots = (slots_by_player.get(p.player_id, [])
             if slots_by_player is not None
             else store.list_run_slots(p.player_id))
    bound = [(s.scenario_name, s.scenario_version, s.box_id)
             for s in slots if s.box_id]
    if not bound and p.box_id:
        bound = [(comp.scenario_name, comp.scenario_version, p.box_id)]
    return bound


def _aggregate_scores(store: Store, boxes: list, *,
                      scores_by_box: Optional[dict] = None):
    """Sum the seat's per-box score rows into the one-row shape the board reads;
    None (never scored) is preserved for a seat with no scored box."""
    if scores_by_box is not None:
        scores = [scores_by_box[b_id] for _n, _v, b_id in boxes
                  if b_id in scores_by_box]
    else:
        scores = [s for s in (store.get_score(b_id) for _n, _v, b_id in boxes)
                  if s is not None]
    if not scores:
        return None, 0
    agg = {
        "total": sum(s["total"] for s in scores),
        "hardening_points": sum(s["hardening_points"] for s in scores),
        "service_points": sum(s["service_points"] for s in scores),
        "forensics_points": sum(s.get("forensics_points", 0) for s in scores),
        "ungraded_count": sum(s.get("ungraded_count", 0) for s in scores),
        "updated_at": max(s["updated_at"] for s in scores),
        "parts": scores,
    }
    return agg, agg["total"]


def _seat_service_rows(store: Store, comp: CompetitionRecord, boxes: list,
                       p, *, lineup: Optional[list] = None,
                       sla_by_box: Optional[dict] = None) -> list:
    if lineup is None:
        lineup = store.get_competition_scenarios(comp.id)
    if len(lineup) <= 1:
        return _service_rows_for(store, comp, p.box_id,
                                 comp.scenario_name, comp.scenario_version,
                                 sla_by_box=sla_by_box)
    by_scenario = {b[0]: b[2] for b in boxes}
    out = []
    for s_name, s_ver in lineup:
        box_id = by_scenario.get(s_name)
        rows = _service_rows_for(store, comp, box_id, s_name, s_ver,
                                 sla_by_box=sla_by_box)
        for r in rows:
            r["scenario"] = s_name
        out.extend(rows)
    return out


def _scored_players_with_boxes(store: Store, comp: CompetitionRecord,
                               now: float, *,
                               slots_by_player: Optional[dict] = None,
                               scores_by_box: Optional[dict] = None) -> tuple:
    """Return (scored_5tuples, scores_by_box) using bulk store queries."""
    if slots_by_player is None:
        slots_by_player = store.list_run_slots_for_competition(comp.id)
    players = []
    all_box_ids = []
    for p in store.list_players(comp.id):
        if p.status not in ("running", "finished"):
            continue
        boxes = _seat_boxes(store, comp, p, slots_by_player=slots_by_player)
        if boxes:
            players.append((p, boxes))
            all_box_ids.extend(b_id for _n, _v, b_id in boxes)
    if scores_by_box is None:
        scores_by_box = store.get_scores_for_boxes(all_box_ids)
    scored = []
    for p, boxes in players:
        status = p.status
        # Use the receipt-clock deadline even when the sweeper has yet to persist the status.
        effective_end = effective_run_end(comp, p)
        if status == "running" and effective_end is not None and now >= effective_end:
            status = "finished"
        score, total = _aggregate_scores(store, boxes, scores_by_box=scores_by_box)
        scored.append((p, status, score, total, boxes))
    scored.sort(key=lambda item: (
        -item[3], item[0].started_at or 0, item[0].player_id))
    return scored, scores_by_box


def _shared_rank(scored: list, total: int) -> int:
    """Standard competition rank for ``total`` on ``scored`` (1,2,2,4)."""
    return 1 + sum(1 for item in scored if item[3] > total)


def rank_for_player(store: Store, comp: Optional[CompetitionRecord],
                    player: Optional[PlayerRecord],
                    now: Optional[float] = None) -> "tuple[Optional[int], Optional[int]]":
    """(position, total players) for ``player`` on the live scoreboard;
    (None, None) when the box is unattached, (None, total) when off the board."""
    if comp is None or player is None:
        return None, None
    now = time.time() if now is None else now
    scored, _scores = _scored_players_with_boxes(store, comp, now)
    for row_player, _status, _score, total, _boxes in scored:
        if row_player.player_id == player.player_id:
            return _shared_rank(scored, total), len(scored)
    return None, len(scored)


def _row_for(store: Store, comp: CompetitionRecord, p, status, score, total,
             now: float, *, boxes: Optional[list] = None,
             lineup: Optional[list] = None,
             sla_by_box: Optional[dict] = None,
             scores_by_box: Optional[dict] = None) -> dict:
    if boxes is None:
        boxes = _seat_boxes(store, comp, p)
    if lineup is None:
        lineup = store.get_competition_scenarios(comp.id)
    row = {
        "player_id": p.player_id,
        "name": p.display_name,
        "status": status,
        "total": total,
        "hardening_points": score["hardening_points"] if score else 0,
        "service_points": score["service_points"] if score else 0,
        "forensics_points": (score.get("forensics_points", 0)
                             if score else 0),
        "ungraded_count": (score.get("ungraded_count", 0) if score else 0),
        "started_at": p.started_at,
        "ends_at": p.ends_at,
        "remaining_s": (_remaining_from(effective_run_end(comp, p), now)
                        if status == "running" else 0),
        "last_checkin": score["updated_at"] if score else None,
        "services": _seat_service_rows(store, comp, boxes, p,
                                       lineup=lineup, sla_by_box=sla_by_box),
        "box_bound": bool(boxes),
    }
    if len(lineup) > 1:
        row["boxes"] = [
            {"scenario_name": s_name, "box_id": b_id,
             "total": (scores_by_box.get(b_id) if scores_by_box is not None
                       else (store.get_score(b_id) or {})).get("total", 0)
             if (scores_by_box is None or b_id in scores_by_box) else 0}
            for s_name, _v, b_id in boxes]
    return row


def player_board_row(store: Store, comp: CompetitionRecord, player,
                     now: Optional[float] = None) -> Optional[dict]:
    """The leaderboard row for one player, even when the public board is hidden:
    a player's own score and rank are their own data."""
    now = time.time() if now is None else now
    lineup = store.get_competition_scenarios(comp.id)
    scored, scores_by_box = _scored_players_with_boxes(store, comp, now)
    for p, status, score, total, boxes in scored:
        if p.player_id == player.player_id:
            sla_by_box = store.get_sla_states_for_boxes(
                [b_id for _n, _v, b_id in boxes])
            row = _row_for(store, comp, p, status, score, total, now,
                           boxes=boxes, lineup=lineup,
                           sla_by_box=sla_by_box,
                           scores_by_box=scores_by_box)
            row["rank"] = _shared_rank(scored, total)
            row["board_total"] = len(scored)
            return row
    return None


def leaderboard_payload(store: Store, comp: CompetitionRecord,
                        now: Optional[float] = None,
                        *, public: bool = False,
                        include_hidden: bool = False) -> dict:
    now = time.time() if now is None else now
    lineup = store.get_competition_scenarios(comp.id)
    rows = []
    if include_hidden or not comp.leaderboard_hidden:
        scored, scores_by_box = _scored_players_with_boxes(store, comp, now)
        all_box_ids = [b_id for _p, _st, _sc, _tot, boxes in scored
                       for _n, _v, b_id in boxes]
        sla_by_box = store.get_sla_states_for_boxes(all_box_ids)
        for p, status, score, total, boxes in scored:
            row = _row_for(store, comp, p, status, score, total, now,
                           boxes=boxes, lineup=lineup,
                           sla_by_box=sla_by_box,
                           scores_by_box=scores_by_box)
            if public:
                row.pop("player_id", None)
                if "boxes" in row:
                    row["boxes"] = [
                        {"scenario_name": b["scenario_name"], "total": b["total"]}
                        for b in row["boxes"]
                    ]
            rows.append(row)
    previous_total = None
    previous_rank = 0
    for position, row in enumerate(rows, start=1):
        if row["total"] != previous_total:
            previous_rank = position
            previous_total = row["total"]
        row["rank"] = previous_rank
    return {
        "competition": public_competition_payload(store, comp, now=now,
                                                  lineup=lineup),
        "leaderboard": rows,
        "generated_at": now,
    }


def public_competition_payload(store: Store, comp: CompetitionRecord,
                               now: Optional[float] = None, *,
                               lineup: Optional[list] = None) -> dict:
    now = time.time() if now is None else now
    count = store.count_players(comp.id)
    waiting = store.count_waiting_players(comp.id)
    if lineup is None:
        lineup = store.get_competition_scenarios(comp.id)
    scoring = set()
    for name, version in lineup or [(comp.scenario_name, comp.scenario_version)]:
        try:
            rubric, _ = scenario_mod.load_scenario(store, name, version)
        except scenario_mod.ScenarioError:
            continue
        scoring.update(scoring_component(e.matcher, e.sla) for e in rubric.entries)
    theme = {}
    if comp.theme_json:
        try:
            theme = json.loads(comp.theme_json) or {}
        except (ValueError, TypeError):
            theme = {}
    return {
        "id": comp.id,
        "slug": comp.slug,
        "name": comp.name,
        "scenario_name": comp.scenario_name,
        "scenario_version": comp.scenario_version,
        "status": comp.status,
        "join_open": bool(comp.join_open),
        "leaderboard_hidden": bool(comp.leaderboard_hidden),
        "max_players": comp.max_players,
        "player_count": count,
        "waiting_count": waiting,
        "duration_s": comp.duration_s,
        "box_count": max(1, len(lineup)),
        "scoring": sorted(scoring),
        "started_at": comp.started_at,
        "ended_at": comp.ended_at,
        "scheduled_end_at": getattr(comp, "scheduled_end_at", None),
        "paused": paused(comp),
        "paused_at": getattr(comp, "paused_at", None),
        "pause_state": getattr(comp, "pause_state", "none") or "none",
        "theme": theme,
        "join_instructions": comp.join_instructions,
        "can_join": (comp.status == "live" and comp.join_open
                     and (comp.max_players <= 0 or count < comp.max_players)),
    }


def stale_live_reason(store: Store, comp: Optional[CompetitionRecord],
                      now: Optional[float] = None) -> Optional[str]:
    """A human-readable warning for a live competition with no active run.

    Detection only: this never ends a competition. ``join_open`` is included
    in the text because an open join flag is what hid the stale competition
    from the existing auto-end gate.
    """
    if comp is None or comp.status != "live" or paused(comp):
        return None
    now = time.time() if now is None else now
    players = store.list_players(comp.id)
    for p in players:
        if p.status == "running" and (p.ends_at is None or now < p.ends_at):
            return None
        if (p.status == "invited" and comp.join_open
                and (p.join_code_expires_at is None
                     or p.join_code_expires_at > now)):
            return None
    try:
        threshold = float(
            os.environ.get("HUITZILOPOCHTLI_STALE_LIVE_WARN_S", "1800"))
    except (TypeError, ValueError):
        threshold = 1800.0
    if threshold <= 0:
        threshold = 1800.0
    last_activity = max(
        [p.finished_at or p.ends_at or p.joined_at or 0.0 for p in players]
        + [comp.started_at or comp.ended_at or comp.created_at or 0.0])
    age = now - float(last_activity)
    if age < threshold:
        return None
    return (f"live competition has no active run for {int(age)}s "
            f"(join_open={'yes' if comp.join_open else 'no'}); "
            "end it if it is finished")


def extend_runs(store: Store, comp: CompetitionRecord, seconds: int, *,
                now: Optional[float] = None) -> dict:
    """Grant overtime to a live competition's runs. Scoring runs on the engine
    receipt clock against stored ``ends_at``, so this only moves deadlines, never
    box clocks; released and never-claimed slots are skipped."""
    now = time.time() if now is None else now
    if comp.status != "live":
        raise ExtendRefused("only a live competition can be extended")
    seconds = int(seconds)
    if seconds <= 0 or seconds > 6 * 3600:
        raise ExtendRefused("extension must be between 1 minute and 6 hours")
    extended, resumed, skipped = [], [], []
    for p in store.list_players(comp.id):
        slots = store.list_run_slots(p.player_id)
        bound_slots = [s for s in slots if s.box_id]
        has_bound_box = bool(bound_slots or p.box_id)
        if bound_slots:
            all_released = all(s.box_released_at is not None or s.status == "releasing"
                               for s in bound_slots)
        else:
            all_released = bool(p.box_released_at)
        if all_released and (has_bound_box or p.box_released_at):
            skipped.append({"name": p.display_name, "status": p.status,
                            "reason": "box released"})
            continue
        if p.status == "running" and p.ends_at is not None and now < p.ends_at:
            store.update_player(p.player_id, ends_at=p.ends_at + seconds)
            extended.append({"player_id": p.player_id,
                             "name": p.display_name,
                             "ends_at": p.ends_at + seconds})
        elif has_bound_box and (p.status == "finished" or
                                (p.status == "running" and p.ends_at is not None)):
            store.update_player(p.player_id, status="running", finished_at=None,
                                ends_at=now + seconds)
            resumed.append({"player_id": p.player_id,
                            "name": p.display_name,
                            "ends_at": now + seconds})
        elif p.status in ("invited", "running"):
            # invited has no clock yet; running-without-ends_at cannot happen, but
            # leave anything unexplainable untouched. Removed and disqualified
            # slots fall through, never touched, by design.
            skipped.append({"name": p.display_name, "status": p.status})
    return {"minutes": seconds // 60, "seconds": seconds,
            "extended": extended, "resumed": resumed, "skipped": skipped}


class ExtendRefused(Exception):
    """The competition is not in a state that accepts an extension."""


MAX_SCHEDULE_HORIZON_S = 30 * 24 * 3600


class ScheduleRefused(Exception):
    """The competition is not in a state that accepts a scheduled end."""


def parse_scheduled_end(raw: str, now: float) -> float:
    """Parse an admin-supplied wall-clock time into an epoch (local time). The
    value must land strictly in the future and within ``MAX_SCHEDULE_HORIZON_S``;
    anything else raises ``ScheduleRefused``."""
    text = (raw or "").strip()
    if not text:
        raise ScheduleRefused("no time given")
    normalized = text.replace(" ", "T", 1) if " " in text and "T" not in text else text
    try:
        parsed = datetime.datetime.fromisoformat(normalized)
    except ValueError:
        raise ScheduleRefused(
            "could not read that time; use YYYY-MM-DD HH:MM (server time)")
    if parsed.tzinfo is None:
        parsed = parsed.astimezone()  # naive -> engine's local zone
    when = parsed.timestamp()
    if not math.isfinite(when):
        raise ScheduleRefused("could not read that time")
    if when <= now:
        raise ScheduleRefused("that time is in the past; pick a future moment")
    if when > now + MAX_SCHEDULE_HORIZON_S:
        raise ScheduleRefused("that time is too far out (30 days at most)")
    return when


def format_scheduled_end(when: Optional[float]) -> str:
    if not when:
        return ""
    return datetime.datetime.fromtimestamp(float(when)).strftime("%Y-%m-%d %H:%M")


def schedule_end(store: Store, comp: CompetitionRecord,
                 when: Optional[float], *, now: Optional[float] = None) -> CompetitionRecord:
    """Set (``when`` as an epoch) or clear (``None``) the competition's scheduled
    end: metadata only. When the time arrives the sweeper ends the competition
    exactly as an admin End would.

    The expected status and previous schedule are checked in the same write as
    the update.  A concurrent End, or a second Schedule End request, therefore
    wins rather than leaving a stale schedule behind the competition's status.
    """
    now = time.time() if now is None else now
    if when is not None:
        when = float(when)
        if when <= now:
            raise ScheduleRefused("that time is in the past; pick a future moment")
        if when > now + MAX_SCHEDULE_HORIZON_S:
            raise ScheduleRefused("that time is too far out (30 days at most)")
    with store.atomic():
        fresh = store.get_competition(comp.id)
        if fresh is None or fresh.status not in ("draft", "live"):
            status = fresh.status if fresh is not None else "missing"
            raise ScheduleRefused(
                f"only a draft or live competition can schedule its end; "
                f"this one is {status}")
        if paused(fresh):
            raise ScheduleRefused(
                "This competition is paused; resume it before setting a scheduled end.")
        changed = store.update_competition(
            comp.id, scheduled_end_at=when,
            expected_statuses=("draft", "live"),
            expected_scheduled_end_at=comp.scheduled_end_at)
        if not changed:
            raise ScheduleRefused(
                "The competition changed while the scheduled end was being saved; "
                "reload and try again.")
        return store.get_competition(comp.id)


def sweep_scheduled_ends(store: Store, *, now: Optional[float] = None,
                         cleanup=None) -> list:
    """End every live competition whose scheduled end has arrived, once per
    sweep tick and independent of the claim sweep: a scheduled end must fire even
    with no portal configured. Best effort per competition."""
    now = time.time() if now is None else now
    ended = []
    for comp in store.list_competitions():
        if comp.status != "live" or paused(comp):
            continue
        scheduled = getattr(comp, "scheduled_end_at", None)
        if not scheduled or now < scheduled:
            continue
        try:
            with store.atomic():
                fresh = store.get_competition(comp.id)
                stopped = (fresh is not None and fresh.status == "live"
                           and fresh.scheduled_end_at == scheduled
                           and store.end_competition(comp.id))
            if not stopped:
                continue  # already ended between the read and the write
            store.add_audit("system", "competition_scheduled_end", comp.id,
                            details_json=json.dumps({
                                "scheduled_end_at": scheduled,
                                "scheduled_end": format_scheduled_end(scheduled),
                                "fired_at": now}))
            summary = {"slug": comp.slug, "scheduled_end_at": scheduled}
            if cleanup is not None:
                try:
                    summary["pool"] = cleanup(store, store.get_competition(comp.id))
                except Exception as exc:  # VM work is best effort; never fatal
                    summary["pool_error"] = str(exc)[:200]
            ended.append(summary)
        except Exception:  # isolate one competition's failure
            continue
    return ended


from engine.wire import (
    agent_version_compatible as _agent_version_compatible,
    is_valid_sqlite_int,
)


def handle_join(store: Store, body: dict, sig: bytes, server_secret: bytes,
                now: Optional[float] = None,
                next_checkin_s: int = 60,
                remote_addr: Optional[str] = None) -> tuple:
    """Verify and bind a box to a player; returns (HTTP status, JSON-able
    payload)."""
    clock_override = now
    now = time.time() if now is None else now
    required = {
        "join_code": str, "box_id": str, "public_key": str,
        "agent_version": str, "scenario_name": str, "scenario_version": int,
    }
    if not isinstance(body, dict):
        return 400, {"error": "malformed body: expected a JSON object"}
    for key, typ in required.items():
        if key not in body:
            return 400, {"error": f"malformed body: missing {key}"}
        if key == "scenario_version":
            if isinstance(body[key], bool) or not isinstance(body[key], int):
                return 400, {"error": "malformed body: scenario_version has wrong type"}
            if not is_valid_sqlite_int(body[key]):
                return 400, {"error": "malformed body: scenario_version out of range"}
        elif not isinstance(body[key], typ) or not body[key]:
            return 400, {"error": f"malformed body: {key} has wrong type"}
    if len(body["box_id"]) > 128:
        return 400, {"error": "malformed body: box_id too long"}
    if not _agent_version_compatible(body["agent_version"]):
        return 400, {
            "error": (f"incompatible agent_version {body['agent_version']!r} "
                      f"(engine expects major version {AGENT_VERSION.split('.')[0]})")
        }
    try:
        public_key = base64.b64decode(body["public_key"], validate=True)
    except Exception:
        return 400, {"error": "malformed body: public_key is not valid base64"}
    code = str(body.get("join_code", "")).strip().upper()
    if not code:
        return 403, {"error": "invalid join code"}
    code_hash = hash_join_code(server_secret, code)
    # Pre-check code validity in SQLite before running expensive Ed25519
    # signature verification so invalid/expired codes cannot exhaust VerifyGate.
    pre_player = store.get_player_by_join_hash(code_hash)
    if pre_player is None:
        # Idempotent re-join: the portal re-runs the join command when its
        # guest-exec window expires, and the agent retries with the same
        # identity and the now-spent code (the code clears at first bind).
        # A box that already bound proves it is the same box by signing this
        # request with the bound public key, so it receives the original
        # success payload instead of a 403. Any identity that is not currently
        # bound falls through to the same 403 as before -- code verification
        # for new binds is unchanged, and the signature check below keeps the
        # answer indistinguishable from an unknown code for guessers.
        replay = store.get_bound_box_player(
            body["box_id"], public_key,
            body["scenario_name"], body["scenario_version"])
        if replay is None:
            return 403, {"error": "invalid join code"}
        player, comp = replay
        canonical_bytes = canon.canonicalize(body)
        verified = verify_gate.verify(public_key, canonical_bytes, sig)
        if verified is None:
            return 503, {"error": "engine busy verifying signatures; retry"}
        if not verified:
            return 403, {"error": "invalid join code"}
        store.add_audit(
            "system", "join", comp.id, player.player_id,
            details_json='{"box_id": %s, "rejoin": true}'
                         % json.dumps(body["box_id"]),
            remote_addr=remote_addr)
        return 200, _join_success_payload(comp, player, next_checkin_s)
    pre_comp = store.get_competition(pre_player.competition_id)
    if pre_comp is None:
        return 403, {"error": "invalid join code"}
    if pre_player.status not in ("invited", "running"):
        return 409, {"error": "this player already has a box"}
    if (pre_player.join_code_expires_at is not None
            and pre_player.join_code_expires_at < now):
        return 410, {"error": "join code expired; ask the admin for a new one"}
    if pre_comp.status != "live":
        return 409, {"error": "competition is not accepting joins"}
    deadline = effective_run_end(pre_comp, pre_player)
    if deadline is not None and now >= deadline:
        return 409, {"error": "the team run has ended"}

    canonical_bytes = canon.canonicalize(body)
    verified = verify_gate.verify(public_key, canonical_bytes, sig)
    if verified is None:
        return 503, {"error": "engine busy verifying signatures; retry"}
    if not verified:
        # Same status and message as an unknown code: at join time the code is
        # the only credential, so a distinct "bad signature" answer would tell
        # a guesser which codes are live. A legitimate box always signs with
        # the key it is enrolling, so this only affects attackers and broken
        # boxes. (Checkin/enroll keep their own "bad signature" error: there
        # the box identity is already established and nothing is revealed.)
        return 403, {"error": "invalid join code"}
    status, player, comp = store.bind_player_box_atomic(
        code_hash, body["box_id"], body["public_key"], body["scenario_name"],
        body["scenario_version"], now=clock_override,
    )
    if status != "ok":
        messages = {
            "unknown_code": (403, "invalid join code"),
            "expired_code": (410, "join code expired; ask the admin for a new one"),
            "not_live": (409, "competition is not accepting joins"),
            "run_over": (409, "the team run has ended"),
            "replacing_box": (409, "this lineup entry is replacing its VM"),
            "full": (409, "competition is full"),
            "scenario_mismatch": (409, "this box was built for a different scenario"),
            "already_joined": (409, "this player already has a box"),
            "duplicate_box": (409, "this box is already enrolled"),
        }
        code_, msg = messages.get(status, (409, status))
        return code_, {"error": msg}
    store.add_audit("system", "join", comp.id, player.player_id,
                    details_json='{"box_id": %s}' % json.dumps(body["box_id"]),
                    remote_addr=remote_addr)
    return 200, _join_success_payload(comp, player, next_checkin_s)


def _join_success_payload(comp, player, next_checkin_s: int) -> dict:
    """The payload a bound box needs to start its ranked loop. Shared by the
    first bind and the idempotent re-join so a retry sees the same answer."""
    return {
        "ok": True,
        "player_id": player.player_id,
        "player_name": player.display_name,
        "competition_name": comp.name,
        "competition_slug": comp.slug,
        "run_ends_at": effective_run_end(comp, player),
        "checkin_interval_s": max(1, int(next_checkin_s)),
        "last_seq": 0,
    }


def derive_slug(name: str, taken: "set[str]") -> str:
    base = re.sub(r"[^a-z0-9]+", "-", (name or "").lower()).strip("-")
    if not base:
        base = "competition"
    base = base[:60].rstrip("-") or "competition"
    slug, n = base, 2
    while slug in taken:
        slug = f"{base}-{n}"
        n += 1
    return slug


def create_competition(store: Store, *, slug: str, name: str,
                       scenario_name: str, scenario_version: int,
                       max_players: int, duration_s: int,
                       workshop_pool_code: Optional[str] = None,
                       theme_json: Optional[str] = None,
                       join_instructions: Optional[str] = None,
                       auto_end: bool = False,
                       max_team_members: int = 10,
                       scenarios: Optional[list] = None):
    err = validate_slug(slug)
    if err:
        raise ValueError(err)
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Competition name is required.")
    if len(name) > 120:
        raise ValueError("Competition name must be at most 120 characters.")
    if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in name):
        raise ValueError("Competition name contains control characters.")
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in name):
        raise ValueError("Competition name contains lone surrogates.")
    if not isinstance(max_players, int) or isinstance(max_players, bool) or max_players < 1:
        raise ValueError("max_players must be a positive integer.")
    if (not isinstance(max_team_members, int) or isinstance(max_team_members, bool)
            or max_team_members < 1):
        raise ValueError("max_team_members must be a positive integer.")
    if not isinstance(duration_s, int) or isinstance(duration_s, bool) or duration_s < 60:
        raise ValueError("duration_s must be at least 60 seconds.")
    if store.get_competition_by_slug(slug) is not None:
        raise ValueError("That slug is already in use.")
    lineup = [(scenario_name, int(scenario_version))] if scenarios is None \
        else [(n, int(v)) for n, v in scenarios]
    if not lineup:
        raise ValueError("At least one scenario is required.")
    if len(set(n for n, _ in lineup)) != len(lineup):
        raise ValueError("A lineup scenario may appear only once.")
    for entry_name, entry_version in lineup:
        current = scenario_mod.current_box_scenario(entry_name)
        if current is not None and entry_version != current[0]:
            raise ValueError(
                f"Scenario {entry_name} v{entry_version} is not current "
                f"(engine has v{current[0]}); versions are not migrated in "
                f"place -- discard this draft on its admin page and recreate it "
                f"from the current scenario with 'New competition' on the admin "
                f"console (/admin).")
        if store.get_scenario(entry_name, entry_version) is None:
            raise ValueError(
                f"Scenario {entry_name} v{entry_version} is not on the "
                f"engine; sync the box folder or upload the record.")
        problem = scenario_mod.pool_problem(entry_name)
        if problem:
            raise ValueError(
                f"Scenario {entry_name} cannot start a competition yet: its "
                f"ranked pool block failed to expand ({problem})")
    return store.create_competition(
        slug=slug, name=name.strip(), scenario_name=lineup[0][0],
        scenario_version=lineup[0][1], max_players=max_players,
        duration_s=duration_s, workshop_pool_code=workshop_pool_code,
        theme_json=theme_json, join_instructions=join_instructions,
        auto_end=auto_end, max_team_members=max_team_members, scenarios=lineup,
    )


def create_player_with_code(store: Store, comp: CompetitionRecord,
                            display_name: str, server_secret: bytes,
                            ttl_s: int = 1800):
    err = validate_display_name(display_name)
    if err:
        return None, None, err
    cleaned = _WS_RE.sub(" ", display_name.strip())
    norm = normalize_name(display_name)
    with store.atomic():
        fresh_comp = store.get_competition(comp.id) or comp
        if (fresh_comp.status != "live" or not fresh_comp.join_open
                or (fresh_comp.scheduled_end_at is not None
                    and time.time() >= fresh_comp.scheduled_end_at)):
            return None, None, "This competition is not accepting joins."
        count = store.count_players(fresh_comp.id)
        if fresh_comp.max_players and count >= fresh_comp.max_players:
            return None, None, "This competition is full."
        # The public route's occupancy check is only a precheck.  Keep the
        # find-and-create inside this transaction so two live competitions cannot
        # both seat the same normalized name when their requests race.
        existing = store.find_active_player_by_name(norm)
        if existing is not None:
            if existing.competition_id == fresh_comp.id:
                return None, None, "That name is already taken in this competition."
            return None, None, "That name is already in use in another live competition."
        for _ in range(5):
            code = generate_join_code()
            try:
                player = store.create_player(
                    fresh_comp.id, cleaned, norm,
                    hash_join_code(server_secret, code),
                    time.time() + ttl_s, join_code_plain=code,
                )
            except JoinCodeCollision:
                # A code collision across concurrent fields: mint another -- this must
                # not surface as "name already taken".
                continue
            if player is None:
                return None, None, "That name is already taken in this competition."
            lineup = store.get_competition_scenarios(fresh_comp.id)
            if not lineup:
                lineup = [(fresh_comp.scenario_name, fresh_comp.scenario_version)]
            store.create_run_slots(player.player_id, fresh_comp.id, lineup)
            if rotate_team_token(store, player, server_secret) is None:
                store.remove_player(player.player_id)
                return None, None, "Could not allocate a team link; try again."
            return store.get_player(player.player_id), code, None
    return None, None, "Could not allocate a join code; try again."


def extend_competition_with_pool(
    store: Store,
    comp: CompetitionRecord,
    minutes: int,
    *,
    actor: str,
    remote_addr: Optional[str] = None,
) -> dict:
    """Multi-step overtime mutation: extend live runs, shift scheduled_end_at
    if set, and record the audit entry. Box lifetimes need no extra work: the
    live competition's heartbeat keeps the portal leases renewed."""
    seconds = minutes * 60
    with store.atomic():
        comp = store.get_competition(comp.id)
        if comp is None or comp.status != "live":
            raise ExtendRefused("only a live competition can be extended")
        now = time.time()
        if comp.scheduled_end_at is not None and now >= comp.scheduled_end_at:
            raise ExtendRefused("the competition's scheduled end has passed")
        report = extend_runs(store, comp, seconds, now=now)
        scheduled_moved_to = None
        if comp.scheduled_end_at is not None:
            scheduled_moved_to = comp.scheduled_end_at + seconds
            store.update_competition(comp.id, scheduled_end_at=scheduled_moved_to)
    store.add_audit(
        actor,
        "competition_extend",
        comp.id,
        details_json=json.dumps({
            "minutes": minutes,
            "extended": len(report["extended"]),
            "resumed": len(report["resumed"]),
            "scheduled_end_moved_to": scheduled_moved_to,
        }),
        remote_addr=remote_addr,
    )
    return {
        "report": report,
        "scheduled_moved_to": scheduled_moved_to,
    }


class PauseRefused(Exception):
    """The competition is not in a state that accepts pause/resume."""


def paused(comp: Optional[CompetitionRecord]) -> bool:
    """True while the competition-wide freeze is active (any cut state)."""
    return comp is not None and getattr(comp, "paused_at", None) is not None


def projected_run_end(comp: Optional[CompetitionRecord],
                      player: PlayerRecord,
                      now: Optional[float] = None) -> Optional[float]:
    """The run end the UI should show while paused: the stored deadline plus
    the receipt time already spent paused, so the countdown does not drain."""
    end = effective_run_end(comp, player)
    if end is None or not paused(comp):
        return end
    now = time.time() if now is None else now
    return end + max(0.0, now - comp.paused_at)


def _competition_box_ids(store: Store, comp: CompetitionRecord) -> list:
    ids = []
    for p in store.list_players(comp.id):
        for slot in store.list_run_slots(p.player_id):
            if slot.box_id:
                ids.append(slot.box_id)
        if p.box_id:
            ids.append(p.box_id)
    return list(dict.fromkeys(ids))


def pause_competition(store: Store, comp: CompetitionRecord, *,
                      actor: str, remote_addr: Optional[str] = None,
                      now: Optional[float] = None, retry: bool = False,
                      wait_s: Optional[float] = None) -> dict:
    """Freeze scoring/sweeps, then ask the portal to cut every pool's VMs.

    The freeze is persisted before the portal is touched so no check-in can be
    scored during the cut. A portal failure leaves the freeze in place with
    ``cut_failed``; the sweeper retries. The portal always ends up owning the
    VM state; the engine never touches the hypervisor."""
    from engine import pools as _pools
    now = time.time() if now is None else now
    with _pools._pool_lock(comp.id):
        with store.atomic():
            fresh = store.get_competition(comp.id)
            if fresh is None or fresh.status != "live":
                raise PauseRefused("only a live competition can be paused")
            if fresh.paused_at is not None and not retry:
                raise PauseRefused("this competition is already paused")
            if retry:
                store.update_competition(
                    fresh.id, pause_state="pausing", pause_error=None)
            else:
                store.update_competition(
                    fresh.id, paused_at=float(now), pause_state="pausing",
                    pause_error=None)
                store.add_audit(
                    actor, "competition_pause", fresh.id,
                    details_json=json.dumps({"paused_at": now}),
                    remote_addr=remote_addr)
            freeze_at = float(fresh.paused_at) if retry else float(now)
        try:
            cut = _pools.pause_competition_pools(
                store, fresh, now=freeze_at, wait_s=wait_s)
        except Exception as exc:  # a bug must not strand the freeze unlabelled
            cut = {"complete": False, "pools": [], "error": str(exc)[:300]}
        with store.atomic():
            fresh = store.get_competition(comp.id)
            if fresh is None or fresh.paused_at is None:
                return {"ok": False, "paused_at": None, "state": "none",
                        "cut": cut}
            if retry and fresh.pause_state not in ("pausing", "cut_failed"):
                return {"ok": fresh.pause_state == "paused",
                        "paused_at": fresh.paused_at,
                        "state": fresh.pause_state, "cut": cut}
            state = "paused" if cut.get("complete") else "cut_failed"
            store.update_competition(
                fresh.id, pause_state=state,
                pause_error=None if state == "paused" else (cut.get("error") or "VM cut incomplete")[:500])
            store.add_audit(
                actor, "competition_pause_cut", fresh.id,
                details_json=json.dumps({
                    "state": state,
                    "complete": bool(cut.get("complete")),
                    "pools": cut.get("pools") or [],
                    "error": cut.get("error"),
                })[:4000],
                remote_addr=remote_addr)
    return {"ok": state == "paused", "paused_at": freeze_at, "state": state,
            "cut": cut}


def _apply_resume_locked(store: Store, comp: CompetitionRecord,
                         paused_at: float, now: float,
                         elapsed: float) -> dict:
    """Grant back the paused receipt interval. Called inside store.atomic()
    after the portal has restored the VMs, and before the freeze clears."""
    seats = 0
    graces = 0
    for p in store.list_players(comp.id):
        if p.status == "removed":
            continue
        slots = store.list_run_slots(p.player_id)
        fields = {}
        if (p.started_at is not None and p.ends_at is not None
                and p.finished_at is None
                and p.status in ("running", "disqualified")):
            overlap = max(0.0, now - max(paused_at, p.started_at))
            if overlap > 0:
                fields["ends_at"] = p.ends_at + overlap
                fields["pause_offset_s"] = (
                    float(p.pause_offset_s or 0.0) + overlap)
                seats += 1
        elif p.status == "finished" and p.finished_at is not None:
            has_box = bool(p.box_id) or any(s.box_id for s in slots)
            if has_box and p.box_released_at is None:
                overlap = max(0.0, now - max(paused_at, p.finished_at))
                if overlap > 0:
                    fields["finished_at"] = p.finished_at + overlap
                    graces += 1
        if p.claim_expires_at is not None:
            fields["claim_expires_at"] = p.claim_expires_at + elapsed
        if fields:
            store.update_player(p.player_id, **fields)
        for slot in slots:
            if slot.claim_expires_at is not None:
                store.update_run_slot(
                    slot.slot_id,
                    claim_expires_at=slot.claim_expires_at + elapsed)

    moved_to = None
    fresh = store.get_competition(comp.id)
    if fresh is not None and fresh.scheduled_end_at is not None:
        moved_to = fresh.scheduled_end_at + elapsed
        store.update_competition(comp.id, scheduled_end_at=moved_to)

    box_ids = _competition_box_ids(store, comp)
    sla_boxes = store.shift_sla_credit_clocks(box_ids, elapsed)
    return {"seats": seats, "graces": graces,
            "sla_boxes": sla_boxes, "scheduled_moved_to": moved_to}


def resume_competition(store: Store, comp: CompetitionRecord, *,
                       actor: str, remote_addr: Optional[str] = None,
                       now: Optional[float] = None,
                       wait_s: Optional[float] = None) -> dict:
    """Ask the portal to restore every pool, then clear the freeze and grant
    the paused interval back exactly. Portal-first: if the portal cannot
    restore, the engine stays frozen and retries (no scoring gap)."""
    from engine import pools as _pools
    now = time.time() if now is None else now
    with _pools._pool_lock(comp.id):
        fresh = store.get_competition(comp.id)
        if fresh is None or fresh.status != "live":
            raise PauseRefused("only a live competition can be resumed")
        if fresh.paused_at is None:
            raise PauseRefused("this competition is not paused")
        paused_at = float(fresh.paused_at)
        elapsed = max(0.0, now - paused_at)
        store.update_competition(
            fresh.id, pause_state="resuming", pause_error=None)
        try:
            cut = _pools.resume_competition_pools(
                store, fresh, paused_s=elapsed, wait_s=wait_s)
        except Exception as exc:
            cut = {"complete": False, "pools": [], "error": str(exc)[:300]}
        if not cut.get("complete"):
            with store.atomic():
                current = store.get_competition(comp.id)
                if current is not None and current.paused_at is not None:
                    store.update_competition(
                        current.id, pause_state="resume_failed",
                        pause_error=(cut.get("error") or "VM resume incomplete")[:500])
                    store.add_audit(
                        actor, "competition_resume_cut", current.id,
                        details_json=json.dumps({
                            "state": "resume_failed",
                            "pools": cut.get("pools") or [],
                            "error": cut.get("error"),
                        })[:4000],
                        remote_addr=remote_addr)
            return {"ok": False, "state": "resume_failed", "cut": cut,
                    "paused_s": elapsed}

        with store.atomic():
            current = store.get_competition(comp.id)
            if current is None or current.paused_at is None:
                return {"ok": False, "state": "none", "cut": cut,
                        "paused_s": elapsed}
            if current.status != "live":
                # End won the race; the freeze is moot and teardown owns it.
                store.update_competition(
                    current.id, paused_at=None, pause_state="none",
                    pause_error=None)
                return {"ok": False, "state": "ended", "cut": cut,
                        "paused_s": elapsed}
            paused_at = float(current.paused_at)
            elapsed = max(0.0, now - paused_at)
            applied = _apply_resume_locked(
                store, current, paused_at, now, elapsed)
            store.update_competition(
                current.id, paused_at=None, pause_state="none",
                pause_error=None,
                pause_total_s=float(current.pause_total_s or 0.0) + elapsed)
            store.add_audit(
                actor, "competition_resume", current.id,
                details_json=json.dumps({
                    "paused_s": elapsed,
                    "seats": applied["seats"],
                    "graces": applied["graces"],
                    "sla_boxes": applied["sla_boxes"],
                    "scheduled_end_moved_to": applied["scheduled_moved_to"],
                    "pools": cut.get("pools") or [],
                })[:4000],
                remote_addr=remote_addr)
    return {"ok": True, "state": "none", "cut": cut,
            "paused_s": elapsed, "applied": applied}
