"""Background claim sweeper and competition auto-end (extracted from engine/claims.py)."""
import json
import os
import threading
import time
from typing import Optional

from engine import competition, workshop
from engine.pools import (
    DEFAULT_RUNTIME,
    _admin_password,
    _back_url,
    _pool_pin,
    cleanup_pool,
    config,
    enabled,
    lineup_of,
    pool_name_for,
    post_run_grace_s,
    prune_competition_runtime,
    scenario_pool_name,
)
from engine.warmer import autowarm_tick
from engine.store import CompetitionRecord, PlayerRecord, Store

RETRY_MIN_INTERVAL = 15.0
MAX_RETRY_BACKOFF = 300.0
CODE_TTL_S = 1800
CODE_REFRESH_MARGIN = 600.0

_SWEEP_BACKOFF = DEFAULT_RUNTIME.sweep_backoff
_SWEEP_BACKOFF_LOCK = DEFAULT_RUNTIME.sweep_backoff_lock
_SWEEP_CURSOR = DEFAULT_RUNTIME.sweep_cursor
_SWEEP_CURSOR_LOCK = DEFAULT_RUNTIME.sweep_cursor_lock
SWEEP_MAX_BACKOFF_S = 600.0
SWEEP_BASE_BACKOFF_S = 30.0
SWEEP_PLAYERS_PER_TICK = 200


_SWEEP_PLAYER_BUDGET = 25

def _retry_backoff(attempts) -> float:
    tries = max(1, attempts or 1)
    return min(RETRY_MIN_INTERVAL * (2 ** (tries - 1)), MAX_RETRY_BACKOFF)


def _refresh_expired_code(store: Store, server_secret: bytes,
                          player: PlayerRecord, now: float) -> None:
    from engine.claims import mint_join_code
    if player.join_code_plain and (player.join_code_expires_at or 0) > now + 60:
        return
    mint_join_code(store, player, server_secret, now + CODE_TTL_S)


#: comp id -> (retry_after, consecutive_failures): a portal-backed
#: sweep error backs off that competition only, never starving others.

def _sweep_deferred(comp_id: str, now: float) -> bool:
    with _SWEEP_BACKOFF_LOCK:
        retry_at = _SWEEP_BACKOFF.get(comp_id, (0.0, 0))[0]
    return now < retry_at


def _sweep_failed(comp_id: str, exc: Exception) -> None:
    with _SWEEP_BACKOFF_LOCK:
        _failures = _SWEEP_BACKOFF.get(comp_id, (0.0, 0))[1] + 1
        delay = min(SWEEP_BASE_BACKOFF_S * (2 ** (_failures - 1)),
                    SWEEP_MAX_BACKOFF_S)
        _SWEEP_BACKOFF[comp_id] = (time.time() + delay, _failures)
    print(f"competition {comp_id}: sweep error ({exc}); retrying in "
          f"{int(delay)}s", flush=True)


def _sweep_ok(comp_id: str) -> None:
    with _SWEEP_BACKOFF_LOCK:
        _SWEEP_BACKOFF.pop(comp_id, None)


def _sweep_players(comp_id: str, players: list) -> list:
    if len(players) <= SWEEP_PLAYERS_PER_TICK:
        _SWEEP_CURSOR.pop(comp_id, None)
        return players
    start = _SWEEP_CURSOR.get(comp_id, 0) % len(players)
    window = players[start:start + SWEEP_PLAYERS_PER_TICK]
    if len(window) < SWEEP_PLAYERS_PER_TICK:
        window += players[:SWEEP_PLAYERS_PER_TICK - len(window)]
    _SWEEP_CURSOR[comp_id] = (start + len(window)) % len(players)
    return window


def _has_pinned_pool(store: Store, comp: CompetitionRecord) -> bool:
    if comp.workshop_pool_code:
        return True
    return any(code for _name, code, _pname in store.list_competition_pools(comp.id) if code)


def _maybe_auto_end(store: Store, comp: CompetitionRecord, now: float,
                    stats: dict, *, portal_enabled: bool) -> None:
    from engine import claims as _claims_mod
    if comp.status != "live" or not comp.auto_end or comp.join_open:
        return
    release_grace = post_run_grace_s()
    players = store.list_players(comp.id)
    def _is_terminal(p) -> bool:
        if p.status in ("finished", "disqualified", "removed"):
            return True
        if p.status == "running" and p.ends_at is not None and now >= p.ends_at:
            return True
        if p.status == "invited" and (
            p.join_code_expires_at is None or now >= p.join_code_expires_at
        ):
            return True
        return False

    terminal = all(_is_terminal(p) for p in players)
    last_end = max(
        (p.finished_at or p.ends_at or p.join_code_expires_at or p.joined_at or 0)
        for p in players
    ) if players else (comp.started_at or 0)
    grace = max(
        float(os.environ.get("HUITZILOPOCHTLI_AUTO_END_GRACE_S", "300")),
        release_grace + 60.0)
    if terminal and now - float(last_end) >= grace:
        if store.end_competition(comp.id):
            store.add_audit("system", "competition_auto_end", comp.id,
                            details_json=json.dumps(
                                {"grace_s": grace,
                                 "players": len(players)}))
            if portal_enabled:
                _claims_mod.cleanup_pool(store, store.get_competition(comp.id))
            prune_competition_runtime(comp.id)
            stats["auto_ended"] = stats.get("auto_ended", 0) + 1


def _sweep_one(store: Store, comp: CompetitionRecord, server_secret: bytes,
               now: float, stats: dict) -> None:
    from engine import claims as _claims_mod
    from engine.claims import poll, reclaim, rotate_code_if_needed, start
    if comp.status == "ended" and _has_pinned_pool(store, comp):
        _claims_mod.cleanup_pool(store, comp)
        prune_competition_runtime(comp.id)
        stats["cleaned"] += 1
        return
    if comp.status != "live":
        return
    back = _back_url(comp)
    for p in _sweep_players(comp.id, store.list_players(comp.id)):
        # A seat's unbound lineup entries still need claim work even after the
        # first box joined (which flips the seat to running).
        if p.status not in ("invited", "running"):
            continue
        slots = store.list_run_slots(p.player_id) or [None]
        single = len(store.get_competition_scenarios(comp.id)) <= 1
        handled_rotate = False
        for s in slots:
            # A single-scenario seat only needs claim work while invited; a multi
            # seat works EVERY unbound lineup entry. The primary entry's state is
            # read from the players mirror, secondaries' from their slot rows.
            primary = s is None or s.scenario_name == comp.scenario_name
            if single:
                if p.status != "invited" or p.box_id:
                    continue
                work_slot, url, ticket = None, p.claim_url, p.claim_ticket
                last, att = p.claim_last_attempt_at, p.claim_attempts
            elif primary:
                if s.box_id:
                    continue
                work_slot = s
                url, ticket = p.claim_url, p.claim_ticket
                last, att = p.claim_last_attempt_at, p.claim_attempts
            else:
                if s.box_id:
                    continue
                work_slot = s
                url, ticket = s.claim_url, s.claim_ticket
                last, att = s.claim_last_attempt_at, s.claim_attempts
            if url:
                if not handled_rotate:
                    handled_rotate = True
                    if rotate_code_if_needed(store, p, server_secret,
                                             back_url=back, now=now):
                        stats["rotated"] += 1
                continue
            if ticket:
                poll(store, p, now=now, slot=None if single else work_slot)
                stats["polled"] += 1
                continue
            if now - (last or 0) < _retry_backoff(att):
                continue
            _refresh_expired_code(store, server_secret, p, now)
            fresh = store.get_player(p.player_id)
            out = start(store, comp, fresh, back_url=back,
                        slot=None if single else work_slot)
            if out.get("ok"):
                stats["retried"] += 1
    # Auto-warm: refill the pool's unclaimed buffer after the player work,
    # so a claim this tick just won counts against the snapshot.
    autowarm_tick(store, comp, now=now, stats=stats)
    # Post-run access window: after the run clock ends the box stays up
    # post_run_grace_s, then is released. The governing end is finished_at
    # when a check-in confirmed it, else ends_at -- the clock is the truth.
    base, _secret = config()
    release_grace = post_run_grace_s()
    if base:
        single = len(store.get_competition_scenarios(comp.id)) <= 1
        for p in store.list_players(comp.id):
            # Release each box whose access window has closed; the seat's clock is
            # one team clock, so all of its boxes close together.
            if single:
                items = [(p.box_id, p.claim_uid, p.box_released_at, None)]
            else:
                items = [(s.box_id, s.claim_uid, s.box_released_at, s)
                         for s in store.list_run_slots(p.player_id)]
            for box_id, uid, released_at, s in items:
                if not uid or released_at:
                    continue
                if single and not box_id:
                    continue
                run_end = max(p.finished_at or 0.0, p.ends_at or 0.0)
                if not run_end or now < run_end + release_grace:
                    continue
                try:
                    workshop.release_vm(base, uid)
                except workshop.WorkshopError:
                    stats["release_errors"] += 1
                    continue
                store.release_player_box(
                    p.player_id, now,
                    scenario_name=s.scenario_name if s is not None else None)
                store.add_audit("system", "player_box_released", comp.id,
                                p.player_id,
                                details_json=json.dumps(
                                    {"grace_s": release_grace,
                                     "ended_at": run_end, "uid": uid,
                                     **({"scenario": s.scenario_name}
                                        if s is not None else {})}))
                stats["released_boxes"] += 1
    _maybe_auto_end(store, comp, now, stats, portal_enabled=True)


def sweep(store: Store, server_secret: bytes, *,
          now: Optional[float] = None) -> dict:
    from engine import claims as _claims_mod
    """Background maintenance: retry claims, advance tickets, rotate join codes,
    release closed access windows, and tear down ended pools. Each competition is
    isolated (one failure is backed off, never skips the rest); never raises."""
    now = time.time() if now is None else now
    stats = {"retried": 0, "polled": 0, "rotated": 0, "cleaned": 0,
             "auto_ended": 0, "deferred": 0, "released_boxes": 0,
             "release_errors": 0, "autowarmed": 0}
    if not enabled():
        for comp in store.list_competitions():
            try:
                _maybe_auto_end(store, comp, now, stats, portal_enabled=False)
            except Exception as exc:
                _sweep_failed(comp.id, exc)
        return stats
    for comp in store.list_competitions():
        if _sweep_deferred(comp.id, now):
            stats["deferred"] += 1
            continue
        try:
            _claims_mod._sweep_one(store, comp, server_secret, now, stats)
        except Exception as exc:
            _sweep_failed(comp.id, exc)
            continue
        _sweep_ok(comp.id)
    return stats

