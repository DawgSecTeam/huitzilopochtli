"""Background claim sweeper and competition auto-end."""
import json
import os
import threading
import time
from typing import Optional

from engine import competition
from engine import pools
from engine.pools import (
    DEFAULT_RUNTIME,
    _back_url,
    config,
    enabled,
    post_run_grace_s,
    prune_competition_runtime,
)
from engine.warmer import autowarm_tick
from engine.store import CompetitionRecord, PlayerRecord, Store

RETRY_MIN_INTERVAL = 15.0
MAX_RETRY_BACKOFF = 300.0
CODE_TTL_S = 1800

_SWEEP_BACKOFF = DEFAULT_RUNTIME.sweep_backoff
_SWEEP_BACKOFF_LOCK = DEFAULT_RUNTIME.sweep_backoff_lock
_SWEEP_CURSOR = DEFAULT_RUNTIME.sweep_cursor
SWEEP_MAX_BACKOFF_S = 600.0
SWEEP_BASE_BACKOFF_S = 30.0
SWEEP_PLAYERS_PER_TICK = 200


_SWEEP_PLAYER_BUDGET = 25
_STALE_AUDITED: set = set()
_STALE_LOCK = threading.Lock()


def _warn_stale_live(store: Store, comp: CompetitionRecord, now: float,
                     stats: dict) -> None:
    reason = competition.stale_live_reason(store, comp, now)
    if not reason:
        with _STALE_LOCK:
            _STALE_AUDITED.discard(comp.id)
        return
    with _STALE_LOCK:
        first = comp.id not in _STALE_AUDITED
        _STALE_AUDITED.add(comp.id)
    if first:
        store.add_audit("system", "competition_stale_live", comp.id,
                        details_json=json.dumps({"reason": reason}))
        if "stale_live" in stats:
            stats["stale_live"] = stats.get("stale_live", 0) + 1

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
    return store.has_pool_cleanup(comp.id)


def _maybe_auto_end(store: Store, comp: CompetitionRecord, now: float,
                    stats: dict, *, portal_enabled: bool) -> None:
    with store.atomic():
        comp = store.get_competition(comp.id)
        if comp is None or comp.status != "live" or competition.paused(comp):
            return
        if not comp.auto_end or comp.join_open:
            return
        players = store.list_players(comp.id)
        terminal = all(
            p.status in ("finished", "disqualified", "removed")
            or (p.status == "running" and p.ends_at is not None and now >= p.ends_at)
            or (p.status == "invited" and
                (p.join_code_expires_at is None or now >= p.join_code_expires_at))
            for p in players)
        last_end = max(
            (p.finished_at or p.ends_at or p.join_code_expires_at or p.joined_at or 0
             for p in players), default=comp.started_at or 0)
        grace = max(float(os.environ.get("HUITZILOPOCHTLI_AUTO_END_GRACE_S", "300")),
                    post_run_grace_s() + 60.0)
        if not terminal or now - float(last_end) < grace or not store.end_competition(comp.id):
            return
        store.add_audit("system", "competition_auto_end", comp.id,
                        details_json=json.dumps({"grace_s": grace, "players": len(players)}))
    if portal_enabled:
        pools.cleanup_pool(store, store.get_competition(comp.id))
    stats["auto_ended"] = stats.get("auto_ended", 0) + 1


def _retry_pause_work(store: Store, comp: CompetitionRecord, now: float) -> None:
    """Advance a pending portal VM cut/resume. The engine freeze stays active
    in every state; a failed/slow portal call is retried on the next sweep."""
    state = getattr(comp, "pause_state", "none")
    # The pool lock is an RLock on the live engine; it has no locked() probe.
    # pause/resume acquire it themselves, so an admin action already driving
    # the portal serializes with this retry instead.
    try:
        if state in ("pausing", "cut_failed"):
            competition.pause_competition(
                store, comp, actor="system", now=now, retry=True, wait_s=10.0)
        elif state in ("resuming", "resume_failed"):
            competition.resume_competition(
                store, comp, actor="system", now=now, wait_s=10.0)
    except competition.PauseRefused:
        pass


def _sweep_one(store: Store, comp: CompetitionRecord, server_secret: bytes,
               now: float, stats: dict) -> None:
    from engine import claims as _claims_mod
    from engine.claims import poll, reclaim, rotate_code_if_needed, start
    if comp.status == "ended" and _has_pinned_pool(store, comp):
        result = pools.cleanup_pool(store, comp)
        if not result or not result.get("destroy_pending"):
            prune_competition_runtime(comp.id)
            stats["cleaned"] += 1
        return
    if comp.status != "live":
        return
    if competition.paused(comp):
        _retry_pause_work(store, comp, now)
        return
    _warn_stale_live(store, comp, now, stats)
    back = _back_url(comp)
    for p in _sweep_players(comp.id, store.list_players(comp.id)):
        if not _claims_mod._claim_open(comp, p, now):
            continue
        handled_rotate = False
        for slot in store.list_run_slots(p.player_id) or [None]:
            target = slot if slot is not None else p
            if target.box_id or target.box_released_at is not None:
                continue
            work_slot = slot
            url, ticket = target.claim_url, target.claim_ticket
            last, att = target.claim_last_attempt_at, target.claim_attempts
            if slot is not None and slot.status == "reclaiming":
                if now - (last or 0) >= _retry_backoff(att):
                    if reclaim(store, comp, p, back_url=back, slot=slot,
                               expected_url=url).get("ok"):
                        stats["retried"] += 1
                continue
            if url:
                if _claims_mod.claim_url_expired(target, now):
                    # An expired reservation must not be hidden forever by the
                    # presence of claim_url.  Pass the observed URL as a CAS
                    # token so a concurrent reclaim cannot release a fresh VM.
                    if reclaim(store, comp, p, back_url=back, slot=slot,
                               expected_url=url).get("ok"):
                        stats["retried"] += 1
                    continue
                if not handled_rotate:
                    handled_rotate = True
                    if rotate_code_if_needed(store, p, server_secret,
                                             back_url=back, now=now):
                        stats["rotated"] += 1
                continue
            if ticket:
                poll(store, p, now=now, slot=work_slot)
                stats["polled"] += 1
                continue
            if now - (last or 0) < _retry_backoff(att):
                continue
            _refresh_expired_code(store, server_secret, p, now)
            fresh = store.get_player(p.player_id)
            out = start(store, comp, fresh, back_url=back,
                        slot=work_slot)
            if out.get("ok"):
                stats["retried"] += 1
    # Auto-warm: refill the pool's unclaimed buffer after the player work,
    # so a claim this tick just won counts against the snapshot.
    autowarm_tick(store, comp, now=now, stats=stats)
    # Persist the release decision before contacting the portal. Overtime can
    # still resume other slots, and skips any slot already being reclaimed.
    base, _secret = config()
    with pools.portal_operation(comp.id) as allowed:
        if base and allowed:
            _claims_mod.drain_workshop_releases(store, comp.id)
            for p in store.list_players(comp.id):
                with pools._player_lock(p.player_id):
                    with store.atomic():
                        fresh = store.get_player(p.player_id)
                        if fresh is None:
                            continue
                        run_end = max(fresh.finished_at or 0.0, fresh.ends_at or 0.0)
                        slots = store.list_run_slots(p.player_id)
                        releasing = [s for s in slots if s.status == "releasing"]
                        if not releasing and (not run_end or now < run_end + post_run_grace_s()):
                            continue
                        due = (releasing if (not run_end or now < run_end + post_run_grace_s())
                               else [s for s in slots if s.claim_uid or s.claim_ticket])
                        for slot in due:
                            store.update_run_slot(slot.slot_id, status="releasing")
                    if slots:
                        targets = [s.scenario_name for s in due]
                    else:
                        targets = [None]
                    for name in targets:
                        count, pending = _claims_mod.release_seat_claims(
                            store, fresh, now=now, scenario_name=name)
                        stats["released_boxes"] += count
                        stats["release_errors"] += int(pending)
                        if count:
                            store.add_audit("system", "player_box_released", comp.id, p.player_id,
                                            details_json=json.dumps({"ended_at": run_end,
                                                                     "scenario": name}))
    # Lease heartbeat: the portal destroys any VM past its deadline, so a live
    # competition renews the lease of the boxes it intends to keep (owned
    # pools whole, pinned external pools only for currently bound claims).
    if base:
        heartbeat = pools.heartbeat_pools(store, comp, now=now)
        if heartbeat.get("renewed"):
            stats["leases_renewed"] = stats.get("leases_renewed", 0) + heartbeat["renewed"]
        if heartbeat.get("errors"):
            stats["heartbeat_errors"] = stats.get("heartbeat_errors", 0) + len(heartbeat["errors"])
    _maybe_auto_end(store, comp, now, stats, portal_enabled=True)


def sweep(store: Store, server_secret: bytes, *,
          now: Optional[float] = None) -> dict:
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
            _sweep_one(store, comp, server_secret, now, stats)
        except Exception as exc:
            _sweep_failed(comp.id, exc)
            continue
        _sweep_ok(comp.id)
    return stats



def dispatch_sweep(store: Store, server_secret: bytes, now=None) -> None:
    """Advance clocks immediately and run portal maintenance independently per event."""
    now = time.time() if now is None else now
    comps = store.list_competitions()
    for comp in comps:
        try:
            _maybe_auto_end(store, comp, now, {}, portal_enabled=False)
        except Exception as exc:
            _sweep_failed(comp.id, exc)
    if not enabled():
        return
    for comp in store.list_competitions():
        if comp.status != "live" and not (comp.status == "ended" and store.has_pool_cleanup(comp.id)):
            continue
        if _sweep_deferred(comp.id, now):
            continue
        with _IN_FLIGHT_LOCK:
            if comp.id in _IN_FLIGHT:
                continue
            _IN_FLIGHT.add(comp.id)
        threading.Thread(target=_dispatch_one, args=(store, comp, server_secret, now),
                         name=f"workshop-{comp.slug}", daemon=True).start()


_IN_FLIGHT: set = set()
_IN_FLIGHT_LOCK = threading.Lock()


def sweep_in_flight() -> int:
    """Competitions whose portal sweep is running right now.

    One per live competition, started by ``dispatch_sweep``; a reload waits for
    these to land so a release or a claim retry is not cut between the decision
    it persisted and the portal call it was making."""
    with _IN_FLIGHT_LOCK:
        return len(_IN_FLIGHT)


def _dispatch_one(store, comp, server_secret, now) -> None:
    try:
        keys = ("retried", "polled", "rotated", "cleaned", "released_boxes", "release_errors")
        _sweep_one(store, comp, server_secret, now, dict.fromkeys(keys, 0))
    except Exception as exc:
        _sweep_failed(comp.id, exc)
    else:
        _sweep_ok(comp.id)
    finally:
        with _IN_FLIGHT_LOCK:
            _IN_FLIGHT.discard(comp.id)
