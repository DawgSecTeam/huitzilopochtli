"""VM claim lifecycle for ranked joins: one VM per player slot, claimed from
the workshop portal. Each competition provisions its own pool from the
scenario's ``pool`` block -- the engine never picks among the portal's
pre-existing pools. Never raises: every failure lands on the player row.

Pool management, warming, and background sweeping live in engine/pools.py,
engine/warmer.py, and engine/sweeper.py and are re-exported here for
backward compatibility.
"""
import hashlib
import hmac
import json
import os
import re
import threading
import time
from typing import Optional

from engine import competition, scenario as scenario_mod, workshop
from engine.pools import (  # noqa: F401
    ClaimsRuntime,
    DEFAULT_RUNTIME,
    POOL_SOURCE_MISSING_SHORT,
    PORTAL_MISSING,
    PORTAL_PASSWORD_MISSING,
    POST_RUN_GRACE_DEFAULT,
    _PIN_CACHE,
    _PIN_CACHE_LOCK,
    _POOL_COUNTS_CACHE,
    _POOL_LOCKS,
    _POOL_LOCKS_LOCK,
    _admin_password,
    _back_url,
    _cleanup_pool_pin,
    _ensure_pool_locked,
    _pin_is_alive,
    _pin_pool,
    _player_lock,
    _pool_clear,
    _pool_lock,
    _pool_pin,
    _pool_template_mismatch,
    _pool_vmids,
    cleanup_pool,
    config,
    enabled,
    ensure_pool,
    evict_stale_caches,
    extend_pool_expiry,
    is_multi,
    lineup_of,
    live_pool_status,
    no_pool_message,
    pool_name_for,
    portal_pool_counts,
    post_run_grace_s,
    predeploy_blocker,
    prune_competition_runtime,
    public_base,
    scenario_pool_name,
    start_template_blocker,
)
from engine.warmer import (  # noqa: F401
    AUTOWARM_COOLDOWN_S,
    AUTOWARM_TARGET_DEFAULT,
    MAX_WARM_JOBS_DEFAULT,
    WARM_MAX,
    WARM_WAIT_S,
    _AUTOWARM_LAST,
    _AUTOWARM_LAST_LOCK,
    _WARM_GATE,
    _WARM_GATE_LOCK,
    _WARM_JOBS,
    _WARM_LOCK,
    _prune_warm_jobs_locked,
    _warm_gate,
    _warm_job_update,
    _warm_one,
    _warm_worker,
    autowarm_enabled,
    autowarm_target,
    autowarm_thread_entry,
    autowarm_tick,
    max_warm_jobs,
    start_warm,
    warm_aggregate,
    warm_boxes,
    warm_status,
)
from engine.store import (CompetitionRecord, JoinCodeCollision, PlayerRecord,
                          Store)

POLL_MIN_INTERVAL = 3.0
MAX_POLL_BACKOFF = 30.0
RETRY_MIN_INTERVAL = 15.0
MAX_RETRY_BACKOFF = 300.0
CODE_TTL_S = 1800
CODE_REFRESH_MARGIN = 600.0


def player_csrf(server_secret: bytes, player_id: str) -> str:
    return hmac.new(server_secret, b"claim:" + player_id.encode("utf-8"),
                    hashlib.sha256).hexdigest()


def check_csrf(server_secret: bytes, player_id: str, token) -> bool:
    return bool(token) and hmac.compare_digest(
        player_csrf(server_secret, player_id), str(token))


def sign_player_cookie(server_secret: bytes, player_id: str) -> str:
    """Return HMAC-authenticated cookie value ``<player_id>.<sig>``."""
    sig = hmac.new(server_secret,
                   b"huitz-player-cookie:" + player_id.encode("utf-8"),
                   hashlib.sha256).hexdigest()
    return f"{player_id}.{sig}"


def verify_player_cookie(server_secret: bytes, raw_cookie: Optional[str]) -> Optional[str]:
    """Return ``player_id`` iff ``raw_cookie`` carries a valid HMAC signature."""
    if not raw_cookie or not isinstance(raw_cookie, str) or "." not in raw_cookie:
        return None
    player_id, _, sig = raw_cookie.partition(".")
    if not player_id or not sig:
        return None
    expected = hmac.new(server_secret,
                        b"huitz-player-cookie:" + player_id.encode("utf-8"),
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return None
    return player_id


def _mirror_slot(store: Store, comp: CompetitionRecord,
                 player: PlayerRecord):
    return store.get_run_slot(player.player_id, comp.scenario_name)


def _set_claim_state(store: Store, comp: CompetitionRecord,
                     player: PlayerRecord, slot, **fields) -> None:
    """Write claim fields to the slot doing the work and keep the players mirror
    in step: the mirror is always the position-0 slot's view."""
    mirror_name = comp.scenario_name if comp is not None else None
    if slot is None or slot.scenario_name == mirror_name:
        store.update_player(player.player_id, **fields)
    if slot is not None:
        store.update_run_slot(slot.slot_id, **fields)
    elif mirror_name is not None:
        m = store.get_run_slot(player.player_id, mirror_name)
        if m is not None:
            store.update_run_slot(m.slot_id, **fields)


def _record_error(store: Store, player: PlayerRecord, message,
                  slot=None) -> None:
    text = (str(message) or "claim failed").strip()[:500]
    attempts = ((slot.claim_attempts if slot is not None
                 else player.claim_attempts) or 0) + 1
    comp = store.get_competition(player.competition_id)
    _set_claim_state(store, comp, player, slot,
                     claim_error=text, claim_attempts=attempts,
                     claim_last_attempt_at=time.time())


def _apply_ready(store: Store, player: PlayerRecord, result: dict, *,
                 comp=None, slot=None) -> None:
    fresh = store.get_player(player.player_id)
    if fresh is None or fresh.status == "removed":
        base, _secret = config()
        uid = result.get("uid")
        if base and uid:
            try:
                workshop.release_vm(base, uid)
            except workshop.WorkshopError:
                pass
        return
    if comp is None:
        comp = store.get_competition(fresh.competition_id)
    attempts = ((slot.claim_attempts if slot is not None
                 else fresh.claim_attempts) or 0) + 1
    _set_claim_state(
        store, comp, fresh, slot,
        claim_url=result.get("open_url") or result.get("url"),
        claim_uid=result.get("uid"),
        claim_ticket=None,
        claim_expires_at=result.get("expires_at"),
        claim_error=None,
        claim_attempts=attempts,
        claim_last_attempt_at=time.time())
    threading.Thread(target=autowarm_thread_entry, name="autowarm-fire",
                     args=(store, fresh.competition_id),
                     daemon=True).start()



def start_seat(store: Store, comp: CompetitionRecord, player: PlayerRecord,
               *, back_url: str = "") -> list:
    comp = store.get_competition(comp.id) or comp
    slots = store.list_run_slots(player.player_id)
    if len(slots) <= 1:
        return [start(store, comp, player, back_url=back_url)]
    out = []
    for s in slots:
        fresh = store.get_player(player.player_id)
        if s.box_id:
            continue
        out.append(start(store, comp, fresh, back_url=back_url, slot=s))
    return out


def start(store: Store, comp: CompetitionRecord, player: PlayerRecord,
          *, back_url: str = "", slot=None) -> dict:
    with _player_lock(player.player_id):
        return _start_locked(store, comp, player, back_url=back_url, slot=slot)


def _start_locked(store: Store, comp: CompetitionRecord, player: PlayerRecord,
                  *, back_url: str = "", slot=None) -> dict:
    fresh = store.get_player(player.player_id)
    if fresh is None or fresh.status == "removed":
        return {"ok": False, "error": "player no longer active"}
    player = fresh
    if slot is not None:
        slot = store.get_run_slot(player.player_id, slot.scenario_name) or slot
    box_id = slot.box_id if slot is not None else player.box_id
    claim_url = slot.claim_url if slot is not None else player.claim_url
    claim_ticket = (slot.claim_ticket if slot is not None
                    else player.claim_ticket)
    if box_id:
        return {"ok": True, "bound": True}
    if claim_url:
        return {"ok": True, "url": claim_url}
    if claim_ticket:
        return {"ok": True, "pending": True}
    base, secret = config()
    if not base:
        _record_error(store, player, "the workshop portal is not configured",
                      slot=slot)
        return {"ok": False, "error": "the workshop portal is not configured"}
    # Pools are resolved lazily so a competition created while the portal
    # was down still dispenses on the first join.
    scenario = ((slot.scenario_name, slot.scenario_version)
                if slot is not None else None)
    pool, pool_err = ensure_pool(store, comp, scenario)
    if not pool:
        message = pool_err or "no workshop pool is available"
        _record_error(store, player, message, slot=slot)
        return {"ok": False, "error": message}
    try:
        result = workshop.claim_vm(
            base, pool, code=player.join_code_plain or None,
            secret=secret or None, back_url=back_url, timeout=45.0)
    except workshop.WorkshopError as exc:
        # A pool can disappear between the pin check and the claim ("Unknown
        # code."): clear the stale pin, provision fresh, retry once.
        pinned = (slot is not None and
                  _pool_pin(store, comp, slot.scenario_name,
                            is_multi(store, comp))[0]) \
            or (comp.workshop_pool_code if slot is None or
                slot.scenario_name == comp.scenario_name else None)
        if pinned and "unknown code" in str(exc).lower():
            _pool_clear(store, comp,
                        slot.scenario_name if slot is not None
                        else comp.scenario_name,
                        is_multi(store, comp))
            store.add_audit("system", "competition_pool_stale", comp.id,
                            player.player_id,
                            details_json=json.dumps(
                                {"pool": pinned, "error": str(exc)[:200]}))
            print(f"competition {comp.slug}: claim hit a stale pool "
                  f"{pinned}; reprovisioning", flush=True)
            fresh = store.get_competition(comp.id)
            pool, pool_err = ensure_pool(store, fresh, scenario)
            if not pool:
                message = pool_err or "no workshop pool is available"
                _record_error(store, player, message, slot=slot)
                return {"ok": False, "error": message}
            try:
                result = workshop.claim_vm(
                    base, pool, code=player.join_code_plain or None,
                    secret=secret or None, back_url=back_url, timeout=45.0)
            except workshop.WorkshopError as exc2:
                _record_error(store, player, exc2, slot=slot)
                return {"ok": False, "error": str(exc2)}
        # A portal without prebind support still hands out a VM: fall back to
        # the manual join rather than leaving the player with nothing.
        elif secret and "prebind" in str(exc).lower():
            store.add_audit("system", "prebind_unavailable", comp.id,
                            player.player_id,
                            details_json=json.dumps({"error": str(exc)[:200]}))
            print(f"competition {comp.slug}: portal prebind unavailable "
                  f"({exc}); players must enter their join code by hand",
                  flush=True)
            try:
                result = workshop.claim_vm(base, pool, timeout=30.0)
            except workshop.WorkshopError as exc2:
                _record_error(store, player, exc2, slot=slot)
                return {"ok": False, "error": str(exc2)}
        else:
            _record_error(store, player, exc, slot=slot)
            return {"ok": False, "error": str(exc)}
    if result.get("open_url") or result.get("url"):
        _apply_ready(store, player, result, comp=comp, slot=slot)
        return {"ok": True, "url": result.get("open_url") or result.get("url")}
    if result.get("ticket"):
        attempts = ((slot.claim_attempts if slot is not None
                     else player.claim_attempts) or 0) + 1
        _set_claim_state(store, comp, player, slot,
                         claim_ticket=result["ticket"],
                         claim_url=None, claim_error=None,
                         claim_attempts=attempts,
                         claim_last_attempt_at=time.time())
        return {"ok": True, "pending": True, "stage": result.get("stage")}
    _record_error(store, player, "the workshop portal returned no VM",
                  slot=slot)
    return {"ok": False, "error": "the workshop portal returned no VM"}


def poll(store: Store, player: PlayerRecord, *, now: Optional[float] = None,
         force: bool = False, slot=None) -> PlayerRecord:
    """Advance a provisioning ticket with per-player throttling and backoff
    (the portal rate-limits redeem calls)."""
    with _player_lock(player.player_id):
        return _poll_locked(store, player, now=now, force=force, slot=slot)


def _poll_locked(store: Store, player: PlayerRecord, *, now: Optional[float] = None,
                 force: bool = False, slot=None) -> PlayerRecord:
    now = time.time() if now is None else now
    fresh = store.get_player(player.player_id)
    if fresh is None or fresh.status == "removed":
        return fresh if fresh is not None else player
    player = fresh
    if slot is not None:
        slot = store.get_run_slot(player.player_id, slot.scenario_name) or slot
    comp = store.get_competition(player.competition_id)
    box_id = slot.box_id if slot is not None else player.box_id
    claim_url = slot.claim_url if slot is not None else player.claim_url
    claim_ticket = (slot.claim_ticket if slot is not None
                    else player.claim_ticket)
    if box_id or claim_url or not claim_ticket:
        return player
    base, secret = config()
    if not base:
        return player
    tries = max(1, (slot.claim_attempts if slot is not None
                    else player.claim_attempts) or 1)
    backoff = min(POLL_MIN_INTERVAL * (2 ** (tries - 1)), MAX_POLL_BACKOFF)
    last_poll = (slot.claim_last_poll_at if slot is not None
                 else player.claim_last_poll_at) or 0
    if not force and now - last_poll < backoff:
        return player
    _set_claim_state(store, comp, player, slot, claim_last_poll_at=now)
    try:
        result = workshop.poll_ticket(base, claim_ticket,
                                      secret=secret or None)
    except workshop.WorkshopError as exc:
        _record_error(store, player, exc, slot=slot)
        return store.get_player(player.player_id)
    status = result.get("status")
    if status == "ready" and (result.get("open_url") or result.get("url")):
        _apply_ready(store, player, result, comp=comp, slot=slot)
    elif status in ("error", "expired"):
        _record_error(store, player, result.get("detail")
                      or "provisioning failed", slot=slot)
        _set_claim_state(store, comp, player, slot, claim_ticket=None)
    return store.get_player(player.player_id)


def mint_join_code(store: Store, player: PlayerRecord, server_secret: bytes,
                   expires_at: float) -> str:
    """Assign a fresh unique join code and return the plain code; the store's
    unique index means a collision is retried, not surfaced."""
    for _ in range(5):
        code = competition.generate_join_code()
        try:
            store.update_player(
                player.player_id,
                join_code_hash=competition.hash_join_code(server_secret, code),
                join_code_plain=code,
                join_code_expires_at=expires_at)
            return code
        except JoinCodeCollision:
            continue
    raise RuntimeError("could not mint a unique join code")


def rotate_code_if_needed(store: Store, player: PlayerRecord,
                          server_secret: bytes, *, back_url: str = "",
                          now: Optional[float] = None) -> bool:
    """Hand the portal a fresh join code when the old one is about to expire; a
    lineup's unbound boxes all carry the same seat code, so the fresh code is
    pushed to every such VM."""
    with _player_lock(player.player_id):
        return _rotate_code_if_needed_locked(
            store, player, server_secret, back_url=back_url, now=now)


def _rotate_code_if_needed_locked(store: Store, player: PlayerRecord,
                                  server_secret: bytes, *, back_url: str = "",
                                  now: Optional[float] = None) -> bool:
    now = time.time() if now is None else now
    fresh = store.get_player(player.player_id)
    if fresh is None or fresh.status == "removed":
        return False
    player = fresh
    if (player.join_code_plain and player.join_code_expires_at
            and player.join_code_expires_at - now > CODE_REFRESH_MARGIN):
        return False
    comp = store.get_competition(player.competition_id)
    slots = store.list_run_slots(player.player_id)
    if slots:
        pending = [s for s in slots
                   if not s.box_id and s.claim_url and s.claim_uid]
    else:
        pending = ([player] if (not player.box_id and player.claim_url
                                and player.claim_uid) else [])
    if not pending:
        return False
    base, secret = config()
    if not base or not secret:
        return False
    old = (player.join_code_hash, player.join_code_plain,
           player.join_code_expires_at)
    try:
        code = mint_join_code(store, player, server_secret, now + CODE_TTL_S)
    except RuntimeError as exc:
        _record_error(store, player, str(exc))
        return False
    pushed_any = False
    for s in pending:
        try:
            workshop.push_prebind(base, s.claim_uid, code, secret=secret,
                                  back_url=back_url)
            pushed_any = True
        except workshop.WorkshopError as exc:
            if getattr(exc, "status", None) in (404, 405):
                store.add_audit(
                    "system", "prebind_unavailable", player.competition_id,
                    player.player_id,
                    details_json=json.dumps({"error": str(exc)[:200]}))
                store.update_player(player.player_id, claim_error=None)
                return True
            # A real portal outage for this one VM: the others still got the code,
            # and the next tick retries the rest.
            _record_error(store, player,
                          f"could not update the VM's join code: {exc}",
                          slot=s if s is not player else None)
    if not pushed_any:
        # Every push failed on a real outage: keep the code the player may
        # already have typed.
        try:
            store.update_player(
                player.player_id, join_code_hash=old[0],
                join_code_plain=old[1], join_code_expires_at=old[2])
        except JoinCodeCollision:
            pass
        return False
    return True


def reclaim(store: Store, comp: CompetitionRecord, player: PlayerRecord,
            *, back_url: str = "", slot=None) -> dict:
    with _player_lock(player.player_id):
        return _reclaim_locked(store, comp, player, back_url=back_url, slot=slot)


def _reclaim_locked(store: Store, comp: CompetitionRecord, player: PlayerRecord,
                    *, back_url: str = "", slot=None) -> dict:
    fresh_p = store.get_player(player.player_id)
    if fresh_p is None or fresh_p.status == "removed":
        return {"ok": False, "error": "player no longer active"}
    player = fresh_p
    if slot is not None:
        slot = store.get_run_slot(player.player_id, slot.scenario_name) or slot
    if slot is not None:
        if slot.box_id:
            return {"ok": False, "error": "this slot already has a bound box"}
        uid, box_id = slot.claim_uid, slot.box_id
    else:
        uid, box_id = player.claim_uid, player.box_id
    if box_id:
        return {"ok": False, "error": "this slot already has a bound box"}
    if comp is None or comp.status != "live":
        message = "this competition is no longer live"
        _record_error(store, player, message, slot=slot)
        return {"ok": False, "error": message}
    base, _secret = config()
    if base and uid:
        try:
            workshop.release_vm(base, uid)
        except workshop.WorkshopError:
            pass
    _set_claim_state(store, comp, player, slot,
                     claim_url=None, claim_uid=None, claim_ticket=None,
                     claim_expires_at=None, claim_error=None,
                     claim_attempts=0, claim_last_attempt_at=None,
                     claim_last_poll_at=None)
    fresh = store.get_player(player.player_id)
    fresh_slot = (store.get_run_slot(player.player_id, slot.scenario_name)
                  if slot is not None else None)
    return start(store, comp, fresh, back_url=back_url, slot=fresh_slot)


def describe(player: PlayerRecord) -> dict:
    """The claim fields the join page/status JS needs; never the code itself."""
    return {
        "claim_url": player.claim_url,
        "claim_pending": bool(player.claim_ticket and not player.claim_url),
        "claim_error": player.claim_error,
        "claim_attempts": player.claim_attempts or 0,
        "code_expires_at": player.join_code_expires_at,
        "box_bound": bool(player.box_id),
        "run_ends_at": player.ends_at,
    }


from engine.sweeper import (  # noqa: E402, F401
    SWEEP_BASE_BACKOFF_S,
    SWEEP_MAX_BACKOFF_S,
    SWEEP_PLAYERS_PER_TICK,
    _SWEEP_BACKOFF,
    _SWEEP_BACKOFF_LOCK,
    _SWEEP_CURSOR,
    _SWEEP_CURSOR_LOCK,
    _SWEEP_PLAYER_BUDGET,
    _has_pinned_pool,
    _maybe_auto_end,
    _refresh_expired_code,
    _retry_backoff,
    _sweep_deferred,
    _sweep_failed,
    _sweep_ok,
    _sweep_one,
    _sweep_players,
    sweep,
)
