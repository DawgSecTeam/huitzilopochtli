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
from urllib.parse import quote, urlencode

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
    claim_ttl_floor_s,
    cleanup_pool,
    config,
    effective_pool_spec,
    enabled,
    ensure_bound_claim_headroom,
    ensure_pool,
    evict_stale_caches,
    extend_pool_expiry,
    is_multi,
    lineup_of,
    live_pool_status,
    managed_pool_name,
    pool_claim_ttl_s,
    portal_operation,
    retire_pool,
    _pool_lock_key,
    no_pool_message,
    pin_existing_pool,
    pool_details,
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
# Recovery credentials are deliberately shorter-lived than the browser session.
# The window keeps the existing 40-hex-character, stateless credential format:
# both the dashboard and the recovery form derive the same code until the next
# window, then the old code stops verifying.
SEAT_RECOVERY_WINDOW_S = 24 * 60 * 60


def player_csrf(server_secret: bytes, player_id: str) -> str:
    return hmac.new(server_secret, b"claim:" + player_id.encode("utf-8"),
                    hashlib.sha256).hexdigest()


def check_csrf(server_secret: bytes, player_id: str, token) -> bool:
    """Compare a submitted CSRF token without leaking form-decoding errors.

    ``str`` is used deliberately: JSON form values can be arrays or numbers,
    while Unicode strings may contain a lone surrogate.  Both are converted to
    bytes with ``surrogatepass`` so ``hmac.compare_digest`` never receives an
    unsupported string pair or raises a UTF-8 ``UnicodeEncodeError``.  Malformed
    values simply fail verification, just as an ordinary wrong token does.
    """
    try:
        if not token:
            return False
        supplied = str(token).encode("utf-8", "surrogatepass")
        expected = player_csrf(server_secret, player_id).encode(
            "utf-8", "surrogatepass")
        return hmac.compare_digest(expected, supplied)
    except Exception:
        return False


def seat_recovery_code(server_secret: bytes, player_id: str,
                       now: Optional[float] = None) -> str:
    """Return the current time-windowed seat recovery credential.

    A recovery code must not be a permanent bearer credential for the seat.
    Including the UTC-day window in the HMAC makes the code expire at the next
    window boundary without requiring a schema change or a second verification
    call site.  ``now`` is injectable for deterministic lifecycle tests.
    """
    now = time.time() if now is None else now
    window = int(now // SEAT_RECOVERY_WINDOW_S)
    message = (b"huitz-recover:" + player_id.encode("utf-8") + b":" +
               str(window).encode("ascii"))
    return hmac.new(server_secret, message,
                    hashlib.sha256).hexdigest()[:40]


def hash_player_session(session_id: str) -> str:
    return hashlib.sha256(session_id.encode()).hexdigest()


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
    if slot is None and comp is not None:
        slot = _mirror_slot(store, comp, player)
    if slot is None:
        store.update_player(player.player_id, **fields)
    else:
        store.update_run_slot(slot.slot_id, **fields)


def _claim_slot(store: Store, comp: CompetitionRecord, player: PlayerRecord, slot):
    if slot is not None:
        return store.get_run_slot(player.player_id, slot.scenario_name)
    return _mirror_slot(store, comp, player) if comp is not None else None


def _expected_url_mismatch(player: PlayerRecord, slot, expected_url) -> bool:
    """Whether a stale reclaim caller must leave the current claim untouched."""
    if expected_url is None:
        return False
    target = slot if slot is not None else player
    return bool(target.claim_ticket or expected_url not in (
        target.claim_url or "",
        console_link(player.player_id, target.claim_url),
        console_link(player.player_id, target.claim_url,
                     slot.scenario_name if slot is not None else None)))


def _claim_open(comp, player, now=None) -> bool:
    # A paused competition accepts no new claims or re-claims: the seat is
    # frozen with the rest of the competition.
    if competition.paused(comp):
        return False
    if not competition.is_active_player(player, comp):
        return False
    deadline = competition.effective_run_end(comp, player)
    return deadline is None or (time.time() if now is None else now) < deadline


def _release_uid(base: str, uid: str) -> bool:
    if not base:
        return False
    try:
        workshop.release_vm(base, uid)
    except workshop.WorkshopError as exc:
        return getattr(exc, "status", None) in (404, 410)
    return True


def _resolve_release_ticket(base, secret, ticket):
    if not base:
        return False, None
    try:
        result = workshop.poll_ticket(base, ticket, secret=secret or None)
    except workshop.WorkshopError as exc:
        return getattr(exc, "status", None) in (404, 410), None
    if result.get("status") == "ready" and result.get("uid"):
        return True, result["uid"]
    return result.get("status") in ("error", "expired", "cancelled"), None


def drain_workshop_releases(store: Store, comp_id: str) -> tuple:
    base, secret = config()
    pending = False
    released = 0
    for ticket in store.queued_workshop_tickets(comp_id):
        done, uid = _resolve_release_ticket(base, secret, ticket)
        if done:
            with store.atomic():
                if uid:
                    store.queue_workshop_release(comp_id, uid)
                store.finish_workshop_ticket(ticket)
        else:
            pending = True
    for uid in store.queued_workshop_releases(comp_id):
        if _release_uid(base, uid):
            store.finish_workshop_release(uid)
            released += 1
        else:
            pending = True
    return released, pending


def release_seat_claims(store: Store, player: PlayerRecord, *,
                        bound_only=False, scenario_name=None, now=None) -> tuple:
    base, secret = config()
    released = 0
    pending = False
    with _player_lock(player.player_id):
        player = store.get_player(player.player_id)
        if player is None:
            return 0, False
        comp = store.get_competition(player.competition_id)
        slots = store.list_run_slots(player.player_id)
        items = [(s.scenario_name, s) for s in slots] if slots else [(None, player)]
        for name, item in items:
            if scenario_name is not None and name != scenario_name:
                continue
            if bound_only and not item.box_id:
                continue
            uid = item.claim_uid
            if bound_only and name is not None and (uid or item.claim_ticket):
                store.update_run_slot(item.slot_id, status="releasing")
            if item.claim_ticket and not uid:
                done, uid = _resolve_release_ticket(base, secret, item.claim_ticket)
                if not done:
                    pending = True
                    continue
                if uid:
                    _set_claim_state(store, comp, player, item if name is not None else None,
                                     claim_ticket=None, claim_uid=uid)
            if uid and not _release_uid(base, uid):
                pending = True
                continue
            if uid or item.claim_ticket:
                store.release_player_box(player.player_id, now, scenario_name=name)
                released += int(bool(uid))
    return released, pending


def _record_error(store: Store, player: PlayerRecord, message,
                  slot=None) -> None:
    text = (str(message) or "claim failed").strip()[:500]
    # Workshop errors can originate in decoded portal JSON.  SQLite and the
    # HTML/JSON response encoders use strict UTF-8, so turn lone surrogates
    # into replacement characters rather than dropping the response thread.
    text = text.encode("utf-8", "replace").decode("utf-8")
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
        uid = result.get("uid")
        if uid:
            store.queue_workshop_release(player.competition_id, uid)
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
    with portal_operation(comp.id) as allowed, _player_lock(player.player_id):
        if not allowed:
            return {"ok": False, "error": "the competition's VMs are being cleaned up"}
        return _start_locked(store, comp, player, back_url=back_url, slot=slot)


def _start_locked(store: Store, comp: CompetitionRecord, player: PlayerRecord,
                  *, back_url: str = "", slot=None) -> dict:
    player = store.get_player(player.player_id)
    comp = store.get_competition(comp.id)
    if competition.paused(comp):
        return {"ok": False, "error": "VM access is paused for this competition"}
    if not _claim_open(comp, player):
        return {"ok": False, "error": "player no longer active"}
    slot = _claim_slot(store, comp, player, slot)
    target = slot if slot is not None else player
    if target.box_released_at is not None:
        return {"ok": False, "error": "this slot has been released"}
    box_id, claim_url, claim_ticket = target.box_id, target.claim_url, target.claim_ticket
    if box_id:
        return {"ok": True, "bound": True}
    if claim_url:
        if claim_url_expired(target):
            # The portal's reservation clock can expire while the engine is
            # still looking at a stale row.  Reclaim through the same path as
            # an administrator retry so the old uid is released before a new
            # claim is made.
            return _reclaim_locked(store, comp, player, back_url=back_url,
                                   slot=slot, expected_url=claim_url)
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
    # A bound box must outlive the run it is bound to: tell the portal how
    # long this seat still has, so its own reclaim clock can't purge the VM
    # mid-run (see pools.claim_ttl_floor_s).
    needed_ttl_s = claim_ttl_floor_s(comp, player.ends_at)
    try:
        result = workshop.claim_vm(
            base, pool, code=player.join_code_plain or None,
            secret=secret or None, back_url=back_url, timeout=45.0,
            min_ttl_seconds=needed_ttl_s)
    except workshop.WorkshopError as exc:
        # A pool can disappear between the pin check and the claim ("Unknown
        # code."): clear the stale pin, provision fresh, retry once.
        if "unknown code" in str(exc).lower():
            name = slot.scenario_name if slot is not None else comp.scenario_name
            with _pool_lock(_pool_lock_key(store, comp, name)):
                current = store.get_competition(comp.id)
                if current and _pool_pin(store, current, name, is_multi(store, current))[0] == pool:
                    retire_pool(store, current, name)
            fresh = store.get_competition(comp.id)
            if fresh is None:
                return {"ok": False, "error": "the competition has ended"}
            pool, pool_err = ensure_pool(store, fresh, scenario)
            if not pool:
                message = pool_err or "no workshop pool is available"
                _record_error(store, player, message, slot=slot)
                return {"ok": False, "error": message}
            try:
                result = workshop.claim_vm(
                    base, pool, code=player.join_code_plain or None,
                    secret=secret or None, back_url=back_url, timeout=45.0,
                    min_ttl_seconds=needed_ttl_s)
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
                result = workshop.claim_vm(base, pool, timeout=30.0,
                                           min_ttl_seconds=needed_ttl_s)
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
    with portal_operation(player.competition_id) as allowed, _player_lock(player.player_id):
        return _poll_locked(store, player, now=now, force=force, slot=slot) if allowed else player


def _poll_locked(store: Store, player: PlayerRecord, *, now: Optional[float] = None,
                 force: bool = False, slot=None) -> PlayerRecord:
    now = time.time() if now is None else now
    fresh = store.get_player(player.player_id)
    if fresh is None or fresh.status == "removed":
        return fresh if fresh is not None else player
    player = fresh
    comp = store.get_competition(player.competition_id)
    if not _claim_open(comp, player, now):
        return player
    slot = _claim_slot(store, comp, player, slot)
    target = slot if slot is not None else player
    box_id, claim_url, claim_ticket = target.box_id, target.claim_url, target.claim_ticket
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
        if getattr(exc, "status", None) in (404, 410):
            # The portal no longer knows this ticket (for example after a
            # portal restart or VM retirement).  Leave the seat claimable so
            # the sweeper can mint a replacement instead of polling forever.
            _set_claim_state(store, comp, player, slot, claim_ticket=None)
        return store.get_player(player.player_id)
    status = result.get("status")
    if status == "ready" and (result.get("uid")
                              or result.get("open_url") or result.get("url")):
        if result.get("uid") and not (result.get("open_url") or result.get("url")):
            # Redeem responses may contain only the stable VM uid.  The portal
            # exposes that same uid at /r/<uid>; deriving it here avoids
            # stranding an otherwise ready ticket forever.
            result = dict(result)
            result["open_url"] = (f"{base.rstrip('/')}/r/"
                                  f"{quote(str(result['uid']), safe='')}")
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
            *, back_url: str = "", slot=None,
            expected_url: Optional[str] = None) -> dict:
    with portal_operation(player.competition_id) as allowed, _player_lock(player.player_id):
        if not allowed:
            return {"ok": False, "error": "the competition's VMs are being cleaned up"}
        return _reclaim_locked(store, comp, player, back_url=back_url, slot=slot,
                               expected_url=expected_url)


def _reclaim_locked(store: Store, comp: CompetitionRecord, player: PlayerRecord,
                    *, back_url: str = "", slot=None,
                    expected_url: Optional[str] = None) -> dict:
    fresh_p = store.get_player(player.player_id)
    if fresh_p is None or fresh_p.status == "removed":
        return {"ok": False, "error": "player no longer active"}
    player = fresh_p
    comp = store.get_competition(player.competition_id)
    if competition.paused(comp):
        return {"ok": False, "error": "VM access is paused for this competition"}
    if not _claim_open(comp, player):
        message = ("this competition is no longer live"
                   if comp is None or comp.status != "live" else "this seat is no longer active")
        return {"ok": False, "error": message}
    slot = _claim_slot(store, comp, player, slot)
    target = slot if slot is not None else player
    if target.box_id or target.box_released_at is not None:
        return {"ok": False, "error": "this slot already has a bound or released box"}
    # An automatic retry or another teammate may already have acted.
    if _expected_url_mismatch(player, slot, expected_url):
        return {"ok": True}
    base, _secret = config()
    if target.claim_uid:
        with store.atomic():
            current_player = store.get_player(player.player_id) or player
            current_slot = _claim_slot(store, comp, current_player, slot)
            if _expected_url_mismatch(current_player, current_slot, expected_url):
                return {"ok": True}
            current = current_slot
            if current is not None:
                if current.box_id or current.box_released_at is not None:
                    return {"ok": False, "error": "this slot already has a bound or released box"}
                slot = current
                store.update_run_slot(slot.slot_id, status="reclaiming")
        if not _release_uid(base, target.claim_uid):
            _record_error(store, player, "Could not release the current VM. Try again.", slot=slot)
            return {"ok": False, "error": "Could not release the current VM. Try again."}
    with store.atomic():
        # The caller's URL is a compare-and-swap guard, so check it again after
        # entering the write transaction.  A replacement may have arrived
        # between the pre-check and this clear (including when the old row had
        # no uid and skipped the first transaction).
        current_player = store.get_player(player.player_id) or player
        current_slot = _claim_slot(store, comp, current_player, slot)
        if _expected_url_mismatch(current_player, current_slot, expected_url):
            return {"ok": True}
        if target.claim_ticket:
            store.queue_workshop_ticket(comp.id, target.claim_ticket)
        if slot is not None and target.claim_uid:
            store.update_run_slot(slot.slot_id, status="invited")
        _set_claim_state(store, comp, player, slot,
                         claim_url=None, claim_uid=None, claim_ticket=None,
                         claim_expires_at=None, claim_error=None,
                         claim_attempts=0, claim_last_attempt_at=None,
                         claim_last_poll_at=None)
    fresh = store.get_player(player.player_id)
    fresh_slot = (store.get_run_slot(player.player_id, slot.scenario_name)
                  if slot is not None else None)
    return start(store, comp, fresh, back_url=back_url, slot=fresh_slot)


def claim_url_expired(record, now: Optional[float] = None) -> bool:
    """Whether a stored portal URL has passed its reservation deadline.

    Older rows have no deadline; keeping those URLs valid is important for
    existing competitions.  ``surrogatepass`` is deliberately not needed here:
    this helper only reads the numeric expiry and never encodes the URL.
    """
    get = record.get if isinstance(record, dict) else lambda key, default=None: getattr(record, key, default)
    if not get("claim_url"):
        return False
    expires_at = get("claim_expires_at")
    if expires_at is None:
        return False
    try:
        deadline = float(expires_at)
    except (TypeError, ValueError):
        return False
    current = time.time() if now is None else now
    return current >= deadline


def console_link(player_id: str, url: Optional[str], scenario_name=None) -> Optional[str]:
    if not url:
        return None
    # This revision also lets a stale reclaim form detect a replaced VM.
    # JSON form decoders can produce lone surrogates; hash UTF-8 bytes with
    # surrogatepass rather than letting the response handler fail to encode.
    params = {"claim": hashlib.sha256(
        url.encode("utf-8", "surrogatepass")).hexdigest()[:24]}
    if scenario_name is not None:
        params["scenario"] = scenario_name
    return f"/api/public/join/{player_id}/open?{urlencode(params, encoding='utf-8', errors='surrogatepass')}"


def describe(player: PlayerRecord) -> dict:
    """Claim status for API clients, without the join code."""
    return {
        "claim_url": player.claim_url,
        "claim_pending": bool(player.claim_ticket and not player.claim_url),
        "claim_error": player.claim_error,
        "claim_attempts": player.claim_attempts or 0,
        "code_expires_at": player.join_code_expires_at,
        "box_bound": bool(player.started_at is not None or player.box_id),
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
