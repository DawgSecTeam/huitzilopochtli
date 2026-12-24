"""`huitz join` — bind a ranked competition box to a player slot.

The box image carries a signed ranked manifest and no enrollment token; with
the player's one-time code this signs a /join request and starts the ranked
agent unit."""
import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

import agent.config
import agent.identity
import agent.manifest
import agent.snapshot
from common import canon
from common.crypto import signing
from common.version import AGENT_VERSION

#: A short, best-effort wait for the first engine-confirmed check-in after the
#: task starts. It stays small relative to the portal's guest-exec budget
#: (wvd server.py PREBIND_JOIN_TIMEOUT_S = 240 s in run_prebind_join): the
#: wait is only a courtesy notice, and a slow first collection must not turn
#: a good join into a reported failure. Even if the portal's window does
#: expire, recovery is safe now: the engine answers a re-join from an already
#: bound identity with the original success payload
#: (engine/competition.py handle_join), and console-open opens a bound box
#: even when the portal reports joined:False (engine/routes/public.py).
#: Recovery from a genuinely wedged loop is the agent's own first-check-in
#: deadline (agent/runtime.py), which exits so the task's 5-minute trigger
#: starts a clean one.
_FIRST_CHECKIN_WAIT_S = 25.0

class JoinError(Exception):
    pass

def _post_join(engine_url: str, body: dict, private_key: bytes,
               timeout: float = 15.0, attempts: int = 6,
               ca_cert_path=None) -> dict:
    canonical = canon.canonicalize(body)
    sig = signing.sign(private_key, canonical)
    req = urllib.request.Request(
        engine_url.rstrip("/") + "/join", data=canonical, method="POST",
        headers={
            "Content-Type": "application/json",
            # A User-Agent is mandatory behind Cloudflare's managed WAF: a
            # bare urllib request is answered 403 "error code: 1010".
            "User-Agent": f"huitzilopochtli-agent/{AGENT_VERSION}",
            "X-HUITZILOPOCHTLI-Sig": base64.b64encode(sig).decode("ascii"),
            "X-HUITZILOPOCHTLI-Box": body["box_id"],
        },
    )
    from agent.transport import (FatalTransportError, _SameOriginRedirectHandler,
                                 _origin_of, build_ssl_context)
    try:
        ctx = build_ssl_context(ca_cert_path)
    except FatalTransportError as exc:
        raise JoinError(str(exc)) from exc
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _SameOriginRedirectHandler(_origin_of(engine_url)),
    )
    last = None
    for attempt in range(attempts):
        try:
            with opener.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(raw)
                msg = parsed.get("error") or raw
            except ValueError:
                msg = raw or f"HTTP {exc.code}"
            # A join storm legitimately exhausts the engine's bounded Ed25519
            # verify gate: 429/503 "busy" are transient (retry); 403 is final.
            transient = exc.code in (429, 503) or "busy" in str(msg).lower()
            if transient and attempt + 1 < attempts:
                last = f"join rejected ({exc.code}): {msg}"
                time.sleep(min(1.5 * (attempt + 1), 8.0))
                continue
            raise JoinError(f"join rejected ({exc.code}): {msg}") from exc
        except urllib.error.URLError as exc:
            last = f"could not reach engine at {engine_url}: {exc}"
            if attempt + 1 < attempts:
                time.sleep(min(1.5 * (attempt + 1), 8.0))
                continue
            raise JoinError(last) from exc
    raise JoinError(last or "join failed")

def _schtasks(*args, timeout: int = 20):
    """Run one schtasks call; returns the CompletedProcess (never raises)."""
    try:
        return subprocess.run(["schtasks", *args], capture_output=True,
                              text=True, timeout=timeout)
    except Exception as exc:  # noqa: BLE001 — callers decide what is fatal
        return exc


def _checkin_landed(config) -> bool:
    """True once the ranked loop has published a report backed by a check-in.

    The loop writes an ``awaiting_engine`` placeholder before its first
    attempt, so the file's existence proves nothing; this flag is what
    separates "the box is waiting" from "the engine has answered".
    """
    try:
        snap = agent.snapshot.read(
            agent.snapshot.snapshot_path_for(config.report_path))
    except Exception:  # noqa: BLE001 — absent/invalid snapshot == no check-in
        return False
    return not snap.get("awaiting_engine")


def _wait_for_checkin(config, timeout: float) -> bool:
    started = time.monotonic()
    while True:
        if _checkin_landed(config):
            return True
        if time.monotonic() - started >= timeout:
            return False
        time.sleep(5.0)


def _start_agent_windows(config=None) -> None:
    """Enable and start the ranked task, then take one look for a check-in.

    ``schtasks /Run`` returns 0 while doing nothing when an instance is
    already running (the task registers with IgnoreNew, correctly -- ranked
    mode is a long-lived loop), so exit codes alone cannot tell a start from
    a no-op. End any stale instance first, then start and wait briefly for a
    real check-in. Nothing here may be slow: this runs inside the portal's
    guest-exec budget (wvd server.py PREBIND_JOIN_TIMEOUT_S = 240 s), and a
    join that reports failure for a box that actually bound used to send the
    player to retry with a spent code -- the engine now answers such
    re-joins idempotently, but this sequence still has to fit the window.
    """
    stale = _schtasks("/End", "/TN", "HuitzilopochtliAgent")
    if isinstance(stale, Exception):
        raise JoinError(f"could not start Windows agent task: {stale}")
    if stale.returncode == 0:
        # The task is not the process running this join (the portal or the
        # joiner launched us), so ending it is safe. Give Windows a moment to
        # reap it: the new instance must win the box's run lock.
        time.sleep(2.0)
    for args in (["/Change", "/TN", "HuitzilopochtliAgent", "/ENABLE"],
                 ["/Run", "/TN", "HuitzilopochtliAgent"]):
        proc = _schtasks(*args)
        if isinstance(proc, Exception):
            raise JoinError(f"could not start Windows agent task: {proc}") from proc
        if proc.returncode != 0:
            detail = (proc.stdout or proc.stderr or "").strip()[:300]
            raise JoinError(
                f"could not start Windows agent task ({proc.returncode}): {detail}")

    if config is None:
        return
    if not _wait_for_checkin(config, _FIRST_CHECKIN_WAIT_S):
        # Expected on a slow first collection (AD warm-up): the task is up and
        # the agent writes its own progress to agent.log. Not a failed join.
        print("note: the agent task is up; no check-in yet (first collection "
              "still running). Progress: "
              r"C:\ProgramData\huitzilopochtli\agent.log",
              file=sys.stderr)


def _start_agent(config=None) -> None:
    """Start the ranked agent after a successful join (systemd unit; Windows:
    enable+run the shipped scheduled task).

    A start that cannot even be attempted is a failed join: bound-but-never-
    checking-in is worse. On Windows a start that *was* attempted is verified
    against the report snapshot instead (see ``_start_agent_windows``)."""
    if os.name == "nt":
        _start_agent_windows(config)
    else:
        last = ""
        for unit in ("huitzilopochtli-agent.service",
                     "huitzilopochtli-agent"):
            try:
                proc = subprocess.run(
                    ["systemctl", "enable", "--now", unit],
                    capture_output=True, text=True, timeout=20)
                if proc.returncode == 0:
                    return
                last = (proc.stderr or proc.stdout or "").strip()[:300]
            except Exception as exc:
                last = str(exc)[:300]
        try:
            subprocess.run(
                ["rc-update", "add", "huitzilopochtli-agent", "default"],
                capture_output=True, text=True, timeout=20, check=False)
            proc = subprocess.run(
                ["rc-service", "huitzilopochtli-agent", "start"],
                capture_output=True, text=True, timeout=20)
            if proc.returncode == 0:
                return
            rc_err = (proc.stderr or proc.stdout or "").strip()[:300]
            if rc_err:
                last = last or rc_err
        except Exception as exc:
            if not last:
                last = str(exc)[:300]
        raise JoinError(f"could not start the agent service: {last}")

def _pending_identity_path(identity_path: str) -> str:
    return identity_path + ".pending"


def _mark_enrolled(identity_path: str) -> None:
    marker = identity_path + ".enrolled"
    tmp = marker + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("enrolled\n")
    os.replace(tmp, marker)


def _join_identity(config):
    """Return (identity, pending_path).

    A failed join must not leave an identity that the agent runtime mistakes
    for a completed enrollment. New identities are staged in ``.pending``;
    an identity created by an older join (or a retry of a response-lost join)
    is adopted instead of discarded.
    """
    if os.path.exists(config.identity_path):
        return agent.identity.load_or_create(config.identity_path), None
    pending = _pending_identity_path(config.identity_path)
    if os.path.exists(pending):
        return agent.identity.load_or_create(pending), pending
    identity = agent.identity.new_identity()
    agent.identity.save(pending, identity)
    return identity, pending


def join(config_path: str, code: str, start_service: bool = True) -> dict:
    code = (code or "").strip().upper()
    if not code:
        raise JoinError("a join code is required (get it from the competition page)")
    try:
        config = agent.config.load_config(config_path)
    except (OSError, ValueError, KeyError) as exc:
        raise JoinError(f"cannot load agent config {config_path!r}: {exc}") from exc
    if config.mode.value != "ranked":
        raise JoinError("this box is not a ranked competition box")
    try:
        manifest = agent.manifest.load_manifest(
            config.manifest_path, config.authoring_public_key_path,
            allow_unsigned=config.allow_unsigned_manifest)
    except (OSError, ValueError) as exc:
        raise JoinError(f"cannot load signed manifest: {exc}") from exc
    if not manifest.engine_url:
        raise JoinError("the manifest has no engine_url")
    identity, pending_path = _join_identity(config)
    body = {
        "join_code": code,
        "box_id": identity.box_id,
        "public_key": base64.b64encode(identity.public_key).decode("ascii"),
        "agent_version": AGENT_VERSION,
        "scenario_name": manifest.scenario_name,
        "scenario_version": manifest.scenario_version,
    }
    ca_cert = getattr(config, "ca_cert_path", None)
    join_kwargs = {"ca_cert_path": ca_cert} if ca_cert else {}
    result = _post_join(
        manifest.engine_url, body, identity.private_key,
        **join_kwargs,
    )
    identity.last_seq = 0
    agent.identity.save(config.identity_path, identity)
    try:
        _mark_enrolled(config.identity_path)
    except OSError as exc:
        raise JoinError(
            f"could not write enrollment marker "
            f"{config.identity_path + '.enrolled'!r}: {exc}") from exc
    for leftover in (pending_path, config.identity_path + ".needs-operator"):
        if leftover:
            try:
                os.remove(leftover)
            except OSError:
                pass
    if start_service:
        _start_agent(config)
    return result
