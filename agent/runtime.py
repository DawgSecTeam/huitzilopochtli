"""Honor and ranked agent runtime orchestration (stdlib-only)."""
import json
import math
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
import zlib
from urllib.parse import urlsplit, urlunsplit

import agent.adversary.executor
import agent.answers
import agent.collector
import agent.identity
import agent.notify
import agent.reporter
import agent.runlock
import agent.snapshot
import agent.transport
import common.evaluator
from common import rubric_codec
from common.schema import (
    Bundle,
    Category,
    CheckinResponse,
    CheckResult,
    Mode,
    Rubric,
    SCHEMA_VERSION,
    ScoreBreakdown,
    SlaStatus,
    validate_rubric,
)
from common.version import AGENT_VERSION

_BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"


def _checkin_sleep_s(interval: float) -> float:
    """Apply bounded jitter to production check-in intervals to avoid
    synchronized thundering herds when a field enrolls together.

    Intervals below 5 s (used by fast local test fixtures) are left exact.
    """
    if interval < 5:
        return float(interval)
    cap = min(interval * 0.15, 5.0)
    return float(interval) + random.uniform(0.0, cap)


class _WallClock:
    """Clock for honor mode (box wall time; untimed, diagnostic only)."""

    def now(self) -> float:
        return time.time()


_BOOT_ID_CACHE: str | None = None


def _read_boot_id() -> str:
    """Stable per-boot identifier for the check-in bundle.

    POSIX reads the kernel boot_id.  Windows has no /proc, and the old
    fallback generated a fresh uuid4 on EVERY call -- so each check-in looked
    like a new boot to the engine's reboot detection.  On Windows derive the
    id from GetTickCount64 (ms since boot): stable across check-ins and agent
    restarts within one boot, different after a reboot.  The value is cached
    per process either way."""
    global _BOOT_ID_CACHE
    if _BOOT_ID_CACHE:
        return _BOOT_ID_CACHE
    boot_id = ""
    try:
        with open(_BOOT_ID_PATH, "r", encoding="utf-8") as f:
            boot_id = f.read().strip()
    except OSError:
        pass
    if not boot_id and os.name == "nt":
        try:
            import ctypes
            ms = ctypes.windll.kernel32.GetTickCount64()
            # Boot epoch in whole seconds; rounding absorbs sub-second clock
            # corrections between calls within one boot.
            boot_id = f"win-{int(time.time() - ms / 1000.0)}"
        except Exception:
            boot_id = ""
    if not boot_id:
        boot_id = str(uuid.uuid4())
    _BOOT_ID_CACHE = boot_id
    return boot_id


def _primary_desktop_dir() -> str | None:
    """Best-effort Desktop dir of the first real interactive account
    (uid >= 1000, real login shell; Windows: the Public Desktop).
    None means callers fall back to the agent config dir."""
    if os.name == "nt":
        pub = os.path.join(os.environ.get("PUBLIC", r"C:\Users\Public"), "Desktop")
        return pub if os.path.isdir(pub) else None
    try:
        import pwd
    except ImportError:
        return None
    for entry in pwd.getpwall():
        if entry.pw_uid < 1000:
            continue
        shell = entry.pw_shell or ""
        if shell.endswith("/nologin") or shell.endswith("/false"):
            continue
        return os.path.join(entry.pw_dir, "Desktop")
    return None


def _grant_windows_write_acl(path: str) -> None:
    """Grant BUILTIN\\Users modify on the answers file (Windows only).

    os.chmod can't express NTFS ACLs: without this the SYSTEM-written file
    lands read-only for the desktop users who must edit it. Best-effort (§9.1).
    """
    try:
        subprocess.run(
            ["icacls", path, "/grant", "*S-1-5-32-545:M"],
            check=False, timeout=15,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _non_root_dir_owner(path: str):
    """(uid, gid) of path's directory when we run as root on POSIX and that
    directory belongs to another user; None otherwise (nothing to guard)."""
    if os.name == "nt" or os.geteuid() != 0:
        return None
    try:
        st = os.stat(os.path.dirname(os.path.abspath(path)))
    except OSError:
        return None
    if st.st_uid == 0:
        return None
    try:
        import pwd
        return st.st_uid, pwd.getpwuid(st.st_uid).pw_gid
    except (ImportError, KeyError):
        return st.st_uid, st.st_gid


def _write_forensics_template(path: str, questions: list) -> None:
    """Write the answers template for `questions` [(ordinal, text)] at `path`
    via tmp + rename, group/other-writable (the agent runs as root; teams type
    the answers; see _non_root_dir_owner). Format lives in agent/answers.py."""
    lines = agent.answers.render_template(questions)

    owner = _non_root_dir_owner(path)
    if owner is not None:
        agent.answers.write_as_owner(path, lines, owner[0], owner[1], 0o666)
        return

    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(lines)
    try:
        os.chmod(tmp, 0o666)
    except OSError:
        pass
    if os.name == "nt":
        _grant_windows_write_acl(tmp)
    os.replace(tmp, path)


def _honor_interval_s() -> int | None:
    """Report-countdown anchor for honor mode, per platform.

    POSIX: None (reporter default 70s = the systemd timer). Windows: 300s,
    the scheduled task's cadence — 70s isn't expressible there.
    """
    return 300 if os.name == "nt" else None


def prepare_forensics(manifest, config_dir: str) -> None:
    """Resolve answers-file paths and write missing templates (both modes).

    The sentinel "Forensics-Questions.txt" resolves to the primary desktop
    (fallback: config dir); explicit paths are honored as-is. Templates are
    written ONLY when the file is missing — after that it belongs to the team."""
    if not manifest.forensics:
        return

    default_dir = _primary_desktop_dir() or config_dir
    try:
        os.makedirs(default_dir, exist_ok=True)
    except OSError:
        default_dir = config_dir

    by_path = {}
    for spec in manifest.checks:
        if spec.type != "forensics_answer":
            continue
        path = spec.collect_params.get("path")
        if not isinstance(path, str) or not path:
            continue
        if path == "Forensics-Questions.txt":
            path = os.path.join(default_dir, path)
        elif not os.path.isabs(path):
            path = os.path.join(config_dir, path)
        spec.collect_params["path"] = path
        by_path.setdefault(path, []).append(spec)

    for path, specs in by_path.items():
        specs.sort(key=lambda s: s.collect_params.get("ordinal", 0))
        questions = [
            (s.collect_params.get("ordinal", 0), s.display_title) for s in specs
        ]
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
                    current = f.read(agent.answers.CONTENT_LIMIT + 1)
            except OSError:
                continue
            if not (len(current) <= agent.answers.CONTENT_LIMIT
                    and agent.answers.is_stale_blank_template(current, questions)):
                continue
        parent = os.path.dirname(path)
        if parent:
            try:
                os.makedirs(parent, exist_ok=True)
            except OSError:
                pass
        try:
            _write_forensics_template(path, questions)
        except OSError as e:
            print(
                f"WARNING: could not write forensics answers template "
                f"{path!r}: {e}",
                file=sys.stderr,
            )


def _theme_title(manifest) -> str:
    """Human-facing scenario title for notifications (theme override wins)."""
    theme = manifest.theme or {}
    return theme.get("title") or manifest.scenario_name


def _is_reparse_point(path: str) -> bool:
    """True when *path* is a symlink or Windows NTFS reparse point/junction."""
    try:
        if os.path.islink(path):
            return True
        st = os.lstat(path)
        return bool(getattr(st, "st_file_attributes", 0) & 0x400)
    except OSError:
        return False


def _sync_desktop_copies_windows(config) -> None:
    """Mirror report.html and report.json into %PUBLIC%\\Documents\\huitzilopochtli
    on Windows (the ranked loop never exits, so huitz-agent-task.ps1's post-run
    copy would otherwise never fire)."""
    public = os.environ.get("PUBLIC") or r"C:\Users\Public"
    mirror = os.path.join(public, "Documents", "huitzilopochtli")
    try:
        os.makedirs(mirror, exist_ok=True)
    except OSError:
        return
    if _is_reparse_point(mirror):
        return
    src_dir = os.path.dirname(os.path.abspath(config.report_path))
    for name in (os.path.basename(config.report_path), "report.json"):
        src = os.path.join(src_dir, name)
        if not os.path.isfile(src):
            continue
        dst = os.path.join(mirror, name)
        if os.path.exists(dst) and _is_reparse_point(dst):
            continue
        try:
            shutil.copyfile(src, dst)
        except OSError:
            pass


def _sync_desktop_copies(config) -> None:
    """Mirror report files to the user-readable Desktop/Documents copies."""
    if os.name == "nt":
        _sync_desktop_copies_windows(config)
        return
    script = os.path.join(
        os.path.dirname(os.path.abspath(config.report_path)), "sync-report.sh")
    if not os.path.isfile(script):
        return
    try:
        subprocess.run([script], timeout=15, check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        pass


def _load_rubric(config) -> Rubric:
    """Read + decode the on-box honor rubric (0600 obfuscated dotfile per
    common/rubric_codec.py; plain JSON still accepted for old installs)."""
    try:
        with open(config.rubric_path, "rb") as f:
            rubric_raw = f.read()
        if rubric_codec.looks_encoded(rubric_raw):
            rubric_dict = rubric_codec.decode_rubric(rubric_raw)
        else:
            rubric_dict = json.loads(rubric_raw.decode("utf-8"))
        errors = validate_rubric(rubric_dict)
        if errors:
            raise ValueError(
                "rubric failed validation: " + "; ".join(errors[:6]))
        return Rubric.from_dict(rubric_dict)
    except (OSError, ValueError, KeyError, TypeError, EOFError,
            zlib.error) as e:
        raise ValueError(
            f"honor-mode rubric at {config.rubric_path!r} is missing, "
            f"unreadable, or corrupt ({e}) -- the box cannot score without "
            f"it; restore the file or reinstall the agent"
        ) from e


def _write_text_atomic(path: str, text: str, mode: int = 0o644) -> None:
    """Write a file via a same-directory temp + rename (never a partial read)."""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".huitz-write-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def honor_grade(config, manifest, ctx) -> tuple:
    """One honor grade: collect -> evaluate -> report + snapshot.
    Returns (score, delta, snapshot-dict)."""
    lock = None
    report_path = getattr(config, "report_path", None)
    if report_path:
        lock = agent.runlock.RunLock(
            os.path.join(os.path.dirname(os.path.abspath(report_path)),
                         ".grade.lock"))
        if not lock.acquire():
            raise agent.runlock.AlreadyRunning(
                "another grade is already running on this box")
    try:
        rubric = _load_rubric(config)
        evidence = agent.collector.run_all(manifest.checks, ctx)

        score = common.evaluator.evaluate(evidence, rubric, _WallClock())
        state_path = agent.notify.state_path_for(config.report_path)
        delta = agent.notify.peek_delta(
            state_path, score.total, manifest.scenario_version)
        honor_interval_s = _honor_interval_s() or 70
        html = agent.reporter.render_report(
            score, Mode.HONOR, None, theme=manifest.theme, manifest=manifest,
            score_delta=delta,
            honor_interval_s=honor_interval_s,
            evidence=evidence,
        )
        _write_text_atomic(config.report_path, html)

        snap = agent.snapshot.build_snapshot(
            score, manifest, mode="honor", agent_version=AGENT_VERSION,
            delta=delta, computed_at=score.computed_at,
            honor_interval_s=honor_interval_s,
            evidence=evidence,
        )
        agent.snapshot.write(config.report_path, snap)
        agent.notify.record_score(
            state_path, score.total, manifest.scenario_version)

        if delta:
            agent.notify.announce(
                delta, score.total, title=_theme_title(manifest),
                enabled=config.notifications,
            )
        _sync_desktop_copies(config)
        return score, delta, snap
    finally:
        if lock is not None:
            lock.release()


def _run_honor(config, manifest, ctx) -> None:
    try:
        honor_grade(config, manifest, ctx)
    except agent.runlock.AlreadyRunning as e:
        print(f"WARNING: {e}; skipping this timed grade", file=sys.stderr)


def _enrolled_marker_path(identity_path: str) -> str:
    return identity_path + ".enrolled"


def _operator_marker_path(identity_path: str) -> str:
    return identity_path + ".needs-operator"


def _mark_operator_action(identity_path: str, reason: str) -> None:
    """Record that automatic retries cannot fix this box; exit cleanly so the
    service does not restart-loop. A successful re-join removes the marker."""
    marker = _operator_marker_path(identity_path)
    try:
        tmp = marker + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(str(reason)[:500] + "\n")
        os.replace(tmp, marker)
    except OSError as e:
        print(f"WARNING: could not record operator-action marker {marker!r}: {e}",
              file=sys.stderr)


def _mark_enrolled(identity_path: str) -> None:
    marker = _enrolled_marker_path(identity_path)
    if os.path.exists(marker):
        return
    tmp = marker + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("ok")
    os.replace(tmp, marker)


def _scrub_enrollment_token(config_path: str) -> None:
    """Remove the one-time enrollment secret after the first confirmed check-in.

    The enrolled marker makes later retries skip enrollment, so leaving the
    original token in agent_config.json would keep a consumed credential on the
    box image indefinitely. Preserve every other config key and the private mode.
    """
    if not config_path:
        return
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if data.get("enrollment_token") is None:
            return
        data["enrollment_token"] = None
        tmp = config_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, config_path)
    except (OSError, ValueError) as e:
        # A read-only config must not turn an otherwise successful check-in into
        # a fatal loop; the warning makes the remaining secret visible.
        print(f"WARNING: could not scrub consumed enrollment token: {e}",
              file=sys.stderr)


def _executed_directives_path(identity_path: str) -> str:
    return identity_path + ".directives"


def _load_executed_directives(identity_path: str) -> set:
    try:
        with open(_executed_directives_path(identity_path), "r",
                  encoding="utf-8") as f:
            ids = json.load(f)
    except FileNotFoundError:
        return set()
    except (OSError, ValueError) as e:
        raise RuntimeError(
            f"cannot read executed-directives file: {e}; refusing to run "
            f"directives until it is repaired or removed") from e
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        raise RuntimeError(
            "executed-directives file is not a JSON list of event-id strings; "
            "refusing to run directives until it is repaired or removed"
        )
    return set(ids)


def _save_executed_directives(identity_path: str, ids: set) -> None:
    path = _executed_directives_path(identity_path)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(sorted(ids), f)
    os.replace(tmp, path)


def _run_directives(response, identity_path: str, ctx) -> None:
    try:
        done = _load_executed_directives(identity_path)
    except RuntimeError as e:
        print(f"WARNING: {e}", file=sys.stderr)
        return
    pending = list(response.directives) + list(
        getattr(response, "issued_directives", None) or [])
    for directive in pending:
        if directive.event_id in done:
            continue
        try:
            agent.adversary.executor.execute(directive, ctx)
        except Exception as e:  # noqa: BLE001
            print(
                f"WARNING: directive {directive.event_id!r} "
                f"({directive.action!r}) failed: {e}",
                file=sys.stderr,
            )
        done.add(directive.event_id)
        try:
            _save_executed_directives(identity_path, done)
        except OSError as e:
            print(f"WARNING: could not record executed directive "
                  f"{directive.event_id!r}: {e}", file=sys.stderr)
            return


class _WaitingForJoin(Exception):
    """A ranked competition box has no marker and no token: it has not been
    joined by a player yet. Wait for the join, do not crash-loop."""


def _ensure_enrolled(config, manifest, identity) -> bool:
    marker = _enrolled_marker_path(config.identity_path)
    if os.path.exists(marker):
        return False

    if config.enrollment_token is None:
        raise _WaitingForJoin(
            "ranked box is not joined yet (no enrolled marker and no "
            "enrollment_token); waiting for `huitz join`"
        )

    try:
        ca_cert = getattr(config, "ca_cert_path", None)
        enroll_kwargs = {"ca_cert_path": ca_cert} if ca_cert else {}
        agent.identity.enroll(
            manifest.engine_url, config.enrollment_token, identity,
            AGENT_VERSION, manifest.scenario_name, manifest.scenario_version,
            **enroll_kwargs,
        )
    except agent.identity.EnrollmentTokenConsumed as e:
        print(
            f"WARNING: {e}; the enrolled-marker will only be written after a "
            f"confirmed check-in",
            file=sys.stderr,
        )
        return False
    return True


def _warn_if_plain_http(manifest, marker_path=None) -> None:
    """Warn once per box that a non-loopback engine_url is plain HTTP.

    The warning is still worth printing -- the transport is forgeable on-path
    -- but a long-lived ranked loop restarts often enough that repeating it
    every run buries the lines that matter. ``marker_path`` records that this
    box has already said its piece.
    """
    url = urlsplit(getattr(manifest, "engine_url", None) or "")
    if url.scheme != "http":
        return
    if url.hostname in ("127.0.0.1", "localhost", "::1"):
        return
    if marker_path:
        try:
            if os.path.exists(marker_path):
                return
        except OSError:
            pass
    # Never print the URL's userinfo: engine_url may embed credentials
    # (http://user:pass@host), and this warning goes to logs.
    try:
        port = url.port
    except ValueError:
        port = None
    netloc = url.hostname or ""
    if port is not None:
        netloc = f"{netloc}:{port}"
    safe_url = urlunsplit((url.scheme, netloc, url.path, url.query,
                           url.fragment))
    print(
        f"WARNING: engine_url {safe_url!r} uses plain HTTP over a "
        f"non-loopback network: check-ins, scores and adversary directives "
        f"are readable and forgeable on-path. Set up TLS on the engine and "
        f"https in the manifest for anything beyond an isolated lab.",
        file=sys.stderr,
    )
    if marker_path:
        try:
            with open(marker_path, "w", encoding="utf-8") as f:
                f.write("warned\n")
        except OSError:
            pass


def _cached_ranked_response(config, manifest):
    try:
        snap = agent.snapshot.read(agent.snapshot.snapshot_path_for(config.report_path))
    except Exception:
        return None
    if snap.get("mode") != "ranked" or snap.get("awaiting_engine"):
        return None
    if snap.get("scenario_name") != manifest.scenario_name:
        return None
    if snap.get("scenario_version") != manifest.scenario_version:
        return None
    try:
        results = [
            CheckResult(
                check_id=r["check_id"],
                category=Category(r["category"]),
                awarded_points=r["awarded_points"],
                passed=r["passed"],
                reason=r.get("reason", ""),
                title=r.get("title", ""),
            )
            for r in snap.get("results") or []
        ]
        sla = [
            SlaStatus(check_id=s["check_id"], state=s["state"],
                      accrued_points=s["accrued_points"],
                      history=list(s.get("history") or []))
            for s in snap.get("sla_status") or []
        ]
        score = ScoreBreakdown(
            scenario_name=snap["scenario_name"],
            scenario_version=snap["scenario_version"],
            total=snap["total"],
            results=results,
            sla_status=sla,
            computed_at=snap.get("computed_at") or 0.0,
        )
        next_s = snap.get("next_checkin_s") or config.checkin_interval_s or 60
        return CheckinResponse(
            server_time=snap.get("last_confirmed_at") or score.computed_at,
            score=score,
            directives=[],
            next_checkin_s=int(next_s),
            last_seq=0,
            issued_directives=[],
            run_ends_at=snap.get("run_ends_at"),
            rank=snap.get("rank"),
            rank_total=snap.get("rank_total"),
        )
    except (KeyError, TypeError, ValueError):
        return None


def _ranked_run_lock(config) -> agent.runlock.RunLock:
    """The one-per-box guard for the ranked check-in loop.

    Ranked mode is a long-lived loop, so ``schtasks /End`` + ``/Run`` (or a
    second systemd start) can leave two loops sharing one identity and one
    seq counter; the loser's check-ins come back as PermanentRejection. The
    winner holds the lock for the life of the process, the loser exits.
    """
    return agent.runlock.RunLock(config.identity_path + ".ranked.lock")


def _write_ranked_placeholder(config, manifest) -> None:
    """Publish the "waiting for the engine" report before the first check-in.

    The first collection plus check-in on a freshly bound box can take
    minutes (AD warm-up, one slow check). Everything else in the loop writes
    the report only after a check-in returns, so without this the player has
    neither report.html nor report.json and the box looks dead."""
    try:
        placeholder = ScoreBreakdown(
            scenario_name=manifest.scenario_name,
            scenario_version=manifest.scenario_version,
            total=0,
            results=[],
            sla_status=[],
            computed_at=time.time(),
        )
        html = agent.reporter.render_report(
            placeholder, Mode.RANKED, None, theme=manifest.theme, manifest=manifest
        )
        snap = agent.snapshot.build_snapshot(
            placeholder, manifest, mode="ranked",
            agent_version=AGENT_VERSION, delta=None,
            computed_at=placeholder.computed_at,
            awaiting_engine=True,
        )
        _write_text_atomic(config.report_path, html)
        agent.snapshot.write(config.report_path, snap)
        _sync_desktop_copies(config)
    except Exception as e:  # noqa: BLE001 — never block the loop on the report
        print(f"WARNING: failed to write the pre-check-in report: {e}",
              file=sys.stderr)


def run_ranked(config, manifest, ctx) -> None:
    """Enter the ranked check-in loop under the box's single-run lock."""
    lock = _ranked_run_lock(config)
    if not lock.acquire():
        print("another ranked check-in loop already holds this box; exiting",
              file=sys.stderr)
        return
    try:
        _ranked_loop(config, manifest, ctx)
    finally:
        lock.release()


# Exit after repeated failed initial check-ins so the service can restart the agent.
_FIRST_CHECKIN_DEADLINE_S = 900.0


def _ranked_loop(config, manifest, ctx) -> None:
    queue_path = config.identity_path + ".queue"
    last_response = _cached_ranked_response(config, manifest)

    _warn_if_plain_http(manifest, config.identity_path + ".warned-plain-http")
    _write_ranked_placeholder(config, manifest)
    first_checkin_deadline = time.monotonic() + _FIRST_CHECKIN_DEADLINE_S
    identity = agent.identity.load_or_create(config.identity_path)
    waiting_logged = False
    while True:
        try:
            _ensure_enrolled(config, manifest, identity)
            break
        except _WaitingForJoin as e:
            if not waiting_logged:
                print(f"WAITING: {e}", file=sys.stderr)
                waiting_logged = True
            time.sleep(max(config.checkin_interval_s or 0, 60))
        except (agent.identity.EnrollmentConflict,
                agent.identity.EnrollmentRejected,
                ValueError, FileNotFoundError) as e:
            print(f"FATAL: enrollment cannot succeed without operator action: {e}",
                  file=sys.stderr)
            _mark_operator_action(config.identity_path, str(e))
            raise SystemExit(0)
        except Exception as e:  # noqa: BLE001
            print(f"WARNING: enrollment failed, retrying later: {e}",
                  file=sys.stderr)
            time.sleep(max(config.checkin_interval_s or 0, 60))

    run_over = False
    run_finished = False
    finished_logged = False
    while True:
        started = time.monotonic()
        evidence = agent.collector.run_all(manifest.checks, ctx)
        collect_s = time.monotonic() - started
        if collect_s > 15:
            print(f"WARNING: collection took {collect_s:.1f}s for "
                  f"{len(manifest.checks)} checks", file=sys.stderr)
        bundle = Bundle(
            box_id=identity.box_id,
            seq=identity.last_seq + 1,
            boot_id=_read_boot_id(),
            agent_version=AGENT_VERSION,
            scenario_name=manifest.scenario_name,
            scenario_version=manifest.scenario_version,
            evidence=evidence,
            created_wall_claim=time.time(),
            schema_version=SCHEMA_VERSION,
        )

        identity.last_seq = bundle.seq
        agent.identity.save(config.identity_path, identity)

        ca_cert = getattr(config, "ca_cert_path", None)
        client_kwargs = {"ca_cert_path": ca_cert} if ca_cert else {}
        client = agent.transport.TransportClient(
            manifest.engine_url, identity, queue_path=queue_path,
            **client_kwargs,
        )
        try:
            response = client.checkin(bundle)
        except agent.transport.FatalTransportError as e:
            print(f"FATAL: {e}; fix the engine certificate before retrying",
                  file=sys.stderr)
            _mark_operator_action(config.identity_path, str(e))
            raise SystemExit(0)
        except agent.transport.PermanentRejection as e:
            print(f"WARNING: {e}", file=sys.stderr)
            if e.last_seq is not None:
                identity.last_seq = e.last_seq
                agent.identity.save(config.identity_path, identity)
            response = None

        if response is not None:
            last_response = response
            first_checkin_deadline = None
            _mark_enrolled(config.identity_path)
            _scrub_enrollment_token(getattr(config, "config_path", None))
            _run_directives(response, config.identity_path, ctx)
            if getattr(response, "disqualified", False):
                print("DISQUALIFIED: you may keep working until your clock "
                      "ends, but your score is excluded from the "
                      "leaderboard.", file=sys.stderr)
            status = getattr(response, "run_status", "running")
            if status == "ended":
                print(
                    f"run {status}: {response.player_name or 'player'}"
                    f" — final score {response.score.total}", file=sys.stderr)
                run_over = True
                run_finished = False
            elif status == "finished":
                if not finished_logged:
                    print(
                        f"run {status}: {response.player_name or 'player'}"
                        f" — final score {response.score.total}", file=sys.stderr)
                    finished_logged = True
                run_finished = True
            else:
                run_finished = False
                finished_logged = False

        delta = None
        try:
            if last_response is not None:
                state_path = agent.notify.state_path_for(config.report_path)
                delta = agent.notify.peek_delta(
                    state_path, last_response.score.total,
                    manifest.scenario_version,
                )
                html = agent.reporter.render_report(
                    last_response.score, Mode.RANKED, last_response.server_time,
                    theme=manifest.theme, manifest=manifest,
                    next_checkin_s=last_response.next_checkin_s,
                    score_delta=delta,
                    rank=getattr(last_response, "rank", None),
                    rank_total=getattr(last_response, "rank_total", None),
                    run_ends_at=getattr(last_response, "run_ends_at", None),
                    disqualified=getattr(last_response, "disqualified", False),
                    evidence=evidence,
                )
                snap = agent.snapshot.build_snapshot(
                    last_response.score, manifest, mode="ranked",
                    agent_version=AGENT_VERSION, delta=delta,
                    computed_at=last_response.score.computed_at,
                    server_time=last_response.server_time,
                    next_checkin_s=last_response.next_checkin_s,
                    rank=getattr(last_response, "rank", None),
                    rank_total=getattr(last_response, "rank_total", None),
                    run_ends_at=getattr(last_response, "run_ends_at", None),
                    evidence=evidence,
                )
            else:
                placeholder = ScoreBreakdown(
                    scenario_name=manifest.scenario_name,
                    scenario_version=manifest.scenario_version,
                    total=0,
                    results=[],
                    sla_status=[],
                    computed_at=time.time(),
                )
                html = agent.reporter.render_report(
                    placeholder, Mode.RANKED, None, theme=manifest.theme, manifest=manifest
                )
                snap = agent.snapshot.build_snapshot(
                    placeholder, manifest, mode="ranked",
                    agent_version=AGENT_VERSION, delta=None,
                    computed_at=placeholder.computed_at,
                    awaiting_engine=True,
                )
            _write_text_atomic(config.report_path, html)
            agent.snapshot.write(config.report_path, snap)
            if last_response is not None:
                agent.notify.record_score(
                    agent.notify.state_path_for(config.report_path),
                    last_response.score.total, manifest.scenario_version)
            _sync_desktop_copies(config)
        except Exception as e:  # noqa: BLE001
            print(f"WARNING: failed to render/write report: {e}", file=sys.stderr)

        if delta:
            agent.notify.announce(
                delta, last_response.score.total, title=_theme_title(manifest),
                enabled=config.notifications,
            )

        if run_over:
            break

        if first_checkin_deadline is not None and \
                time.monotonic() > first_checkin_deadline:
            print(
                f"FATAL: no check-in has been confirmed in "
                f"{_FIRST_CHECKIN_DEADLINE_S:.0f}s; exiting so the platform "
                f"starts a clean run (see agent.log for collection timings)",
                file=sys.stderr,
            )
            raise SystemExit(1)

        interval = config.checkin_interval_s
        if last_response is not None:
            nxt = last_response.next_checkin_s
            if (isinstance(nxt, (int, float)) and not isinstance(nxt, bool)
                    and math.isfinite(nxt) and nxt > 0):
                # json.loads accepts Infinity/NaN literals; a non-finite
                # engine value must never reach time.sleep().
                interval = nxt
        if run_finished:
            interval = max(interval, 60)
        # The interval is the engine's collect-to-collect cadence, not a
        # post-work sleep: collection + check-in + rendering already consumed
        # part of it (a 25 s collection on top of a 60 s interval made the
        # effective period ~85-90 s and left little margin before the
        # engine's stale threshold).  Sleep only what remains.
        remaining = interval - (time.monotonic() - started)
        if remaining > 0:
            time.sleep(_checkin_sleep_s(remaining))
        else:
            # Work already exceeded the interval; yield briefly rather than
            # busy-looping the engine.
            time.sleep(1.0)
