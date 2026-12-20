"""Push-only transport client with queue-and-forward. Ranked mode only.
See architecture.md §9.5.
"""
import base64
import dataclasses
import json
import os
import socket
import sys
import ssl
import urllib.error
import urllib.parse
import urllib.request

from typing import TYPE_CHECKING

from common.canon import canonicalize
from common.crypto import signing
from common.version import AGENT_VERSION
from common.schema import (
    Bundle,
    Category,
    CheckinResponse,
    CollectorStatus,
    CheckResult,
    Directive,
    SLA_HISTORY_MAX,
    ScoreBreakdown,
    SlaStatus,
)

if TYPE_CHECKING:
    from agent.identity import Identity

# Allow time for engine verification before retrying the queued check-in.
_TIMEOUT_S = 30

# Engine request bodies are capped at 1 MiB. Leave headroom for the canonical
# rather than sending a bundle the engine will permanently reject.
MAX_BUNDLE_BYTES = 900_000
_MAX_QUEUE_BUNDLES = 500
_MAX_QUEUE_BYTES = 64 * 1024 * 1024
_MAX_QUEUED_ATTEMPTS = 3


def _parse_checkin_response(data: dict) -> CheckinResponse:
    """Reconstruct a CheckinResponse (with nested dataclasses) from the raw
    JSON-decoded dict returned by the engine (§14.2)."""
    if not isinstance(data, dict):
        # A 200 body that is valid JSON but not an object (array, string,
        # number) must fail parsing cleanly: data.get() would raise
        # AttributeError, which _send_canonical does not translate into
        # _ResponseParseFailure and would crash the ranked loop.
        raise ValueError(
            "checkin response is not a JSON object "
            f"(got {type(data).__name__})"
        )
    score_data = data.get("score")
    if not isinstance(score_data, dict):
        # A missing/non-object score must not silently become a synthetic
        # zero ScoreBreakdown: the player would see a fabricated 0-point
        # report as if the engine had scored it. Fail parsing instead.
        raise ValueError(
            "checkin response is missing the object 'score' "
            f"(got {type(score_data).__name__})"
        )

    def _require_bool(value, field: str) -> bool:
        """Engine JSON booleans must be real booleans: bool("false") is
        True, so a string "false" must never be coerced into a truthy
        passed/disqualified flag."""
        if not isinstance(value, bool):
            raise ValueError(
                f"checkin response field {field} must be a JSON boolean "
                f"(got {type(value).__name__})"
            )
        return value

    results = [
        CheckResult(
            check_id=r["check_id"],
            category=Category(r["category"]),
            awarded_points=r["awarded_points"],
            passed=_require_bool(r["passed"], "score.results[].passed"),
            reason=r["reason"],
            title=r.get("title", ""),
        )
        for r in score_data.get("results", [])
    ]

    def _state_history(value) -> list:
        """Normalize the engine's SLA tick ring; tolerate pre-history engines."""
        if not isinstance(value, list):
            return []
        states = [str(item).upper() for item in value]
        return [s for s in states if s in ("UP", "DOWN")][-SLA_HISTORY_MAX:]

    def _optional_int(value):
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    sla_status = [
        SlaStatus(
            check_id=s["check_id"],
            state=s["state"],
            accrued_points=s["accrued_points"],
            history=_state_history(s.get("history")),
        )
        for s in score_data.get("sla_status", [])
    ]

    score = ScoreBreakdown(
        scenario_name=score_data.get("scenario_name"),
        scenario_version=score_data.get("scenario_version"),
        total=score_data.get("total", 0) or 0,
        results=results,
        sla_status=sla_status,
        computed_at=score_data.get("computed_at"),
        forensics_points=_optional_int(score_data.get("forensics_points")),
    )

    def _directives(key):
        return [
            Directive(
                event_id=d["event_id"],
                action=d["action"],
                params=d.get("params", {}),
            )
            for d in data.get(key) or []
        ]

    directives = _directives("directives")
    issued_directives = _directives("issued_directives")

    disqualified = _require_bool(data.get("disqualified", False),
                                 "disqualified")

    return CheckinResponse(
        server_time=data["server_time"],
        score=score,
        directives=directives,
        next_checkin_s=data["next_checkin_s"],
        last_seq=data["last_seq"],
        issued_directives=issued_directives,
        run_status=data.get("run_status", "running"),
        run_ends_at=data.get("run_ends_at"),
        player_name=data.get("player_name"),
        competition_name=data.get("competition_name"),
        rank=_optional_int(data.get("rank")),
        rank_total=_optional_int(data.get("rank_total")),
        disqualified=disqualified,
    )


def _cap_queue(lines: list) -> list:
    """Apply the queue caps, keeping the newest entries.

    The entry cap bounds the count; the byte cap bounds the total size so
    a queue of oversized bundles cannot grow without limit on disk."""
    if len(lines) > _MAX_QUEUE_BUNDLES:
        lines = lines[-_MAX_QUEUE_BUNDLES:]
    total = sum(len(line) + 1 for line in lines)
    while lines and total > _MAX_QUEUE_BYTES:
        total -= len(lines[0]) + 1
        lines = lines[1:]
    return lines


def _is_retryable_status(status: int) -> bool:
    """5xx/429 are transient and retryable; 4xx are permanent rejections."""
    return status >= 500 or status == 429


class FatalTransportError(Exception):
    """A configuration error (bad TLS certificate) that retrying cannot fix."""


def build_ssl_context(ca_cert_path=None) -> ssl.SSLContext:
    """Build the TLS context for outbound engine requests.

    Uses ``ca_cert_path`` when configured, else ``$HUITZILOPOCHTLI_CA_CERT``,
    else the system trust store. Raises ``FatalTransportError`` if a custom CA
    bundle cannot be loaded.
    """
    path = ca_cert_path or os.environ.get("HUITZILOPOCHTLI_CA_CERT", "").strip() or None
    if not path:
        return ssl.create_default_context()
    try:
        return ssl.create_default_context(cafile=path)
    except (OSError, ssl.SSLError) as e:
        raise FatalTransportError(
            f"failed to load engine CA bundle {path!r}: {e}"
        ) from e


class _NetworkFailure(Exception):
    """Internal marker: a send attempt failed for transient/network reasons."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


class _ResponseParseFailure(Exception):
    """Engine returned 200 but body didn't parse; retry rather than drop."""


def _origin_of(url: str) -> tuple:
    """(scheme, host, port) for redirect comparison, default ports normalized."""
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        port = {"http": 80, "https": 443}.get(scheme)
    return (scheme, (parts.hostname or "").lower(), port)


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only within the engine's own origin.

    urllib's default redirect handler copies the request headers — including
    X-HUITZILOPOCHTLI-Sig and X-HUITZILOPOCHTLI-Box — onto the redirected
    request, so a cross-origin 302 would forward the signed check-in headers
    to a third party. Returning None makes the opener raise HTTPError for
    the 3xx instead of following it."""

    def __init__(self, origin: tuple):
        self._origin = origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if _origin_of(newurl) != self._origin:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class PermanentRejection(Exception):
    """The engine permanently rejected a bundle (non-retryable 4xx; §14.2:
    bad signature / replay / version mismatch are logic bugs, not transient
    failures). The bundle was NOT accepted; callers must not advance seq on
    their own. For replay rejections the engine's authoritative last_seq is
    attached so the caller can resync a desynced local counter."""

    def __init__(self, message: str, status: int = 0, last_seq=None):
        super().__init__(message)
        self.status = status
        self.last_seq = last_seq


class TransportClient:
    def __init__(self, engine_url: str, identity: "Identity",
                 queue_path: str, ca_cert_path=None):
        """queue_path is an append-only local file used to persist signed
        bundles that failed to send, preserving seq/evidence, for retry on
        the next cycle (§9.5)."""
        self.engine_url = engine_url.rstrip("/")
        self.identity = identity
        self.queue_path = queue_path
        self.ca_cert_path = ca_cert_path
        self._fail_path = queue_path + ".fail"
        self._dead_path = queue_path + ".dead"


    def _read_queue_raw(self) -> list:
        """All queue lines as stored on disk (no capping)."""
        if not os.path.exists(self.queue_path):
            return []
        with open(self.queue_path, "r", encoding="utf-8", errors="replace") as f:
            return [line for line in (l.rstrip("\n") for l in f) if line]

    def _read_queue(self) -> list:
        """Queue lines with the entry and byte caps enforced (newest kept)."""
        lines = self._read_queue_raw()
        capped = _cap_queue(lines)
        if capped != lines:
            print(
                f"WARNING: transport queue {self.queue_path!r} exceeded the "
                f"{_MAX_QUEUE_BUNDLES}-entry / {_MAX_QUEUE_BYTES}-byte cap; "
                f"keeping the newest {len(capped)} bundles",
                file=sys.stderr,
            )
        return capped

    def _write_queue(self, lines: list) -> None:
        # Atomic write via temp file + rename, mode 0600 (bundles carry evidence).
        tmp_path = self.queue_path + ".tmp"
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                for line in lines:
                    f.write(line)
                    f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, self.queue_path)
        except BaseException:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
            raise

    def _append_queue(self, canonical_line: str) -> None:
        fd = os.open(self.queue_path,
                     os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(canonical_line)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        raw = self._read_queue_raw()
        capped = _cap_queue(raw)
        if capped != raw:
            print(
                f"WARNING: transport queue {self.queue_path!r} exceeded the "
                f"{_MAX_QUEUE_BUNDLES}-entry / {_MAX_QUEUE_BYTES}-byte cap; "
                f"keeping the newest {len(capped)} bundles",
                file=sys.stderr,
            )
            self._write_queue(capped)

    @staticmethod
    def _line_seq(line: str):
        try:
            value = json.loads(line)
            seq = value.get("seq")
            return seq if isinstance(seq, int) and not isinstance(seq, bool) else None
        except (ValueError, AttributeError):
            return None

    def _read_failures(self) -> dict:
        try:
            with open(self._fail_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict):
            return {}
        return {str(k): int(v) for k, v in data.items()
                if isinstance(v, int) and not isinstance(v, bool) and v >= 0}

    def _write_failures(self, failures: dict) -> None:
        if not failures:
            try:
                os.remove(self._fail_path)
            except OSError:
                pass
            return
        tmp = self._fail_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(failures, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self._fail_path)

    def _bump_failure(self, line: str) -> int:
        seq = self._line_seq(line)
        if seq is None:
            return _MAX_QUEUED_ATTEMPTS  # malformed queue entry: drop it
        failures = self._read_failures()
        key = str(seq)
        count = failures.get(key, 0) + 1
        failures[key] = count
        self._write_failures(failures)
        return count

    def _clear_failure(self, line: str) -> None:
        seq = self._line_seq(line)
        if seq is None:
            return
        failures = self._read_failures()
        if failures.pop(str(seq), None) is not None:
            self._write_failures(failures)

    def _dead_letter(self, line: str, reason: str) -> None:
        """Append a permanently-rejected bundle to a local dead-letter file."""
        try:
            fd = os.open(self._dead_path,
                         os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps({"reason": reason, "payload": line}) + "\n")
                f.flush()
                os.fsync(f.fileno())
        except OSError as exc:
            print(f"WARNING: could not write dead-letter file: {exc}",
                  file=sys.stderr)

    @staticmethod
    def _shrink_bundle(bundle: Bundle) -> bool:
        """Shrink evidence until the canonical bundle fits the engine cap.

        Truncation is always visible in the reason; dropped raw data becomes
        ERROR evidence — fails closed instead of silently scoring garbage."""
        def _truncate_strings(value, limit: int):
            if isinstance(value, str):
                return value if len(value) <= limit else value[:limit]
            if isinstance(value, dict):
                return {k: _truncate_strings(v, limit) for k, v in value.items()}
            if isinstance(value, list):
                return [_truncate_strings(v, limit) for v in value]
            return value

        changed = False
        if len(canonicalize(dataclasses.asdict(bundle))) <= MAX_BUNDLE_BYTES:
            return False
        for ev in bundle.evidence:
            ev.reason = str(ev.reason)[:500]
            ev.raw = _truncate_strings(ev.raw, 2000)
            changed = True
        if len(canonicalize(dataclasses.asdict(bundle))) <= MAX_BUNDLE_BYTES:
            return changed

        def _raw_size(ev):
            return len(canonicalize(ev.raw))

        for ev in sorted(bundle.evidence, key=_raw_size, reverse=True):
            ev.raw = {}
            ev.status = CollectorStatus.ERROR
            ev.reason = "evidence dropped: bundle exceeded the transport size cap"
            if len(canonicalize(dataclasses.asdict(bundle))) <= MAX_BUNDLE_BYTES:
                break
        return True


    def _send_canonical(self, canonical_bytes: bytes) -> CheckinResponse:
        """POST canonicalized bytes; raises _NetworkFailure on transient errors,
        PermanentRejection on a non-retryable 4xx."""
        sig = signing.sign(self.identity.private_key, canonical_bytes)
        headers = {
            "Content-Type": "application/json",
            # Cloudflare's managed WAF rejects an empty/urllib default UA.
            "User-Agent": f"huitzilopochtli-agent/{AGENT_VERSION}",
            "X-HUITZILOPOCHTLI-Sig": base64.b64encode(sig).decode("ascii"),
            "X-HUITZILOPOCHTLI-Box": self.identity.box_id,
        }
        req = urllib.request.Request(
            f"{self.engine_url}/checkin",
            data=canonical_bytes,
            headers=headers,
            method="POST",
        )
        ctx = build_ssl_context(self.ca_cert_path)
        # Own opener (not the urlopen default): the redirect handler must
        # refuse cross-origin redirects so the signed headers are never
        # forwarded off-origin, and the TLS context rides on the handler.
        opener = urllib.request.build_opener(
            _SameOriginRedirectHandler(_origin_of(self.engine_url)),
            urllib.request.HTTPSHandler(context=ctx),
        )
        try:
            with opener.open(req, timeout=_TIMEOUT_S) as resp:
                status = resp.status
                resp_body = resp.read()
        except urllib.error.HTTPError as e:
            if _is_retryable_status(e.code):
                raise _NetworkFailure(
                    f"checkin failed: transient HTTP {e.code}: {e.read()!r}",
                    status=e.code,
                ) from e
            raise self._permanent_rejection(e.code, e.read()) from e
        except urllib.error.URLError as e:
            if isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
                raise FatalTransportError(
                    f"engine TLS certificate verification failed: {e.reason}"
                ) from e
            raise _NetworkFailure(str(e)) from e
        except (
            ConnectionError,
            ConnectionRefusedError,
            TimeoutError,
            socket.timeout,
            socket.gaierror,
            ssl.SSLError,
            OSError,
        ) as e:
            raise _NetworkFailure(str(e)) from e

        if status != 200:
            if _is_retryable_status(status):
                raise _NetworkFailure(
                    f"checkin failed: transient HTTP {status}: {resp_body!r}",
                    status=status,
                )
            raise self._permanent_rejection(status, resp_body)

        try:
            data = json.loads(resp_body.decode("utf-8"))
            return _parse_checkin_response(data)
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as e:
            raise _ResponseParseFailure(str(e)) from e

    @staticmethod
    def _permanent_rejection(status: int, body: bytes) -> PermanentRejection:
        """Build a PermanentRejection, extracting the engine's authoritative
        last_seq from a replay-style error body when present."""
        last_seq = None
        try:
            data = json.loads(body.decode("utf-8"))
            if isinstance(data, dict) and isinstance(data.get("last_seq"), int):
                last_seq = data["last_seq"]
        except (json.JSONDecodeError, UnicodeDecodeError):
            pass
        return PermanentRejection(
            f"checkin failed: permanent HTTP {status}: {body!r}",
            status=status,
            last_seq=last_seq,
        )

    @staticmethod
    def _with_directives(response, extra: list):
        """Prepend `extra` directives to response.directives; duplicates are
        fine (the caller dedups). None stays None — the engine re-sends via
        issued_directives next check-in, so none is dropped."""
        if response is not None and extra:
            seen = {d.event_id for d in response.directives}
            response.directives = (
                [d for d in extra if d.event_id not in seen] + response.directives
            )
        return response


    def checkin(self, bundle: Bundle) -> CheckinResponse:
        """Sign bundle's canonical form, POST to <engine_url>/checkin over TLS.

        Queue-and-forward (§9.5): flush queued bundles in seq order first. On
        network failure: queue `bundle`, return None. If the engine accepted a
        bundle but its response was unusable: do NOT queue (a replay would 409
        forever). A queued bundle that is permanently rejected is dropped and
        the flush continues; PermanentRejection is raised only for the current
        `bundle`."""
        self._shrink_bundle(bundle)
        queued = self._read_queue()
        remaining = list(queued)
        last_response = None
        flushed_directives = []

        while remaining:
            line = remaining[0]
            try:
                last_response = self._send_canonical(line.encode("utf-8"))
                flushed_directives.extend(last_response.directives)
                self._clear_failure(line)
            except _NetworkFailure as exc:
                # A deterministic 5xx on a queued bundle must not block newer
                # evidence: retry a few times, then dead-letter. 503 is the
                # engine's explicit "busy, retry" signal — never consume an
                # attempt on it.
                if exc.status >= 500 and exc.status != 503:
                    if self._bump_failure(line) >= _MAX_QUEUED_ATTEMPTS:
                        print(
                            f"WARNING: dead-lettering queued bundle after "
                            f"{_MAX_QUEUED_ATTEMPTS} server errors: {exc}",
                            file=sys.stderr,
                        )
                        self._dead_letter(line, str(exc))
                        self._clear_failure(line)
                        remaining.pop(0)
                        continue
                new_canonical = canonicalize(dataclasses.asdict(bundle))
                self._write_queue(remaining)
                self._append_queue(new_canonical.decode("utf-8"))
                return self._with_directives(last_response, flushed_directives)
            except _ResponseParseFailure as e:
                # Engine accepted it (200); retrying would only earn a 409 replay.
                print(
                    f"WARNING: dropping queued bundle the engine accepted but "
                    f"whose response didn't parse: {e}",
                    file=sys.stderr,
                )
                self._clear_failure(line)
            except PermanentRejection as e:
                # This bundle is dead, later entries and the current bundle
                # are not: drop it and keep flushing — raising here would lose
                # current evidence whose seq was already persisted.
                print(
                    f"WARNING: dropping queued bundle the engine permanently "
                    f"rejected: {e}",
                    file=sys.stderr,
                )
                self._clear_failure(line)
            remaining.pop(0)

        if remaining != queued:
            self._write_queue(remaining)

        canonical_bytes = canonicalize(dataclasses.asdict(bundle))
        try:
            return self._with_directives(
                self._send_canonical(canonical_bytes), flushed_directives)
        except _NetworkFailure:
            self._append_queue(canonical_bytes.decode("utf-8"))
            return self._with_directives(last_response, flushed_directives)
        except _ResponseParseFailure as e:
            # body didn't parse. Do NOT queue it: the next cycle would replay
            # an accepted bundle and be permanently 409-rejected.
            print(
                f"WARNING: engine accepted bundle seq={bundle.seq} but its "
                f"response didn't parse (not queued): {e}",
                file=sys.stderr,
            )
            return None
        except PermanentRejection:
            raise
