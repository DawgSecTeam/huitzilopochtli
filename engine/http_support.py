"""HTTP server, request draining, and response formatting helpers."""
import contextlib
import dataclasses
import datetime
import json
import math
import os
import re
import ssl
import sys
import threading
import time
from enum import Enum
from http.server import ThreadingHTTPServer
from typing import Optional
from urllib.parse import urlsplit

from engine.metrics import DEFAULT_METRICS

# Leave time for systemd shutdown within TimeoutStopSec=20.
DEFAULT_DRAIN_TIMEOUT_S = 5.0

#: How often the drain re-checks whether the engine has gone quiet.
_DRAIN_POLL_S = 0.05

# The shipped engine unit uses TimeoutStopSec=20.  Keep three seconds for the
# accept-loop poll and process teardown so an operator override cannot make
# systemd kill the engine before its drain has had the requested budget.
_ENGINE_TIMEOUT_STOP_S = 20.0
_DRAIN_RESERVE_S = 3.0
_MAX_DRAIN_TIMEOUT_S = _ENGINE_TIMEOUT_STOP_S - _DRAIN_RESERVE_S


def drain_timeout_s() -> float:
    try:
        value = float(os.environ.get(
            "HUITZILOPOCHTLI_DRAIN_TIMEOUT_S", DEFAULT_DRAIN_TIMEOUT_S))
    except (TypeError, ValueError, OverflowError):
        # Invalid text retains the historical default fallback.
        return DEFAULT_DRAIN_TIMEOUT_S
    if not math.isfinite(value):
        # max(0.0, nan) and max(0.0, -inf) would otherwise hide both values
        # before this check.  Non-finite overrides never become an unsignaled
        # zero or a cap: use the documented default and make the choice visible.
        print(
            "WARNING: HUITZILOPOCHTLI_DRAIN_TIMEOUT_S is not finite; "
            f"using default {DEFAULT_DRAIN_TIMEOUT_S:g}s",
            file=sys.stderr,
        )
        return DEFAULT_DRAIN_TIMEOUT_S
    value = max(0.0, value)
    if value > _MAX_DRAIN_TIMEOUT_S:
        # Cap rather than silently letting systemd truncate a longer drain.
        value = _MAX_DRAIN_TIMEOUT_S
        print(
            "WARNING: HUITZILOPOCHTLI_DRAIN_TIMEOUT_S exceeds the "
            f"TimeoutStopSec={_ENGINE_TIMEOUT_STOP_S:g}s budget; using "
            f"{_MAX_DRAIN_TIMEOUT_S:g}s so DRAIN+{_DRAIN_RESERVE_S:g}s "
            "fits within TimeoutStopSec",
            file=sys.stderr,
        )
    return value


def _jsonable(obj):
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {k: _jsonable(v) for k, v in dataclasses.asdict(obj).items()}
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    return obj


_FORMULA_PREFIXES = ("=", "+", "-", "@", "|")
_SAFE_HOST_RE = re.compile(
    r"^[A-Za-z0-9._-]+(?::\d{1,5})?$|^\[[0-9a-fA-F:]+\](?::\d{1,5})?$"
)


def _csv_cell(value) -> str:
    """Neutralise a spreadsheet formula in an exported cell: a player-typed
    display name starting =,+,-,@,| (or tab/newline/leading-whitespace variants)
    would execute when the file is opened (CSV injection)."""
    text = "" if value is None else str(value)
    if not text:
        return text
    had_newline_prefix = text[:1] in ("\r", "\n")
    text = text.replace("\r", " ").replace("\n", " ")
    if (had_newline_prefix
            or text[:1] in (*_FORMULA_PREFIXES, "\t")
            or text.lstrip()[:1] in _FORMULA_PREFIXES):
        return "'" + text
    return text


def _csv_time(value) -> str:
    if value is None:
        return ""
    try:
        return datetime.datetime.fromtimestamp(float(value)).isoformat(
            timespec="seconds")
    except (TypeError, ValueError, OSError, OverflowError):
        return str(value)


def _canonical_origin(value) -> Optional[str]:
    """Return a comparable HTTP(S) origin, or ``None`` for an invalid value.

    Browser ``Origin`` headers and the configured public URL are both allowed
    to contain surrounding whitespace and default ports.  Canonicalizing the
    scheme, host, and port makes those representations compare equal without
    accepting paths, credentials, queries, or fragments.
    """
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or value.lower() == "null":
        return None
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if (scheme not in ("http", "https") or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path not in ("", "/") or parsed.query
                or parsed.fragment or parsed.netloc.endswith(":")):
            return None
        port = parsed.port
        hostname = parsed.hostname.lower()
    except (ValueError, UnicodeError):
        return None
    if any(char.isspace() or ord(char) < 32 for char in hostname):
        return None
    default_port = 443 if scheme == "https" else 80
    if ":" in hostname:  # bracket an IPv6 literal when rebuilding the origin
        hostname = f"[{hostname}]"
    netloc = hostname if port is None or port == default_port else f"{hostname}:{port}"
    return f"{scheme}://{netloc}"


def origin_matches_public_url(headers) -> bool:
    """True when the request's Origin header is absent or names the configured
    public origin (HUITZILOPOCHTLI_PUBLIC_URL).

    ``Origin: null`` -- sandboxed/opaque origins -- is not a meaningful
    same-origin value for a state-changing request: treat it as cross-site
    rather than silently exempting it.  Requests with no Origin header at
    all (curl, server-to-server calls) pass; browsers always send Origin or
    Sec-Fetch-Site on state-changing navigations."""
    origin = (headers.get("Origin") or "").strip()
    if not origin:
        return True
    # main() refuses to start without this setting, so the request Host
    # header and bind address can never become an implicit allowlist.
    configured = _canonical_origin(os.environ.get("HUITZILOPOCHTLI_PUBLIC_URL", ""))
    normalized = _canonical_origin(origin)
    return (normalized is not None and configured is not None
            and normalized == configured)


_MAX_JSON_DEPTH = 512


def _reject_json_constant(value: str):
    raise ValueError(f"non-finite JSON constant {value}")


def _strict_json_loads(raw: str):
    """Decode bounded JSON and reject lone UTF-16 surrogates before handlers use it."""
    try:
        value = json.loads(raw, parse_constant=_reject_json_constant)
    except RecursionError as exc:
        raise ValueError("JSON nesting is too deep") from exc
    stack = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > _MAX_JSON_DEPTH:
            raise ValueError("JSON nesting is too deep")
        if isinstance(current, str):
            if any(0xD800 <= ord(char) <= 0xDFFF for char in current):
                raise ValueError("JSON strings cannot contain lone surrogates")
        elif isinstance(current, list):
            stack.extend((item, depth + 1) for item in current)
        elif isinstance(current, dict):
            for key, item in current.items():
                if any(0xD800 <= ord(char) <= 0xDFFF for char in key):
                    raise ValueError("JSON strings cannot contain lone surrogates")
                stack.append((item, depth + 1))
    return value


class _RateLimiter:
    """Per-source token bucket for the unauthenticated endpoints: signature
    verification is expensive, so a flood of bogus signatures must not starve the
    verify gate and every real box's check-in."""

    def __init__(self, per_minute: int, burst: int):
        self.per_minute = per_minute
        self.burst = burst
        self._lock = threading.Lock()
        self._state = {}

    _MAX_BUCKETS = 4096
    _EVICT_IDLE_S = 120.0

    def allow(self, ip: str, action: str = "default") -> bool:
        if self.per_minute <= 0:
            return True
        now = time.monotonic()
        # Keep the action in the key: one busy login endpoint must not exhaust
        # the independent enrollment, join, or check-in budgets for a source.
        # The tuple also preserves the old one-argument allow(ip) callers.
        key = (action, ip)
        with self._lock:
            if len(self._state) >= self._MAX_BUCKETS and key not in self._state:
                cutoff = now - self._EVICT_IDLE_S
                self._state = {k: v for k, v in self._state.items()
                               if v[1] >= cutoff}
                if len(self._state) >= self._MAX_BUCKETS:
                    oldest = min(self._state.items(), key=lambda kv: kv[1][1])[0]
                    self._state.pop(oldest, None)
            tokens, last = self._state.get(key, (float(self.burst), now))
            tokens = min(float(self.burst),
                         tokens + (now - last) * (self.per_minute / 60.0))
            if tokens < 1.0:
                self._state[key] = (tokens, now)
                return False
            self._state[key] = (tokens - 1.0, now)
            return True


class _Flash:
    """One-time in-memory messages keyed to an admin session and competition: a
    reissued join code must never land in browser history or access logs."""

    TTL_S = 60

    def __init__(self):
        self._lock = threading.Lock()
        self._msgs = {}

    def put(self, session_hash: str, comp_id: str, text: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._msgs = {k: v for k, v in self._msgs.items() if v[1] > now}
            self._msgs[f"{session_hash}:{comp_id}"] = (text, now + self.TTL_S)

    def pop(self, session_hash: str, comp_id: str) -> str:
        with self._lock:
            entry = self._msgs.pop(f"{session_hash}:{comp_id}", None)
        if entry and entry[1] > time.monotonic():
            return entry[0]
        return ""


class DispatchCounted:
    """Track dispatched requests for shutdown draining.

    An idle connection can block in readline() until its socket timeout.
    Place this mixin before BaseHTTPRequestHandler.
    """

    def parse_request(self):
        note = getattr(self.server, "request_dispatching", None)
        if note is not None and not getattr(self, "_counted", False):
            self._counted_cm = note()
            self._counted_cm.__enter__()
            self._counted = True
        return super().parse_request()

    def handle_one_request(self):
        try:
            super().handle_one_request()
        finally:
            if getattr(self, "_counted", False):
                self._counted = False
                self._counted_cm.__exit__(None, None, None)


class _ErrorLogCap:
    """Rate-limited, deduplicated request-error logging (P2 #21).

    socketserver's default ``handle_error`` prints a full traceback per failed
    request, so an unauthenticated flood of malformed requests amplifies
    several KB of log per request into stderr/the journal — a disk-fill slow
    burn. This cap lets one truncated line per distinct error through, at most
    MAX_PER_WINDOW per window, and reports how many lines it suppressed.
    """

    WINDOW_S = 60.0
    MAX_PER_WINDOW = 30
    _MAX_RECENT_KEYS = 4096

    def __init__(self):
        self._lock = threading.Lock()
        self._window_start = 0.0
        self._logged = 0
        self._suppressed = 0
        self._recent = {}

    def allow(self, key: str, now: float) -> bool:
        """Return True when one line for this error key may be printed."""
        with self._lock:
            if now - self._window_start >= self.WINDOW_S:
                suppressed = self._suppressed
                self._window_start = now
                self._logged = 0
                self._suppressed = 0
                self._recent = {}
                if suppressed:
                    print(
                        f"engine: {suppressed} further request error line(s) "
                        f"suppressed in the previous {self.WINDOW_S:g}s window",
                        file=sys.stderr, flush=True)
            if key in self._recent:
                self._suppressed += 1
                return False
            if self._logged >= self.MAX_PER_WINDOW:
                self._suppressed += 1
                return False
            if len(self._recent) >= self._MAX_RECENT_KEYS:
                # Distinct-key flood within one window: stop remembering new
                # keys rather than growing without bound.
                self._recent.clear()
            self._recent[key] = now
            self._logged += 1
            return True


class _EngineHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a connection cap and per-thread TLS: wrapping
    the listening socket would run each handshake inside the single accept loop
    with no timeout, so one idle client could freeze the engine."""

    request_queue_size = 128
    daemon_threads = True

    def __init__(self, addr, handler, ssl_ctx=None, max_conns=64, ctx=None):
        self._ssl_ctx = ssl_ctx
        self.max_conns = max_conns
        self._slots = threading.BoundedSemaphore(max_conns)
        self.event_slots = threading.BoundedSemaphore(
            min(max_conns - 1, max(1, max_conns // 4)))
        self.event_ip_lock = threading.Lock()
        self.event_ip_counts = {}
        self._busy = 0
        self._busy_cv = threading.Condition()
        self._error_log_cap = _ErrorLogCap()
        self.ctx = ctx
        super().__init__(addr, handler)

    def handle_error(self, request, client_address):
        """Bounded request-error logging (P2 #21); see _ErrorLogCap.

        Client disconnects mid-response (broken pipe / connection reset) are
        counted in metrics but not logged: they are the common case and would
        otherwise consume the whole logging budget and hide real errors.
        """
        exc_type, exc, _tb = sys.exc_info()
        DEFAULT_METRICS.record_request_error()
        if exc_type is not None and issubclass(
                exc_type, (BrokenPipeError, ConnectionResetError,
                           ConnectionAbortedError)):
            return
        name = getattr(exc_type, "__name__", None) or "Exception"
        message = str(exc)[:200] if exc is not None else ""
        peer = client_address[0] if client_address else "?"
        if self._error_log_cap.allow(f"{peer}|{name}|{message}", time.monotonic()):
            print(f"engine: request error from {peer}: {name}: {message}",
                  file=sys.stderr, flush=True)

    @contextlib.contextmanager
    def request_dispatching(self):
        """Mark a connection as actively serving a request."""
        with self._busy_cv:
            self._busy += 1
        try:
            yield
        finally:
            with self._busy_cv:
                self._busy -= 1
                self._busy_cv.notify_all()

    def requests_idle(self) -> bool:
        with self._busy_cv:
            return self._busy == 0

    def requests_in_flight(self) -> int:
        with self._busy_cv:
            return self._busy

    def drain_inflight(self, timeout: float, also_idle=None) -> bool:
        """Wait until nothing is being served, then give up."""
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            if self.requests_idle() and (also_idle is None or also_idle()):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(_DRAIN_POLL_S)

    def server_close(self):
        ctx = getattr(self, "ctx", None)
        if ctx is not None and getattr(ctx, "event_bus", None) is not None:
            ctx.event_bus.close()
        super().server_close()

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            DEFAULT_METRICS.record_conn_shed()
            if self._ssl_ctx is None:
                try:
                    request.sendall(
                        b"HTTP/1.1 503 Service Unavailable\r\n"
                        b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def finish_request(self, request, client_address):
        request.settimeout(self.RequestHandlerClass.timeout)
        if self._ssl_ctx is None:
            super().finish_request(request, client_address)
            return
        try:
            tls = self._ssl_ctx.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):
            return
        try:
            self.RequestHandlerClass(tls, client_address, self)
        finally:
            tls.close()
