"""HTTP server, request draining, and response formatting helpers."""
import contextlib
import dataclasses
import datetime
import os
import re
import ssl
import threading
import time
from enum import Enum
from http.server import ThreadingHTTPServer

from engine.metrics import DEFAULT_METRICS

# Leave time for systemd shutdown within TimeoutStopSec=20.
DEFAULT_DRAIN_TIMEOUT_S = 5.0

#: How often the drain re-checks whether the engine has gone quiet.
_DRAIN_POLL_S = 0.05


def drain_timeout_s() -> float:
    try:
        return max(0.0, float(os.environ.get(
            "HUITZILOPOCHTLI_DRAIN_TIMEOUT_S", DEFAULT_DRAIN_TIMEOUT_S)))
    except (TypeError, ValueError):
        return DEFAULT_DRAIN_TIMEOUT_S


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

    def allow(self, ip: str) -> bool:
        if self.per_minute <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            if len(self._state) >= self._MAX_BUCKETS and ip not in self._state:
                cutoff = now - self._EVICT_IDLE_S
                self._state = {k: v for k, v in self._state.items()
                               if v[1] >= cutoff}
                if len(self._state) >= self._MAX_BUCKETS:
                    oldest = min(self._state.items(), key=lambda kv: kv[1][1])[0]
                    self._state.pop(oldest, None)
            tokens, last = self._state.get(ip, (float(self.burst), now))
            tokens = min(float(self.burst),
                         tokens + (now - last) * (self.per_minute / 60.0))
            if tokens < 1.0:
                self._state[ip] = (tokens, now)
                return False
            self._state[ip] = (tokens - 1.0, now)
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
        self._busy = 0
        self._busy_cv = threading.Condition()
        self.ctx = ctx
        super().__init__(addr, handler)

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
