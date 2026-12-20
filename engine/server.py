"""HTTP endpoints (architecture.md §11.1): enrollment, check-in, leaderboard
and admin token issuance behind stdlib http.server. Handlers stay small; all
logic lives in the modules above."""
import base64
import contextlib
import dataclasses
import datetime
import hmac
import importlib
import ipaddress
import json
import math
import os
import pkgutil
import queue
import re
import secrets
import signal
import ssl
import sys
import threading
import time
from enum import Enum
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import urlsplit, parse_qs, quote

from common.schema import Bundle, CollectorStatus, Evidence, SCHEMA_VERSION
from engine import admin_operations, auth, build as engine_build, claims, competition, enrollment, leaderboard, web, workshop
from engine import scenario as scenario_mod
from engine.checkin import CheckinError, handle_checkin
from engine.enrollment import EnrollError
from engine.events import EventBus
from engine.sweeper import dispatch_sweep, sweep_in_flight
from engine.store import Store


def _load_engine_record(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _sync_report(errors, previous: Optional[str]) -> tuple:
    """(message, current_text) for one sweep's sync errors, deduplicated: the
    sweep logs only when the error text changes."""
    text = "; ".join(str(error) for error in (errors or ()))
    if text == (previous or ""):
        return None, previous
    if not text:
        return "recovered", ""
    return text, text


#: How long a stop (or a restart, which is stop-then-start) waits for the work
#: still in the air — a request being served, and a portal call a finished
#: request handed to a worker thread — before it gives up and exits anyway.
#: Cutting one of those is the only thing an engine reload actually costs,
#: because everything durable lives in SQLite and on the portal. Keep it well
#: under the unit's TimeoutStopSec so the drain, not SIGKILL, ends the process
#: (env: HUITZILOPOCHTLI_DRAIN_TIMEOUT_S).
DEFAULT_DRAIN_TIMEOUT_S = 5.0

#: Advertised on /health so a deployer can tell a drain-aware engine from one it
#: is about to interrupt; see engine/deploy/guard.py.
GRACEFUL_STOP = True

#: serve_forever's poll interval: the accept loop only notices a requested stop
#: when it wakes, so this is dead time on the port during a reload.
_SERVE_POLL_S = 0.2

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


from engine.pools import ClaimsRuntime, DEFAULT_RUNTIME
from engine.routes import AdminRoutesMixin, ApiRoutesMixin, PublicRoutesMixin


_bundle_from_dict = Bundle.from_dict


@dataclasses.dataclass(frozen=True)
class EngineContext:
    """Immutable per-server engine state attached to _EngineHTTPServer.ctx."""
    store: Optional[Store]
    server_secret: bytes = b""
    admin_token: str = ""
    next_checkin_s: int = 60
    rate_limiter: Optional["_RateLimiter"] = None
    flash_store: Optional["_Flash"] = None
    claims_runtime: ClaimsRuntime = dataclasses.field(default_factory=lambda: DEFAULT_RUNTIME)
    event_bus: EventBus = dataclasses.field(default_factory=EventBus)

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
    """Count a connection as *serving* only between reading a request line and
    finishing the response.

    ``ThreadingHTTPServer`` runs one thread per connection, so a thread — and a
    connection slot — exists for every idle socket. On HTTP/1.0 an idle
    connection parks inside ``readline()`` until its timeout, so counting open
    connections as work in flight makes a reload wait on clients that sent
    nothing. Cloudflare keeps idle origin connections open by design, which is
    precisely why every production reload used to burn its whole drain budget on
    a socket carrying no request. Mix this in before BaseHTTPRequestHandler."""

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


class Handler(DispatchCounted, ApiRoutesMixin, PublicRoutesMixin,
          AdminRoutesMixin, BaseHTTPRequestHandler):
    store: Store = None
    server_secret: bytes = b""
    admin_token: str = ""
    next_checkin_s: int = 60
    rate_limiter: "_RateLimiter" = None
    flash_store: "_Flash" = None
    event_bus: Optional[EventBus] = None

    timeout = 30

    def setup(self):
        super().setup()
        ctx = getattr(self.server, "ctx", None)
        if ctx is not None:
            self.store = ctx.store
            self.server_secret = ctx.server_secret
            self.admin_token = ctx.admin_token
            self.next_checkin_s = ctx.next_checkin_s
            self.rate_limiter = ctx.rate_limiter
            self.flash_store = ctx.flash_store
            self.claims_runtime = ctx.claims_runtime
            self.event_bus = ctx.event_bus

    def _notify_score(self, competition_id: Optional[str] = None, **extra) -> None:
        bus = getattr(self, "event_bus", None)
        if bus is not None:
            bus.notify_score(competition_id, **extra)

    def log_message(self, fmt, *args):
        pass


    def _send_html(self, status: int, body: str, extra_headers=None) -> None:
        try:
            frag = parse_qs(urlsplit(self.path).query).get("frag", [None])[0]
        except Exception:
            frag = None
        if frag and status == 200 and body:
            fragment = web.extract_fragment(body, frag)
            if fragment is not None:
                body = fragment
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        # No inline scripts anywhere (assets are /static/ hashed files,
        # confirms run through one modal): script-src needs no 'unsafe-inline'.
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; "
                         "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                         "font-src 'self'; connect-src 'self'; frame-ancestors 'self'; "
                         "base-uri 'none'; form-action 'self'")
        pending = getattr(self, "_pending_cookie", None)
        if pending:
            self.send_header("Set-Cookie", pending)
            self._pending_cookie = None
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(payload)

    def _send_csv(self, filename: str, rows: list) -> None:
        import csv
        import io
        buf = io.StringIO()
        writer = csv.writer(buf)
        for row in rows:
            writer.writerow(row)
        payload = buf.getvalue().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _is_https(self) -> bool:
        if getattr(self.server, "_ssl_ctx", None) is not None:
            return True
        if os.environ.get("HUITZILOPOCHTLI_TRUST_PROXY") == "1":
            xfp = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
            if xfp:
                return xfp == "https"
        pub = os.environ.get("HUITZILOPOCHTLI_PUBLIC_URL", "").strip().lower()
        if pub.startswith("https://"):
            return True
        return False

    def _public_base(self) -> str:
        base = _canonical_origin(os.environ.get("HUITZILOPOCHTLI_PUBLIC_URL", ""))
        if base:
            return base
        raw_host = (self.headers.get("Host") or "").strip()
        if raw_host and _SAFE_HOST_RE.match(raw_host):
            host = raw_host
        else:
            host = f"localhost:{self.server.server_port}"
        scheme = "https" if self._is_https() else "http"
        return f"{scheme}://{host}"

    def _same_origin_post(self) -> bool:
        """Reject cross-site form submissions via Fetch Metadata / Origin."""
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs and sfs not in ("same-origin", "none"):
            return False
        origin = (self.headers.get("Origin") or "").strip()
        if origin:
            # main() refuses to start without this setting, so the request Host
            # header and bind address can never become an implicit allowlist.
            configured = _canonical_origin(
                os.environ.get("HUITZILOPOCHTLI_PUBLIC_URL", ""))
            # ``Origin: null`` is not a meaningful same-origin value for a
            # state-changing browser POST.  Treat it as a cross-site request
            # rather than silently exempting sandboxed/opaque origins.
            normalized_origin = _canonical_origin(origin)
            if (normalized_origin is None or configured is None
                    or normalized_origin != configured):
                return False
        return True

    _COMP_TAB_RE = re.compile(r"^(/admin/competitions/[^/?#]+)((?:\?.*)?)$")

    def _redirect(self, location: str, extra_headers=None) -> None:
        # An admin action posted from a competition tab (?tab=...) returns to
        # that tab instead of the Overview.
        tab = getattr(self, "_admin_tab", "")
        m = self._COMP_TAB_RE.match(location)
        if m and tab and tab != "overview" and m.group(1) != "/admin/competitions/new":
            location = f"{m.group(1)}/{tab}{m.group(2)}"
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Length", "0")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _cookie(self, name: str):
        for part in (self.headers.get("Cookie") or "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == name and value:
                return value
        return None

    def _verified_player_id(self) -> Optional[str]:
        session = self._player_session()
        return session[0] if session else None

    def _player_session(self):
        raw = self._cookie("huitz_player")
        session_id = claims.verify_player_cookie(self.server_secret, raw)
        return self.store.get_player_session(claims.hash_player_session(session_id)) if session_id else None

    def _player_cookie_header(self, player_id: str, handle: Optional[str] = None) -> str:
        session_id = secrets.token_hex(32)
        self.store.create_player_session(claims.hash_player_session(session_id),
                                         player_id, handle, time.time() + 86400)
        signed = claims.sign_player_cookie(self.server_secret, session_id)
        sec = "; Secure" if self._is_https() else ""
        return (f"huitz_player={signed}; Path=/; HttpOnly; "
                f"SameSite=Lax; Max-Age=86400{sec}")

    def _current_player(self):
        pid = self._verified_player_id()
        if not pid:
            return None, None
        player = self.store.get_player(pid)
        if player is None:
            return None, None
        return player, self.store.get_competition(player.competition_id)

    def _clear_player_cookie(self) -> str:
        sec = "; Secure" if self._is_https() else ""
        return f"huitz_player=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{sec}"

    def _content_length(self) -> int:
        """Read the one supported request-body framing without leaking parser
        exceptions.  The stdlib HTTP server does not decode chunked bodies, so
        accepting one as a zero-length body would leave bytes on the connection
        and can desynchronize the next request."""
        transfer_encoding = self.headers.get("Transfer-Encoding")
        if transfer_encoding and transfer_encoding.strip().lower() != "identity":
            raise ValueError(f"unsupported Transfer-Encoding: {transfer_encoding}")
        raw = self.headers.get("Content-Length", "0") or "0"
        try:
            return int(raw)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("bad Content-Length") from exc

    def _read_form(self) -> dict:
        length = self._content_length()
        if length < 0 or length > self._MAX_BODY_BYTES:
            raise ValueError("bad Content-Length")
        raw = self.rfile.read(length) if length else b""
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "multipart/form-data":
            raise ValueError("multipart/form-data is not accepted")
        if ctype == "application/json" and raw:
            data = _strict_json_loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        parsed = parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
        return {k: v[0] for k, v in parsed.items()}

    def _read_form_lists(self) -> dict:
        length = self._content_length()
        if length < 0 or length > self._MAX_BODY_BYTES:
            raise ValueError("bad Content-Length")
        raw = self.rfile.read(length) if length else b""
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "multipart/form-data":
            raise ValueError("multipart/form-data is not accepted")
        return parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)

    def _admin_actor(self):
        token = self.headers.get("X-HUITZILOPOCHTLI-Admin-Token")
        if self.admin_token and token is not None:
            if hmac.compare_digest(self.admin_token.encode("utf-8"),
                                   token.encode("latin-1", "replace")):
                return True, "token", None, True
        session = auth.session_from_cookie(self.store, self.headers.get("Cookie", ""))
        if session is not None:
            return True, session.username, session, False
        basic = auth.parse_basic(self.headers.get("Authorization", ""))
        if basic and auth.check_credentials(*basic):
            return True, basic[0], None, True
        return False, None, None, False

    def _require_admin(self, *, html: bool = False):
        ok, actor, session, via_header = self._admin_actor()
        if not ok:
            if html:
                self._render_login_page("Sign in to continue.")
            else:
                self._send_json(403, {"error": "admin authentication required"})
            return None, None, None, None
        return True, actor, session, via_header

    def _admin_page_session(self):
        ok, actor, session, _via = self._admin_actor()
        if not ok:
            return None
        if session is None:
            token, csrf = auth.new_session(self.store, actor)
            session = self.store.get_admin_session(auth.hash_session(token))
            self._pending_cookie = auth.cookie_value(token, secure=self._is_https())
        return session

    def _check_csrf(self, session, form: dict) -> bool:
        if session is None:
            return True
        try:
            provided = form.get("csrf") or self.headers.get("X-CSRF-Token", "")
            if not provided:
                return False
            # Keep malformed Unicode (including JSON/form lone surrogates) and
            # array-like values on the normal CSRF-failure path instead of
            # raising during header/connection handling.
            return hmac.compare_digest(
                str(provided).encode("utf-8", "surrogatepass"),
                str(session.csrf_token).encode("utf-8", "surrogatepass"))
        except Exception:
            return False

    def _send_json(self, status: int, body) -> None:
        payload = json.dumps(_jsonable(body)).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    _MAX_BODY_BYTES = 1 << 20  # 1 MiB hard cap (§11.1)

    def _read_json_body(self) -> dict:
        length = self._content_length()
        if length < 0:
            raise ValueError(f"negative Content-Length ({length})")
        if length > self._MAX_BODY_BYTES:
            raise ValueError(f"body too large ({length} > {self._MAX_BODY_BYTES})")
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}

        # Python's json accepts NaN/Infinity by default; neither is JSON, and
        # canonicalization (signatures, audit storage) must be strict.
        return _strict_json_loads(raw.decode("utf-8"))

    def _sig_header(self) -> bytes:
        sig_b64 = self.headers.get("X-HUITZILOPOCHTLI-Sig", "")
        try:
            return base64.b64decode(sig_b64, validate=True) if sig_b64 else b""
        except Exception:
            return b""

    def _box_header_mismatches(self, box_id: str) -> bool:
        """The X-HUITZILOPOCHTLI-Box header is advisory routing metadata; the
        signature covers the body, so the body is authoritative. A header naming a
        different box is a mismatch, not a routing instruction."""
        provided = self.headers.get("X-HUITZILOPOCHTLI-Box")
        return provided is not None and provided != box_id

    def _admin_authorized(self) -> "tuple[bool, int, str]":
        ok, _actor, _session, _via = self._admin_actor()
        if ok:
            return True, 0, ""
        if not self.admin_token and not auth.admin_enabled():
            return False, 503, "admin endpoints disabled (set HUITZILOPOCHTLI_ADMIN_TOKEN or HUITZILOPOCHTLI_ADMIN_PASSWORD)"
        return False, 403, "bad admin token or credentials"

    LOGIN_CSRF_COOKIE = "huitz_login_csrf"

    def _render_login_page(self, error: str = "", status: int = 401) -> None:
        """The login page with a fresh pre-session CSRF token: cookie-paired and
        checked against the hidden form field on POST, so login-CSRF is defended
        before any session exists."""
        token = self._cookie(self.LOGIN_CSRF_COOKIE)
        extra = {}
        if not token:
            token = secrets.token_urlsafe(24)
            sec_attr = "; Secure" if self._is_https() else ""
            extra["Set-Cookie"] = (f"{self.LOGIN_CSRF_COOKIE}={token}; "
                                   f"Path=/admin/login; HttpOnly; SameSite=Lax{sec_attr}")
        self._send_html(status, web.login_page(error, csrf=token or ""),
                        extra_headers=extra)

    def _send_static(self, content_type: str, body: str) -> None:
        payload = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "public, max-age=31536000, immutable")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(payload)


    def do_DELETE(self):
        self._send_json(405, {"error": "method not allowed; use POST"})

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        if path.startswith("/static/"):
            asset = web.static_asset(path)
            if asset is None:
                self._send_html(404, web.error_page(
                    404, "Not found", "No such asset.", "/"))
            else:
                self._send_static(asset[0], asset[1])
            return
        if path == "/health":
            comps = self.store.list_competitions()
            live = [c for c in comps if c.status == "live"]
            counts = self.store.count_players_by_competition()
            self._send_json(200, {
                "ok": True, "engine": "huitzilopochtli",
                "competitions": len(comps),
                # Kept as an integer for engine/deploy/guard.py, which now
                # reports what is live instead of refusing over it: a reload
                # drains in-flight work and destroys nothing.
                "live": len(live),
                # Process identity, so a deployer can prove the process it is
                # talking to is the one the new tree started (install.sh waits
                # for started_at to move) and that a stop will drain rather
                # than kill.
                "graceful_stop": GRACEFUL_STOP,
                "started_at": engine_build.STARTED_AT,
                "commit": engine_build.build_info().get("commit"),
                "live_competitions": [
                    {"id": c.id, "slug": c.slug, "name": c.name,
                     "scenario_name": c.scenario_name,
                     "scenario_version": c.scenario_version,
                     "players": counts.get(c.id, 0),
                     "max_players": c.max_players,
                     "join_open": bool(c.join_open),
                     "started_at": c.started_at}
                    for c in live[:50]
                ],
            })
            return
        if path == "/leaderboard":
            qs = parse_qs(parts.query)
            scenario = qs.get("scenario", [None])[0]
            slug = qs.get("competition", [None])[0]
            is_admin = self._admin_actor()[0]
            if slug:
                comp = self.store.get_competition_by_slug(slug)
                if comp is None:
                    self._send_json(404, {"error": "competition not found"})
                    return
                self._send_json(200,
                                leaderboard.get_competition_leaderboard(
                                    self.store, comp, include_ids=is_admin,
                                    include_hidden=is_admin))
                return
            if not scenario:
                self._send_json(400, {"error": "missing scenario query param"})
                return
            comps = leaderboard.competitions_for_scenario(self.store, scenario)
            if len(comps) > 1:
                self._send_json(400, {
                    "error": ("several competitions run this scenario; pick one "
                              "with ?competition=<slug>"),
                    "competitions": [{"slug": c.slug, "name": c.name,
                                      "status": c.status} for c in comps],
                })
                return
            if comps:
                self._send_json(200,
                                leaderboard.get_competition_leaderboard(
                                    self.store, comps[0], include_ids=is_admin,
                                    include_hidden=is_admin))
                return
            self._send_json(200, leaderboard.get_leaderboard(self.store, scenario))
            return
        if path == "/":
            # A player in a live competition sees their run here, not a list of
            # competitions they cannot currently join.
            player, current = self._current_player()
            if competition.is_active_player(player, current):
                self._render_player_run(
                    current, player, parts.query, admin=self._admin_actor()[0])
                return
            admin_view = self._admin_actor()[0]
            comps = self.store.list_competitions()
            counts_map = self.store.count_players_by_competition()
            counts = {c.id: counts_map.get(c.id, 0) for c in comps}
            self._send_html(200, web.index_page(comps, admin_view=admin_view,
                                                players_by_comp=counts))
            return
        if path.startswith("/c/"):
            self._handle_public_competition(path, parts)
            return
        if path == "/admin/login":
            self._render_login_page("", status=200)
            return
        if path == "/admin":
            session = self._admin_page_session()
            if session is None:
                self._render_login_page("Sign in to continue.")
                return
            self._render_admin_dashboard(session)
            return
        if path == "/admin/styleguide":
            session = self._admin_page_session()
            if session is None:
                self._render_login_page("Sign in to continue.")
                return
            self._send_html(200, web.styleguide_page())
            return
        if path == "/admin/audit":
            session = self._admin_page_session()
            if session is None:
                self._render_login_page("Sign in to continue.")
                return
            self._render_admin_audit(parse_qs(parts.query))
            return
        if (path in ("/admin/api/scenarios", "/admin/api/audit")
                or path.startswith("/admin/api/operations/")):
            self._handle_admin_inspection(path, parse_qs(parts.query))
            return
        if path == "/admin/api/build":
            ok, _actor, _session, _via = self._admin_actor()
            if not ok:
                self._send_json(403, {"error": "admin authentication required"})
                return
            info = dict(engine_build.build_info())
            info["started_at"] = engine_build.STARTED_AT
            self._send_json(200, info)
            return
        if path == "/admin/api/competitions":
            ok, _actor, _session, _via = self._admin_actor()
            if not ok:
                self._send_json(403, {"error": "admin authentication required"})
                return
            comps = self.store.list_competitions()
            self._send_json(200, [competition.public_competition_payload(
                self.store, c) for c in comps])
            return
        if path.startswith("/admin/api/competitions/") and path.endswith("/export.csv"):
            ok, _actor, _session, _via = self._admin_actor()
            if not ok:
                self._send_json(403, {"error": "admin authentication required"})
                return
            comp_id = path[len("/admin/api/competitions/"):-len("/export.csv")].strip("/")
            comp = self.store.get_competition(comp_id)
            if comp is None:
                self._send_json(404, {"error": "competition not found"})
                return
            board = competition.leaderboard_payload(
                self.store, comp, include_hidden=True)
            members_by_seat = self.store.team_members_by_competition(comp.id)
            # One row per ACTIVE seat, not per board row: an operator exporting a
            # roster mid-join must not file an empty sheet while seats wait.
            board_rows = {r["player_id"]: r for r in board["leaderboard"]}
            rows = [["rank", "player", "status", "total", "hardening",
                     "forensics", "services",
                     "started_at", "ends_at", "last_checkin", "members"]]
            for p in self.store.list_players(comp.id):
                if p.status == "removed":
                    continue
                r = board_rows.get(p.player_id)
                members = "; ".join(handle for handle, _added in
                                    members_by_seat.get(p.player_id, []))
                rows.append([
                    r["rank"] if r else "",
                    _csv_cell(r["name"] if r else p.display_name),
                    r["status"] if r else p.status,
                    r["total"] if r else 0,
                    r["hardening_points"] if r else 0,
                    r["forensics_points"] if r else 0,
                    r["service_points"] if r else 0,
                    _csv_time(r["started_at"] if r else p.started_at),
                    _csv_time(r["ends_at"] if r else p.ends_at),
                    _csv_time(r["last_checkin"] if r else None),
                    _csv_cell(members)])
            self._send_csv(f"{comp.slug}-results.csv", rows)
            return
        if path.startswith("/admin/api/competitions/"):
            ok, _actor, _session, _via = self._admin_actor()
            if not ok:
                self._send_json(403, {"error": "admin authentication required"})
                return
            comp_id = path[len("/admin/api/competitions/"):].strip("/").split("/")[0]
            comp = self.store.get_competition(comp_id)
            if comp is None:
                self._send_json(404, {"error": "competition not found"})
                return
            if path.endswith("/warm"):
                self._send_json(200, claims.warm_status(comp.id))
                return
            if path.endswith("/pool"):
                self._send_json(200, claims.pool_details(self.store, comp))
                return
            # Same rule as the dashboard and the CSV export: an admin sees the
            # whole board. ?include_hidden=0 mirrors the player-site view.
            include_hidden = parse_qs(parts.query).get(
                "include_hidden", ["1"])[0] != "0"
            payload = self._admin_competition_payload(comp, include_hidden=include_hidden)
            self._send_json(200, payload)
            return
        if path == "/admin/competitions/new":
            session = self._admin_page_session()
            if session is None:
                self._render_login_page("Sign in to continue.")
                return
            self._render_admin_new_competition(session)
            return
        if path.startswith("/admin/competitions/"):
            session = self._admin_page_session()
            if session is None:
                self._render_login_page("Sign in to continue.")
                return
            segs = path[len("/admin/competitions/"):].strip("/").split("/")
            comp_key = segs[0]
            tab = segs[1] if len(segs) > 1 else "overview"
            if len(segs) > 2 or tab not in web.ADMIN_COMP_TABS:
                self._send_html(404, web.error_page(
                    404, "Page not found", "No such competition section.",
                    f"/admin/competitions/{comp_key}", admin=True))
                return
            qs = parse_qs(parts.query)
            msg = (qs.get("msg") or [""])[0][:200]
            if self.flash_store is not None:
                flashed = self.flash_store.pop(session.session_hash, comp_key)
                msg = flashed or msg
            self._render_admin_competition(session, comp_key, msg=msg, tab=tab)
            return
        if path == "/api/public/competitions":
            comps = self.store.list_competitions()
            self._send_json(200, [competition.public_competition_payload(
                self.store, c) for c in comps])
            return
        if path.startswith("/api/public/competitions/"):
            rest = path[len("/api/public/competitions/"):].strip("/").split("/")
            comp = self.store.get_competition_by_slug(rest[0]) if rest else None
            if comp is None:
                self._send_json(404, {"error": "competition not found"})
                return
            if len(rest) >= 2 and rest[1] == "leaderboard":
                self._send_json(200, competition.leaderboard_payload(
                    self.store, comp, public=True))
            else:
                self._send_json(200, competition.public_competition_payload(self.store, comp))
            return
        if path.startswith("/api/public/join/"):
            rest = path[len("/api/public/join/"):].strip("/").split("/")
            if len(rest) == 2 and rest[1] == "status":
                self._handle_claim_status(rest[0])
                return
            if len(rest) == 2 and rest[1] == "open":
                self._handle_console_open(rest[0], parts.query)
                return
            self._send_json(404, {"error": "not found"})
            return
        if path == "/api/public/me":
            self._handle_public_me()
            return
        if path == "/api/events":
            if not self._acquire_event_ip_slot():
                self._send_json(429, {"error": "per-client event stream capacity reached"})
                return
            if not self.server.event_slots.acquire(blocking=False):
                self._release_event_ip_slot()
                self._send_json(503, {"error": "event stream capacity reached"})
                return
            try:
                self._handle_events(parts.query)
            finally:
                self.server.event_slots.release()
                self._release_event_ip_slot()
            return
        if "text/html" in (self.headers.get("Accept") or ""):
            self._send_html(404, web.error_page(404, "Not found",
                                                "The page you requested does not exist.", "/"))
        else:
            self._send_json(404, {"error": "not found"})



    def _client_ip(self) -> str:
        socket_ip = self.client_address[0] if self.client_address else "unknown"
        if os.environ.get("HUITZILOPOCHTLI_TRUST_PROXY") != "1":
            return socket_ip
        forwarded = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        try:
            return str(ipaddress.ip_address(forwarded))
        except ValueError:
            return socket_ip

    def _acquire_event_ip_slot(self) -> bool:
        ip = self._client_ip()
        with self.server.event_ip_lock:
            count = self.server.event_ip_counts.get(ip, 0)
            if count >= 4:
                return False
            self.server.event_ip_counts[ip] = count + 1
            return True

    def _release_event_ip_slot(self) -> None:
        ip = self._client_ip()
        with self.server.event_ip_lock:
            count = self.server.event_ip_counts.get(ip, 0)
            if count <= 1:
                self.server.event_ip_counts.pop(ip, None)
            else:
                self.server.event_ip_counts[ip] = count - 1

    def _handle_events(self, query: str) -> None:
        bus = getattr(self, "event_bus", None)
        if bus is None:
            self._send_json(503, {"error": "event stream unavailable"})
            return
        qs = parse_qs(query)
        comp_param = (qs.get("comp") or [""])[0].strip() or None
        comp_id = None
        if comp_param and self.store is not None:
            comp = (self.store.get_competition(comp_param)
                    or self.store.get_competition_by_slug(comp_param))
            comp_id = comp.id if comp is not None else comp_param
        elif comp_param:
            comp_id = comp_param

        player, _current = self._current_player()
        admin_ok, _actor, _session, _via = self._admin_actor()
        legacy_public = False
        if player is None and not admin_ok and self.store is not None:
            # Preserve the original anonymous bootstrap stream for a fresh
            # deployment. Once competitions exist, every stream requires a
            # player cookie or an administrator credential (EventSource can
            # send the former automatically).
            legacy_public = not self.store.list_competitions()
        if player is None and not admin_ok and not legacy_public:
            self._send_json(403, {"error": "event stream authentication required"})
            return
        if player is not None:
            if comp_id is not None and comp_id != player.competition_id:
                self._send_json(403, {"error": "event stream competition mismatch"})
                return
            # A player's global stream is filtered to that player's competition,
            # never broadcast to every competition on the engine.
            comp_id = player.competition_id

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-store")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        try:
            with bus.subscribe(competition_id=comp_id) as sub:
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                while True:
                    try:
                        item = sub.get(timeout=15.0)
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                        continue
                    if item is None:
                        break
                    event_type, data = item
                    payload = (f"event: {event_type}\n"
                               f"data: {json.dumps(data)}\n\n").encode("utf-8")
                    self.wfile.write(payload)
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass

    def _rate_limited(self, action: Optional[str] = None) -> bool:
        if self.rate_limiter is None:
            return False
        # Unowned route modules still call this without arguments.  Deriving a
        # stable fallback from the request path keeps those callers compatible
        # while owned callers can name an action class explicitly.
        if action is None:
            action = urlsplit(getattr(self, "path", "")).path or "unknown"
        ip = self._client_ip()
        if self.rate_limiter.allow(ip, action):
            return False
        self._send_json(429, {"error": "rate limited; retry later", "last_seq": None})
        return True

    def do_POST(self):
        parts = urlsplit(self.path)
        path = parts.path
        wanted_tab = (parse_qs(parts.query).get("tab") or [""])[0]
        self._admin_tab = wanted_tab if wanted_tab in web.ADMIN_COMP_TABS else ""
        if path == "/enroll":
            if self._rate_limited("enroll"):
                return
            self._handle_enroll()
            return
        if path == "/join":
            if self._rate_limited("join"):
                return
            self._handle_join()
            return
        if path == "/checkin":
            if self._rate_limited("checkin"):
                return
            self._handle_checkin()
            return
        if path == "/admin/login":
            self._handle_admin_login()
            return
        if path == "/admin/logout":
            self._handle_admin_logout()
            return
        if path in ("/admin/api/operations/deploy", "/admin/api/operations/teardown"):
            self._handle_admin_operation_submission(path)
            return
        if path == "/admin/api/competitions":
            ok, actor, _session, _via = self._admin_actor()
            if not ok:
                self._send_json(403, {"error": "admin authentication required"})
                return
            try:
                body = self._read_json_body()
                if not isinstance(body, dict):
                    raise ValueError("expected a JSON object")
                comp = admin_operations.create_draft(self.store, body)
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
                return
            admin_operations.record_create(
                self.store, comp, actor, self.client_address[0] if self.client_address else None)
            self._send_json(200, competition.public_competition_payload(
                self.store, comp))
            return
        if path == "/admin/competitions/new":
            session = self._admin_page_session()
            if session is None:
                self._render_login_page("Sign in to continue.")
                return
            self._handle_admin_new_competition(session)
            return
        if path.startswith("/admin/api/competitions/"):
            rest = path[len("/admin/api/competitions/"):].strip("/").split("/")
            if len(rest) == 2:
                self._handle_admin_competition_action(rest[0], rest[1])
                return
        if path.startswith("/admin/players/"):
            rest = path[len("/admin/players/"):].strip("/").split("/")
            if len(rest) == 2:
                self._handle_admin_player_action(rest[0], rest[1])
                return
        if path == "/admin/scenarios":
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
            if ctype == "application/json":
                self._handle_admin_upload_scenario()
                return
        if path == "/admin/tokens":
            self._handle_admin_create_token()
            return
        if path.startswith("/api/public/join/") and path.endswith("/claim"):
            if self._rate_limited("public-reclaim"):
                return
            rest = path[len("/api/public/join/"):].strip("/").split("/")
            if len(rest) == 2 and rest[1] == "claim":
                self._handle_public_reclaim(rest[0])
                return
        if path.startswith("/c/") and path.endswith("/join"):
            slug = path[len("/c/"):].strip("/").split("/")[0]
            self._handle_public_join(slug)
            return
        if path.startswith("/c/") and path.endswith("/recover"):
            slug = path[len("/c/"):].strip("/").split("/")[0]
            self._handle_public_recover(slug)
            return
        if path.startswith("/c/") and path.endswith("/leave"):
            slug = path[len("/c/"):].strip("/").split("/")[0]
            self._handle_public_leave(slug)
            return
        if path.startswith("/c/") and "/team/" in path:
            rest = path[len("/c/"):].strip("/").split("/")
            if len(rest) == 3:
                self._handle_team_join(rest[0], rest[2])
                return
        if (path.startswith("/c/") and path.endswith("/team")
                and not path.endswith("/team/")):
            slug = path[len("/c/"):].strip("/").split("/")[0]
            self._handle_team_manage(slug)
            return
        self._send_json(404, {"error": "not found"})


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
        # Requests being dispatched right now — the thing a stop waits for. Not
        # the same as open connections: ThreadingHTTPServer keeps one thread per
        # *connection*, and a connection that has said nothing parks in readline()
        # for its whole 30 s timeout holding a slot. Cloudflare holds idle origin
        # connections open as a matter of course, so counting slots made every
        # production reload wait out its full budget on sockets carrying no work.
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
        """Wait until nothing is being served, then give up.

        ``also_idle`` adds a second condition to the same wait — a reload uses it
        for portal work running in threads that already answered their request
        (a claim started from the join page keeps going after the browser is
        redirected). Waiting on both in one loop matters: a request that has
        finished can leave a portal call in the air, and the request count alone
        would look idle while it was still running.

        Returns True when both went quiet within ``timeout``. False means the
        engine exits anyway: whatever that work had not yet written is picked up
        again from stored state by the next sweep.
        """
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
            # Answer the client instead of dropping the socket silently: a bare
            # close surfaces as RemoteDisconnected on the other end and looks
            # like a crash. Plain HTTP only -- a TLS handshake has not happened
            # yet, so writing an HTTP response there would corrupt the stream.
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


def _require_public_url() -> str:
    """Require the canonical external origin before opening the HTTP port.

    Request Host headers are not trusted for CSRF origin checks: a missing
    configuration must stop startup rather than silently changing the policy
    from one request to the next.
    """
    value = os.environ.get("HUITZILOPOCHTLI_PUBLIC_URL", "")
    canonical = _canonical_origin(value)
    if canonical is None:
        raise RuntimeError(
            "HUITZILOPOCHTLI_PUBLIC_URL must be set to an absolute HTTP(S) origin")
    return canonical


def _resolve_server_secret(store: Store) -> bytes:
    secret_env = os.environ.get("HUITZILOPOCHTLI_SERVER_SECRET")
    if secret_env:
        secret = secret_env.encode("utf-8")
        if len(secret) < 32:
            raise RuntimeError(
                "HUITZILOPOCHTLI_SERVER_SECRET must be at least 32 bytes")
        return secret

    stored = store.get_meta("server_secret")
    if stored is not None:
        secret = base64.b64decode(stored)
        if len(secret) < 32:
            raise RuntimeError(
                "stored server secret must be at least 32 bytes; remove it to regenerate")
        return secret

    secret = secrets.token_bytes(32)
    store.set_meta("server_secret", base64.b64encode(secret).decode("ascii"))
    return secret


#: Not engine code: operator scripts under ``engine/deploy/``, and this module
#: itself — started as ``python -m engine.server`` it is already loaded as
#: ``__main__``, and importing it again would build a second copy of the
#: handler classes and the stop event beside the ones actually serving.
_PRELOAD_SKIP = {"engine.deploy", "engine.server"}


def preload_engine_modules() -> list:
    """Import every engine module once, before the port opens.

    Several paths import lazily inside functions to dodge import cycles
    (``engine/sweeper.py``, ``engine/pools.py``, ``engine/competition.py``,
    ``engine/warmer.py``). A code tree copied over a *running* engine therefore
    drops a new module into a process still holding the old ones — the
    mixed-tree ``AttributeError`` that has taken a live field down. Loading the
    whole package at start closes that window structurally: after this, the
    process already owns every module it can reach, and new code arrives only
    with the restart that reloads them.

    ``engine/deploy/`` is operator scripts, never imported by the server, so it
    is skipped. Returns ``"module: error"`` strings; a module that cannot be
    imported is reported, not fatal — the tree it lives in may be mid-swap, and
    refusing to start would take live competitions down with it."""
    failures: list = []
    pending = ["engine"]
    while pending:
        pkg_name = pending.pop()
        try:
            pkg = importlib.import_module(pkg_name)
            paths = list(pkg.__path__)
        except Exception as exc:  # noqa: BLE001 — reported, never fatal
            failures.append(f"{pkg_name}: {exc}")
            continue
        for info in pkgutil.iter_modules(paths):
            name = f"{pkg_name}.{info.name}"
            if name in _PRELOAD_SKIP or info.name.startswith("__"):
                continue
            if info.ispkg:
                pending.append(name)
                continue
            try:
                importlib.import_module(name)
            except Exception as exc:  # noqa: BLE001
                failures.append(f"{name}: {exc}")
    return failures


_STOP_EVENT = threading.Event()


def _request_stop(signum, _frame) -> None:
    """Signal handlers do nothing but set a flag: sqlite writes, portal calls
    and socket teardown must not run inside one."""
    _STOP_EVENT.set()


def install_stop_handlers() -> bool:
    """Handle SIGTERM/SIGINT as "finish what you are serving, then exit".

    systemd sends SIGTERM on ``stop`` *and* on ``restart``, and the default
    disposition ends the process immediately — mid-request, with daemon threads
    killed where they stood. That is the whole disruption a code reload costs a
    live competition, and it is fixable here. Returns False when no handler
    could be installed (a non-main thread, or a platform without SIGTERM), in
    which case the caller keeps the old KeyboardInterrupt-only behaviour."""
    installed = 0
    for name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            signal.signal(sig, _request_stop)
        except (ImportError, OSError, RuntimeError, ValueError):
            continue
        installed += 1
    return bool(installed)


def _stopper(stop_event, httpd) -> None:
    """Break ``serve_forever`` out of its poll when a stop is requested.

    ``shutdown()`` has to be called from a thread other than the one serving,
    so the main thread stays inside ``serve_forever`` and keeps the
    KeyboardInterrupt behaviour it has always had."""
    stop_event.wait()
    try:
        httpd.shutdown()
    except Exception as exc:  # noqa: BLE001 — the exit path still drains
        print(f"stop: accept loop did not close cleanly: {exc}", file=sys.stderr)


def _portal_busy() -> dict:
    """Portal work outstanding in threads that are not serving a request:
    claims and releases held open by ``portal_operation``, competitions being
    torn down, and the sweep workers driving them. Anything that cannot be
    counted is treated as idle — this gates how long a stop waits, and a broken
    counter must never be the reason the engine fails to exit."""
    busy = {"operations": 0, "cleaning": 0, "sweeps": 0}
    try:
        busy.update(DEFAULT_RUNTIME.portal_busy())
    except Exception:  # noqa: BLE001
        pass
    try:
        busy["sweeps"] = sweep_in_flight()
    except Exception:  # noqa: BLE001
        pass
    return busy


def _work_idle() -> bool:
    """Portal work outstanding. Request dispatch is the other half of the drain's
    quiet test and is counted by the server itself."""
    busy = _portal_busy()
    return not (busy["operations"] or busy["cleaning"] or busy["sweeps"])


def _drain(httpd, store, *, timeout: float, on_report=None) -> dict:
    """Finish the process's work in the order that loses least, then release
    the port and the database. Never raises: this runs on the way out, and a
    failure here must not be what stops the engine from exiting.

    ``on_report`` is called with the report while the database is still open —
    that is the last moment the engine can write anything down."""
    started = time.monotonic()
    if httpd is not None:
        ctx = getattr(httpd, "ctx", None)
        bus = getattr(ctx, "event_bus", None) if ctx is not None else None
        if bus is not None:
            # An SSE stream holds a connection slot for as long as the browser
            # keeps it open; without this the drain would wait out its budget
            # on an open admin tab.
            try:
                bus.close()
            except Exception:  # noqa: BLE001
                pass
        try:
            drained = httpd.drain_inflight(timeout, also_idle=_work_idle)
        except Exception:  # noqa: BLE001
            drained = False
        try:
            httpd.server_close()
        except Exception:  # noqa: BLE001
            pass
    else:
        drained = True
    report = {"drained": drained,
              "requests": httpd.requests_in_flight() if httpd is not None else 0,
              "busy": _portal_busy(),
              "seconds": round(time.monotonic() - started, 3)}
    if on_report is not None:
        try:
            on_report(report)
        except Exception as exc:  # noqa: BLE001
            print(f"stop: audit write failed: {exc}", file=sys.stderr)
    if store is not None:
        try:
            store.close()
        except Exception:  # noqa: BLE001
            pass
    return report


def main() -> None:
    # A previous engine in this process may have drained already; the stop flag
    # is module state, not per-call state.
    _STOP_EVENT.clear()
    _require_public_url()
    db_path = os.environ.get("HUITZILOPOCHTLI_DB_PATH", "huitzilopochtli.db")
    store = Store(db_path)

    server_secret = _resolve_server_secret(store)

    Handler.store = store
    Handler.server_secret = server_secret
    Handler.admin_token = os.environ.get("HUITZILOPOCHTLI_ADMIN_TOKEN", "")
    Handler.flash_store = _Flash()
    try:
        rate = int(os.environ.get("HUITZILOPOCHTLI_RATE_LIMIT_PER_MIN", "600"))
        burst = int(os.environ.get("HUITZILOPOCHTLI_RATE_BURST", "100"))
    except ValueError:
        rate, burst = 600, 100
    Handler.rate_limiter = _RateLimiter(rate, max(1, burst))
    if not Handler.admin_token:
        print("WARNING: HUITZILOPOCHTLI_ADMIN_TOKEN not set; /admin/* endpoints disabled (503)")

    port = int(os.environ.get("HUITZILOPOCHTLI_PORT", "8080"))
    bind_host = os.environ.get("HUITZILOPOCHTLI_BIND", "127.0.0.1")
    max_conns = int(os.environ.get("HUITZILOPOCHTLI_MAX_CONNS", "64"))

    try:
        Handler.next_checkin_s = max(1, int(
            os.environ.get("HUITZILOPOCHTLI_CHECKIN_INTERVAL_S", "60")))
    except ValueError:
        Handler.next_checkin_s = 60

    tls_cert = os.environ.get("HUITZILOPOCHTLI_TLS_CERT")
    tls_key = os.environ.get("HUITZILOPOCHTLI_TLS_KEY")
    scheme = "http"
    context = None
    if tls_cert and tls_key:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(tls_cert, tls_key)
        scheme = "https"
    else:
        print(
            "WARNING: running without TLS; set HUITZILOPOCHTLI_TLS_CERT/HUITZILOPOCHTLI_TLS_KEY "
            "to enable it"
        )

    try:
        sweep_interval = max(5, int(
            os.environ.get("HUITZILOPOCHTLI_SWEEP_INTERVAL_S", "15")))
    except ValueError:
        sweep_interval = 15

    drain_timeout = drain_timeout_s()

    def _sweep_loop() -> None:
        previous_sync: Optional[str] = None
        # Work first, then wait: a restarted engine used to sit idle for a whole
        # interval before its first tick, which stalled every live
        # competition's claims and tickets for that long. wait() instead of
        # sleep() so a stop is noticed immediately.
        while not _STOP_EVENT.is_set():
            try:
                message, previous_sync = _sync_report(
                    scenario_mod.sync_box_scenarios(store), previous_sync)
                if message:
                    print(f"scenario sync: {message}", file=sys.stderr)
            except Exception as exc:
                print(f"scenario sync error: {exc}", file=sys.stderr)
            try:
                for note in competition.sweep_scheduled_ends(
                        store):
                    print(f"scheduled end: {note}", file=sys.stderr)
            except Exception as exc:
                print(f"scheduled end error: {exc}", file=sys.stderr)
            try:
                dispatch_sweep(store, server_secret)
            except Exception as exc:
                print(f"sweep error: {exc}", file=sys.stderr)
            try:
                store.purge_admin_sessions()
                store.purge_player_sessions()
                claims.evict_stale_caches()
            except Exception as exc:
                print(f"housekeeping error: {exc}", file=sys.stderr)
            _STOP_EVENT.wait(sweep_interval)

    def _live_slugs() -> list:
        try:
            return [c.slug for c in store.list_competitions()
                    if c.status == "live"][:50]
        except Exception:  # noqa: BLE001 — the log line is not worth a crash
            return []

    def _note_stop(report: dict) -> None:
        """Record a reload that happened over a live field, while the database
        is still open. A stop with nothing running is not an event worth
        reading about, so the quiet ones (boot, crash-restart) stay out of the
        log the console shows."""
        slugs = _live_slugs()
        if not slugs and report.get("drained"):
            return
        store.add_audit("system", "engine_stop", None, details_json=json.dumps({
            "commit": engine_build.build_info().get("commit"),
            "drained": bool(report.get("drained")),
            "drain_s": report.get("seconds"),
            "busy": report.get("busy") or {},
            "live": len(slugs),
            "live_competitions": slugs,
        }))

    httpd = None
    sweep_thread = threading.Thread(target=_sweep_loop, name="huitz-sweep",
                                    daemon=True)
    try:
        for failure in preload_engine_modules():
            print(f"engine module preload: {failure}", file=sys.stderr)

        # Bound first, then do the slow part of starting. Until serve_forever
        # returns nothing is accepted, so the kernel's accept queue carries
        # whoever arrived while the scenario folder was being synced: a box
        # check-in sees a slow connection instead of a refused one, and the
        # agent's queue-and-retry never engages.
        ctx = EngineContext(
            store=store,
            server_secret=Handler.server_secret,
            admin_token=Handler.admin_token,
            next_checkin_s=Handler.next_checkin_s,
            rate_limiter=Handler.rate_limiter,
            flash_store=Handler.flash_store,
            claims_runtime=DEFAULT_RUNTIME,
        )
        httpd = _EngineHTTPServer((bind_host, port), Handler, ssl_ctx=context,
                                  max_conns=max_conns, ctx=ctx)
        print(f"huitzilopochtli engine bound to {scheme}://{bind_host}:{port}, "
              f"syncing scenarios (db={db_path})")

        engine_record_path = os.environ.get("HUITZILOPOCHTLI_ENGINE_RECORD_PATH")
        if engine_record_path:
            record = _load_engine_record(engine_record_path)
            rubric = record.get("rubric")
            adversary = record.get("adversary", {})
            errors = scenario_mod.validate_scenario_record(rubric, adversary)
            if errors:
                raise SystemExit(
                    f"{engine_record_path} is not a valid engine record:\n  "
                    + "\n  ".join(errors)
                )
            scenario_mod.save_scenario_record(store, rubric, adversary,
                                              record.get("services", []))
            print(f"loaded scenario record from {engine_record_path}")

        for sync_error in scenario_mod.sync_box_scenarios(store):
            print(f"scenario sync: {sync_error}", file=sys.stderr)

        store.interrupt_admin_deployments()
        slugs = _live_slugs()
        if slugs:
            # Only a start that is picking live runs back up is worth the audit
            # row: a unit booting on a quiet engine, or crash-restarting, must
            # not push service noise into a log that records what happened to
            # the field.
            store.add_audit("system", "engine_start", None,
                            details_json=json.dumps({
                                "commit": engine_build.build_info().get("commit"),
                                "pid": os.getpid(),
                                "live": len(slugs),
                                "live_competitions": slugs,
                            }))
            print(f"resuming {len(slugs)} live competition(s): "
                  f"{', '.join(slugs[:8])}"
                  f"{' …' if len(slugs) > 8 else ''}")

        sweep_thread.start()
        if install_stop_handlers():
            threading.Thread(target=_stopper, args=(_STOP_EVENT, httpd),
                             name="huitz-stop", daemon=True).start()

        print(f"huitzilopochtli engine listening on {scheme}://{bind_host}:{port} (db={db_path})")
        httpd.serve_forever(poll_interval=_SERVE_POLL_S)
    except KeyboardInterrupt:
        pass
    finally:
        _STOP_EVENT.set()
        try:
            sweep_thread.join(timeout=2.0)
        except RuntimeError:
            pass  # never started: startup failed before the sweep began
        report = _drain(httpd, store, timeout=drain_timeout,
                        on_report=_note_stop)
        if not report["drained"]:
            busy = report.get("busy") or {}
            print(f"stop: {drain_timeout:g}s was not enough to settle "
                  f"({busy.get('operations', 0)} portal call(s), "
                  f"{busy.get('sweeps', 0)} sweep(s) still running); exiting — "
                  "the work resumes from the database on the next sweep",
                  file=sys.stderr)


if __name__ == "__main__":
    main()
