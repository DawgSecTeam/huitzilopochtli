"""Ranked HTTP server startup, route dispatch, and shutdown draining."""
import base64
import dataclasses
import hmac
import importlib
import ipaddress
import json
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
from http.server import BaseHTTPRequestHandler
from typing import Optional
from urllib.parse import urlsplit, parse_qs

from engine import admin_operations, auth, build as engine_build, claims, competition, leaderboard, verify_gate, web
from engine import scenario as scenario_mod
from engine import pools, warmer
from engine.events import EventBus
from engine.http_support import (
    DispatchCounted,
    _EngineHTTPServer,
    _Flash,
    _RateLimiter,
    _SAFE_HOST_RE,
    _DRAIN_RESERVE_S,
    _ENGINE_TIMEOUT_STOP_S,
    _MAX_DRAIN_TIMEOUT_S,
    DEFAULT_DRAIN_TIMEOUT_S,
    _canonical_origin,
    _csv_cell,
    _csv_time,
    _jsonable,
    _strict_json_loads,
    drain_timeout_s,
    origin_matches_public_url,
)
from engine.metrics import DEFAULT_METRICS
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


GRACEFUL_STOP = True

#: serve_forever's poll interval: the accept loop only notices a requested stop
#: when it wakes, so this is dead time on the port during a reload.
_SERVE_POLL_S = 0.2


from engine.pools import ClaimsRuntime, DEFAULT_RUNTIME
from engine.routes import AdminRoutesMixin, ApiRoutesMixin, PublicRoutesMixin


@dataclasses.dataclass(frozen=True)
class EngineContext:
    """Immutable per-server engine state attached to _EngineHTTPServer.ctx."""
    store: Optional[Store]
    server_secret: bytes = b""
    admin_token: str = ""
    next_checkin_s: int = 60
    rate_limiter: Optional["_RateLimiter"] = None
    auth_fail_limiter: Optional["_RateLimiter"] = None
    join_fail_limiter: Optional["_RateLimiter"] = None
    flash_store: Optional["_Flash"] = None
    claims_runtime: ClaimsRuntime = dataclasses.field(default_factory=lambda: DEFAULT_RUNTIME)
    event_bus: EventBus = dataclasses.field(default_factory=EventBus)


class Handler(DispatchCounted, ApiRoutesMixin, PublicRoutesMixin,
          AdminRoutesMixin, BaseHTTPRequestHandler):
    store: Store = None
    server_secret: bytes = b""
    admin_token: str = ""
    next_checkin_s: int = 60
    rate_limiter: "_RateLimiter" = None
    auth_fail_limiter: "_RateLimiter" = None
    join_fail_limiter: "_RateLimiter" = None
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
            self.auth_fail_limiter = ctx.auth_fail_limiter
            self.join_fail_limiter = ctx.join_fail_limiter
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
        # ``same-origin``, not ``no-referrer``: under no-referrer Chromium
        # sends ``Origin: null`` on same-origin form POST navigations, which
        # _same_origin_post then rejects as cross-site -- every browser form
        # (join, login, logout, admin actions) would 403.  same-origin still
        # sends no Referer to cross-origin targets (e.g. the Guacamole
        # console link) and attackers' cross-site POSTs keep their own
        # Origin, which the same-origin check rejects.
        self.send_header("Referrer-Policy", "same-origin")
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
        return origin_matches_public_url(self.headers)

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
        self.send_header("Referrer-Policy", "same-origin")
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

    def _admin_basic_auth_gate(self) -> bool:
        """Rate-limit and audit failed HTTP Basic admin auth.

        The login form is rate-limited and audited, but browsers also attach
        cached Basic credentials to every request, and that header path had no
        failure handling at all: unlimited password guessing with no audit
        rows. Token and session auth are honored first (same order as
        _admin_actor) so a valid cookie is never locked out by stale cached
        Basic credentials. Returns True when the request was answered here
        (429); otherwise the request falls through to the normal auth flow.
        """
        if self.admin_token:
            token = self.headers.get("X-HUITZILOPOCHTLI-Admin-Token")
            if token is not None and hmac.compare_digest(
                    self.admin_token.encode("utf-8"),
                    token.encode("latin-1", "replace")):
                return False
        if auth.session_from_cookie(
                self.store, self.headers.get("Cookie", "")) is not None:
            return False
        basic = auth.parse_basic(self.headers.get("Authorization", ""))
        if basic is None or auth.check_credentials(*basic):
            return False
        limiter = getattr(self, "auth_fail_limiter", None)
        allowed = (limiter.allow(self._client_ip(), "admin-basic-fail")
                   if limiter is not None else True)
        if allowed:
            # Audit while the bucket has room; past it the 429 (and the rate
            # metric) is the signal, and the audit log would otherwise flood.
            self.store.add_audit(
                "admin", "admin_basic_auth_failed", None, None,
                details_json=json.dumps({"username": basic[0][:60]}),
                remote_addr=(self.client_address[0]
                             if self.client_address else None))
            return False
        DEFAULT_METRICS.record_rate_limited()
        self._send_json(429, {"error": "too many failed admin sign-in attempts; "
                                       "retry later"})
        return True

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
        if path.startswith("/admin") and self._admin_basic_auth_gate():
            return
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
                "live": len(live),
                # The installer compares started_at before and after restarting the service.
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
        if (path in ("/admin/api/scenarios", "/admin/api/audit",
                     "/admin/api/audit/verify")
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
        if path == "/admin/api/metrics":
            ok, _actor, _session, _via = self._admin_actor()
            if not ok:
                self._send_json(403, {"error": "admin authentication required"})
                return
            srv = getattr(self, "server", None)
            in_flight = srv.requests_in_flight() if hasattr(srv, "requests_in_flight") else 0
            max_conns = getattr(srv, "max_conns", 0)
            bus = getattr(self, "event_bus", None)
            sse_subs = bus.subscriber_count() if bus is not None else 0
            live_comps = None
            if self.store is not None:
                try:
                    live_comps = sum(
                        1 for c in self.store.list_competitions() if c.status == "live"
                    )
                except Exception:
                    live_comps = None
            self._send_json(200, DEFAULT_METRICS.snapshot(
                verify_limit=verify_gate.limit(),
                requests_in_flight=in_flight,
                max_conns=max_conns,
                sse_subscribers=sse_subs,
                live_competitions=live_comps,
            ))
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
                self._send_json(200, warmer.warm_status(comp.id))
                return
            if path.endswith("/pool"):
                self._send_json(200, pools.pool_details(self.store, comp))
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
        DEFAULT_METRICS.record_rate_limited()
        self._send_json(429, {"error": "rate limited; retry later", "last_seq": None})
        return True

    def do_POST(self):
        parts = urlsplit(self.path)
        path = parts.path
        # Every admin POST (form actions and JSON API alike) must be
        # same-origin: browsers attach cached basic-auth credentials to
        # cross-site requests, and token/basic auth skip the CSRF token, so
        # this check is the CSRF defense for those auth paths.  Requests
        # with no Origin/Sec-Fetch-Site headers (curl, server-to-server)
        # pass -- browsers always send at least one on POST navigations.
        if path.startswith("/admin") and not self._same_origin_post():
            self._send_json(403, {"error": "cross-site request refused"})
            return
        if path.startswith("/admin") and self._admin_basic_auth_gate():
            return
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


def _is_loopback_bind(host: str) -> bool:
    """True when the bind address can only ever face the local machine.

    All of 127.0.0.0/8 is loopback (RFC 1122) and ``::1`` is the IPv6
    loopback. Wildcard binds (``0.0.0.0``, ``::``) and any specific external
    address are NOT loopback.
    """
    if not host:
        return False
    host = host.strip().lower()
    if host in ("localhost", "::1"):
        return True
    return host.startswith("127.")


def _enforce_tls_for_bind(bind_host: str, tls_cert: Optional[str],
                          tls_key: Optional[str]) -> None:
    """Refuse to serve plaintext HTTP on a non-loopback bind (#141/#102).

    A missing cert/key pair is tolerated on loopback, or when the operator
    explicitly opts out with HUITZILOPOCHTLI_ALLOW_PLAINTEXT=1; anything else
    fails startup instead of silently exposing check-in traffic (box
    signatures, score responses, directives) on the network.
    """
    if tls_cert and tls_key:
        return
    if _is_loopback_bind(bind_host):
        return
    if os.environ.get("HUITZILOPOCHTLI_ALLOW_PLAINTEXT") == "1":
        print(
            "WARNING: HUITZILOPOCHTLI_ALLOW_PLAINTEXT=1; serving plaintext HTTP "
            f"on non-loopback bind {bind_host}",
            file=sys.stderr,
        )
        return
    raise RuntimeError(
        f"refusing to bind {bind_host} without TLS: set HUITZILOPOCHTLI_TLS_CERT "
        "and HUITZILOPOCHTLI_TLS_KEY, bind to a loopback address, or set "
        "HUITZILOPOCHTLI_ALLOW_PLAINTEXT=1 to explicitly allow plaintext"
    )


def _build_tls_context(tls_cert: Optional[str], tls_key: Optional[str],
                       tls_client_ca: str = "") -> Optional[ssl.SSLContext]:
    """Build the server TLS context, or None for a plaintext listener.

    H-02 origin authentication: when ``tls_client_ca`` is set, only clients
    presenting a certificate signed by that CA may connect — e.g. an edge
    proxy (Cloudflare Access / mTLS) in front of the engine — so reaching the
    origin port directly no longer bypasses the edge controls. Loopback
    health checks then need a client certificate too. mTLS requires a
    cert/key pair; setting the CA without one refuses startup.
    """
    if not (tls_cert and tls_key):
        if tls_client_ca:
            raise RuntimeError(
                "HUITZILOPOCHTLI_TLS_CLIENT_CA requires HUITZILOPOCHTLI_TLS_CERT "
                "and HUITZILOPOCHTLI_TLS_KEY (mTLS needs a TLS listener)")
        return None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls_cert, tls_key)
    if tls_client_ca:
        context.load_verify_locations(cafile=tls_client_ca)
        context.verify_mode = ssl.CERT_REQUIRED
    return context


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
    # Dedicated, much tighter buckets for credential-guessing failures. The
    # global bucket is sized for check-in floods (600/min), which would give a
    # password or join-code guesser ten attempts per second; these are sized
    # for human typo rates instead.
    try:
        auth_fail_rate = int(os.environ.get("HUITZILOPOCHTLI_ADMIN_AUTH_FAIL_PER_MIN", "6"))
        auth_fail_burst = int(os.environ.get("HUITZILOPOCHTLI_ADMIN_AUTH_FAIL_BURST", "5"))
        join_fail_rate = int(os.environ.get("HUITZILOPOCHTLI_JOIN_FAIL_PER_MIN", "12"))
        join_fail_burst = int(os.environ.get("HUITZILOPOCHTLI_JOIN_FAIL_BURST", "10"))
    except ValueError:
        auth_fail_rate, auth_fail_burst = 6, 5
        join_fail_rate, join_fail_burst = 12, 10
    Handler.auth_fail_limiter = _RateLimiter(auth_fail_rate, max(1, auth_fail_burst))
    Handler.join_fail_limiter = _RateLimiter(join_fail_rate, max(1, join_fail_burst))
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
    tls_client_ca = os.environ.get("HUITZILOPOCHTLI_TLS_CLIENT_CA", "").strip()
    scheme = "http"
    context = _build_tls_context(tls_cert, tls_key, tls_client_ca)
    if context is not None:
        scheme = "https"
    else:
        _enforce_tls_for_bind(bind_host, tls_cert, tls_key)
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
        # Retry pending competition work immediately after startup.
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
                pools.evict_stale_caches()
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

        # Bind before syncing scenarios so incoming connections can queue during startup.
        ctx = EngineContext(
            store=store,
            server_secret=Handler.server_secret,
            admin_token=Handler.admin_token,
            next_checkin_s=Handler.next_checkin_s,
            rate_limiter=Handler.rate_limiter,
            auth_fail_limiter=Handler.auth_fail_limiter,
            join_fail_limiter=Handler.join_fail_limiter,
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
