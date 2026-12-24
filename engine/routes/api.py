"""Machine-to-machine JSON API routes (/join, /enroll, /checkin, admin API)."""
import dataclasses
import enum
import hashlib
import json
import math
import secrets
import sys
import time

from common import canon
from common.schema import Bundle
from engine import competition, enrollment, scenario as scenario_mod
from engine.checkin import CheckinError, handle_checkin
from engine.enrollment import EnrollError
from engine.metrics import DEFAULT_METRICS


def _jsonable(obj):
    """Turn dataclasses / enums into JSON-serializable primitives."""
    if isinstance(obj, enum.Enum):
        return obj.value
    if dataclasses.is_dataclass(obj):
        return {k: _jsonable(v) for k, v in dataclasses.asdict(obj).items()}
    if isinstance(obj, list):
        return [_jsonable(i) for i in obj]
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    return obj


def _canonical_object(body):
    """Parse the exact NFC-normalized value used for verification and storage."""
    return json.loads(canon.canonicalize(body).decode("utf-8"))


class ApiRoutesMixin:
    """Wire-protocol and admin JSON API endpoints."""

    def _handle_admin_upload_scenario(self):
        """JSON-only scenario import, kept for tooling; uploads only seed the serving
        cache (the admin picker lists the box folder exclusively)."""
        ok, status, msg = self._admin_authorized()
        if not ok:
            self._send_json(status, {"error": msg})
            return
        try:
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValueError("body must be an object")
            rubric = body["rubric"]
            adversary = body.get("adversary", {})
            if not isinstance(rubric, dict):
                raise ValueError("rubric must be an object")
            if not isinstance(adversary, dict):
                raise ValueError("adversary must be an object")
            scenario_name = rubric["scenario_name"]
            scenario_version = rubric["scenario_version"]
        except Exception:
            self._send_json(
                400,
                {"error": "malformed body; expected engine_record.json shape "
                          "{rubric: {..., scenario_name, scenario_version}, "
                          "adversary: {...}}"},
            )
            return
        errors = scenario_mod.validate_scenario_record(
            rubric, adversary, body.get("services", []), body.get("pool"))
        if errors:
            self._send_json(400, {"error": "invalid scenario record", "details": errors})
            return
        try:
            services = body.get("services", [])
            pool = body.get("pool")
            scenario_mod.save_scenario_record(self.store, rubric, adversary,
                                              services,
                                              pool if isinstance(pool, dict) and pool
                                              else None)
        except Exception:
            print("ERROR: could not persist scenario record", file=sys.stderr)
            self._send_json(500, {"error": "could not persist scenario record"})
            return
        self.store.add_audit(
            "admin", "scenario_upload", None, None,
            details_json=json.dumps({"scenario_name": scenario_name,
                                      "scenario_version": scenario_version}),
            remote_addr=(self.client_address[0]
                         if self.client_address else None))
        self._send_json(200, {"ok": True, "scenario_name": scenario_name,
                              "scenario_version": scenario_version})


    def _handle_join(self):
        try:
            body = self._read_json_body()
        except Exception:
            self._send_json(400, {"error": "malformed JSON body"})
            return
        if not isinstance(body, dict):
            self._send_json(400, {"error": "malformed JSON body"})
            return
        try:
            body = _canonical_object(body)
        except (TypeError, ValueError, UnicodeError):
            self._send_json(400, {"error": "malformed JSON body"})
            return
        sig = self._sig_header()
        if self._box_header_mismatches(body.get("box_id")):
            self._send_json(400, {"error": "X-HUITZILOPOCHTLI-Box does not match body box_id"})
            return
        status, payload = competition.handle_join(
            self.store, body, sig, self.server_secret,
            next_checkin_s=self.next_checkin_s,
            remote_addr=self.client_address[0] if self.client_address else None)
        if status == 200:
            player = self.store.get_player_by_box(body.get("box_id", ""))
            self.store.add_audit(
                "system", "box_join",
                competition_id=player.competition_id if player is not None else None,
                player_id=player.player_id if player is not None else payload.get("player_id"),
                details_json=json.dumps(
                    {"box_id": body.get("box_id"), "player_id": payload.get("player_id")}),
                remote_addr=self.client_address[0] if self.client_address else None)
            self._notify_score(
                player.competition_id if player is not None else None,
                reason="join",
                box_id=body.get("box_id"),
            )
        else:
            print(f"join rejected ({status}): box={body.get('box_id')!r} "
                  f"scenario={body.get('scenario_name')!r} "
                  f"error={payload.get('error')!r}", flush=True)
            # Failed join attempts are credential guessing (the join code is
            # the only secret at join time): audit them, and answer 429 once a
            # source exhausts its small failure budget. Successful joins never
            # touch this bucket, so legitimate prebind flows are unaffected.
            limiter = getattr(self, "join_fail_limiter", None)
            allowed = (limiter.allow(self._client_ip(), "join-fail")
                       if limiter is not None else True)
            if not allowed:
                DEFAULT_METRICS.record_rate_limited()
                self._send_json(429, {"error": "too many failed join attempts; "
                                               "retry later"})
                return
            self.store.add_audit(
                "system", "join_rejected", None, None,
                details_json=json.dumps({
                    "box_id": str(body.get("box_id"))[:128],
                    "status": status,
                    "error": str(payload.get("error"))[:120]}),
                remote_addr=(self.client_address[0]
                             if self.client_address else None))
        self._send_json(status, payload)

    def _handle_enroll(self):
        try:
            body = self._read_json_body()
        except Exception:
            self._send_json(400, {"error": "malformed JSON body"})
            return
        if not isinstance(body, dict):
            self._send_json(400, {"error": "malformed JSON body"})
            return
        try:
            body = _canonical_object(body)
        except (TypeError, ValueError, UnicodeError):
            self._send_json(400, {"error": "malformed JSON body"})
            return
        sig = self._sig_header()
        if self._box_header_mismatches(body.get("box_id")):
            self._send_json(400, {"error": "X-HUITZILOPOCHTLI-Box does not match body box_id"})
            return
        try:
            result = enrollment.handle_enroll(
                self.store, body, sig, next_checkin_s=self.next_checkin_s,
                remote_addr=self.client_address[0] if self.client_address else None)
        except EnrollError as e:
            self._send_json(e.status_code, {"error": e.message})
            return
        self._send_json(200, result)

    def _handle_checkin(self):
        try:
            body = self._read_json_body()
        except Exception:
            self._send_json(400, {"error": "malformed JSON body", "last_seq": None})
            return
        try:
            body = _canonical_object(body)
            bundle = Bundle.from_dict(body)
        except Exception:
            self._send_json(400, {"error": "malformed bundle", "last_seq": None})
            return
        sig = self._sig_header()
        if self._box_header_mismatches(bundle.box_id):
            self._send_json(
                400, {"error": "X-HUITZILOPOCHTLI-Box does not match body box_id",
                      "last_seq": None},
            )
            return

        t0 = time.monotonic()
        try:
            response = handle_checkin(
                self.store, bundle, sig, None, self.server_secret, None,
                next_checkin_s=self.next_checkin_s,
                remote_addr=self.client_address[0] if self.client_address else None,
            )
        except CheckinError as e:
            DEFAULT_METRICS.record_checkin(False, (time.monotonic() - t0) * 1000.0)
            self._send_json(
                e.status_code, {"error": e.message, "last_seq": e.last_seq}
            )
            return
        except Exception as e:
            DEFAULT_METRICS.record_checkin(False, (time.monotonic() - t0) * 1000.0)
            # The 500 body stays generic: the exception text can carry rubric
            # content (§2.4).
            print(f"ERROR: check-in for box {bundle.box_id!r} failed: {e!r}",
                  file=sys.stderr)
            self._send_json(
                500, {"error": "internal error during check-in", "last_seq": None}
            )
            return
        DEFAULT_METRICS.record_checkin(True, (time.monotonic() - t0) * 1000.0)
        player = self.store.get_player_by_box(bundle.box_id)
        self._notify_score(
            player.competition_id if player is not None else None,
            reason="checkin",
            box_id=bundle.box_id,
        )
        self._send_json(200, response)

    def _handle_admin_create_token(self):
        ok, status, msg = self._admin_authorized()
        if not ok:
            self._send_json(status, {"error": msg})
            return
        # Resolve the concrete actor as well as the coarse authorization result;
        # audit records must identify the token, session user, or Basic user.
        ok, actor, _session, _via_header = self._admin_actor()
        if not ok:
            self._send_json(403, {"error": "bad admin token or credentials"})
            return
        try:
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValueError("body must be an object")
            scenario_name = body["scenario_name"]
            if not isinstance(scenario_name, str) or not scenario_name.strip():
                raise ValueError("scenario_name must be a non-empty string")
            ttl_s = body.get("ttl_s", 3600)
            # json.loads accepts NaN/Infinity: Infinity would mint a token that
            # never expires, NaN would break the NOT NULL insert.
            if (isinstance(ttl_s, bool) or not isinstance(ttl_s, (int, float))
                    or not math.isfinite(ttl_s) or ttl_s <= 0):
                raise ValueError("ttl_s must be a positive finite number")
            expires_at = time.time() + ttl_s
        except Exception:
            self._send_json(400, {"error": "malformed body; expected {scenario_name, ttl_s?: number}"})
            return
        token = secrets.token_urlsafe(32)
        details = {
            "scenario_name": scenario_name,
            "ttl_s": ttl_s,
            "expires_at": expires_at,
            "token_id_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
        }
        with self.store.atomic():
            self.store.create_token(token, scenario_name, expires_at)
            self.store.add_audit(
                actor or "admin", "token_issue", details_json=json.dumps(details),
                remote_addr=self.client_address[0] if self.client_address else None,
            )
        self._send_json(
            200, {"token": token, "scenario_name": scenario_name, "expires_at": expires_at}
        )



