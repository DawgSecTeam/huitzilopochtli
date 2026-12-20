"""POST /enroll handler logic. See architecture.md §9.6, §14.1."""
import base64
import hashlib
import json
import time
from typing import Optional

from common import canon
from common.version import AGENT_VERSION
from engine import verify_gate
from engine.store import Store
from engine.wire import (
    WireError,
    agent_version_compatible as _agent_version_compatible,
    is_valid_sqlite_int,
)


DEFAULT_CHECKIN_INTERVAL_S = 60

_REQUIRED_FIELDS = {
    "enrollment_token": str,
    "box_id": str,
    "public_key": str,
    "agent_version": str,
    "scenario_name": str,
    "scenario_version": int,
}


class EnrollError(WireError):
    """Raised for rejected enroll requests; carries HTTP status and message."""

    def __init__(self, status_code: int, message: str):
        super().__init__(status_code, message)


def handle_enroll(store: Store, body: dict, sig: bytes,
                  next_checkin_s: int = DEFAULT_CHECKIN_INTERVAL_S,
                  remote_addr: Optional[str] = None) -> dict:
    """Verify the canonical request, then atomically consume its token, create
    the box, and record the successful enrollment."""
    try:
        canonical_bytes = canon.canonicalize(body)
        body = json.loads(canonical_bytes.decode("utf-8"))
    except Exception as exc:
        raise EnrollError(400, "malformed body: canonicalization failed") from exc
    if not isinstance(body, dict):
        raise EnrollError(400, "malformed body: expected a JSON object")
    for key, expected_type in _REQUIRED_FIELDS.items():
        if key not in body:
            raise EnrollError(400, f"malformed body: missing {key}")
        if key == "scenario_version":
            if isinstance(body[key], bool) or not isinstance(body[key], int):
                raise EnrollError(400, "malformed body: scenario_version has wrong type")
            if not is_valid_sqlite_int(body[key]):
                raise EnrollError(400, "malformed body: scenario_version out of range")
        elif not isinstance(body[key], expected_type):
            raise EnrollError(400, f"malformed body: {key} has wrong type")
    if not body["box_id"] or len(body["box_id"]) > 128:
        raise EnrollError(400, "malformed body: box_id length out of range")
    if not _agent_version_compatible(body["agent_version"]):
        raise EnrollError(
            400,
            f"incompatible agent_version {body['agent_version']!r} "
            f"(engine expects major version {AGENT_VERSION.split('.')[0]})",
        )

    try:
        public_key = base64.b64decode(body["public_key"], validate=True)
    except Exception:
        raise EnrollError(400, "malformed body: public_key is not valid base64")

    token = store.get_token(body["enrollment_token"])
    if token is None:
        raise EnrollError(400, "unknown token")
    if token["consumed_at"] is not None:
        raise EnrollError(409, "token already consumed")
    if token["expires_at"] < time.time():
        raise EnrollError(410, "token expired")

    try:
        signature_ok = verify_gate.verify(public_key, canonical_bytes, sig)
    except Exception:
        signature_ok = False
    if signature_ok is None:
        raise EnrollError(503, "engine busy verifying signatures; retry")
    if not signature_ok:
        raise EnrollError(403, "bad signature")

    with store.atomic():
        status = store.enroll_box_atomic(
            body["enrollment_token"],
            body["box_id"],
            body["public_key"],
            body["scenario_name"],
            body["scenario_version"],
        )
        if status == "unknown_token":
            raise EnrollError(400, "unknown token")
        if status == "scenario_mismatch":
            raise EnrollError(400, "scenario_name does not match the token's scenario")
        if status == "already_consumed":
            raise EnrollError(409, "token already consumed")
        if status == "duplicate_box":
            raise EnrollError(409, "box_id already enrolled")
        if status == "expired":
            raise EnrollError(410, "token expired")
        if status != "ok":
            raise EnrollError(400, f"enrollment failed: {status}")
        store.add_audit(
            "system", "enroll",
            details_json=json.dumps({
                "box_id": body["box_id"],
                "token_id_hash": hashlib.sha256(
                    body["enrollment_token"].encode("utf-8")).hexdigest(),
                "agent_version": body["agent_version"],
                "scenario_name": body["scenario_name"],
                "scenario_version": body["scenario_version"],
            }),
            remote_addr=remote_addr,
        )

    return {
        "ok": True,
        "box_id": body["box_id"],
        "checkin_interval_s": max(1, int(next_checkin_s)),
    }
