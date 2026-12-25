"""Tamper-evidence and retention helpers for the engine audit log (H-07).

Every audit row carries an HMAC-SHA256 chain mac computed over the previous
row's mac and its own canonical content, so content edits, insertions, and
mid-chain deletions made directly against the database file are detectable
through ``Store.verify_audit_chain``. The chain key comes from
``HUITZILOPOCHTLI_AUDIT_KEY`` when set, otherwise from a generated key
persisted in ``engine_meta`` (see ``Store._audit_chain_key``); the installer
generates an env key on fresh hosts so the key material lives outside the
database file.

The chain cannot detect truncation of the newest rows (no external anchor);
it detects every modification of retained rows and any gap in the middle.
"""
import hashlib
import hmac
import json
import os

#: prev_mac of the first chained row. Verification also treats the oldest
#: retained row as an anchor with this value, because a retention trim removes
#: the chain prefix along with the trimmed rows.
GENESIS_MAC = "0" * 64

#: Default audit_log bound (H-07). Check-ins write one audit row each, so an
#: unbounded table grows without limit; the bound keeps the newest rows and
#: trims the oldest. Overridable with HUITZILOPOCHTLI_AUDIT_RETENTION;
#: malformed values fall back to this default.
DEFAULT_AUDIT_RETENTION = 100_000


def audit_retention() -> int:
    """The audit_log retention bound; never below 1, default on malformed env."""
    try:
        return max(1, int(os.environ.get(
            "HUITZILOPOCHTLI_AUDIT_RETENTION", str(DEFAULT_AUDIT_RETENTION))))
    except ValueError:
        return DEFAULT_AUDIT_RETENTION


def trim_slack(bound: int) -> int:
    """Hysteresis above the retention bound before the oldest rows are trimmed,
    so trimming happens in batches instead of on every insert."""
    return max(1, bound // 20)


def canonical_payload(ts, actor, action, competition_id, player_id,
                      details_json, remote_addr) -> bytes:
    """Deterministic serialization of one row's chained content.

    Floats serialize via repr (shortest round-trip), so the same stored values
    produce the same bytes across processes and restarts. The mac covers the
    stored strings exactly as written, which is what verification recomputes.
    """
    return json.dumps(
        [ts, actor, action, competition_id, player_id, details_json, remote_addr],
        ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def chain_mac(key: bytes, prev_mac: str, ts, actor, action, competition_id,
              player_id, details_json, remote_addr) -> str:
    """HMAC-SHA256 over the previous row's mac and this row's content."""
    return hmac.new(
        key,
        prev_mac.encode("ascii") + b"|" + canonical_payload(
            ts, actor, action, competition_id, player_id, details_json,
            remote_addr),
        hashlib.sha256).hexdigest()
