"""Bounded-concurrency signature verification: vendored pure-Python Ed25519
spends seconds of GIL-held CPU per verify, so an uncapped flood pins every
worker. A saturated gate returns None; callers map that to 503 (transient)."""
import os
import threading
import time
from typing import Optional

from common.crypto import signing
from engine.metrics import DEFAULT_METRICS

_MAX_VERIFY = int(os.environ.get("HUITZILOPOCHTLI_MAX_VERIFY", "4"))
_GATE = threading.BoundedSemaphore(_MAX_VERIFY)
_HOLD_S = max(0.0, float(os.environ.get("HUITZILOPOCHTLI_VERIFY_HOLD_S", "0") or 0))


def limit() -> int:
    """Configured concurrency cap for signature verification."""
    return _MAX_VERIFY


def verify(public_key: bytes, msg: bytes, sig: bytes) -> Optional[bool]:
    """signing.verify, or None when too many verifies are already running."""
    if not _GATE.acquire(blocking=False):
        DEFAULT_METRICS.record_verify_saturated()
        return None
    t0 = time.monotonic()
    DEFAULT_METRICS.record_verify_start()
    try:
        if _HOLD_S > 0:
            time.sleep(_HOLD_S)
        return signing.verify(public_key, msg, sig)
    finally:
        DEFAULT_METRICS.record_verify_end((time.monotonic() - t0) * 1000.0)
        _GATE.release()
