"""Bounded-concurrency signature verification: vendored pure-Python Ed25519
spends seconds of GIL-held CPU per verify, so an uncapped flood pins every
worker. A saturated gate returns None; callers map that to 503 (transient)."""
import os
import threading
import time
from typing import Optional

from common.crypto import signing

_GATE = threading.BoundedSemaphore(
    int(os.environ.get("HUITZILOPOCHTLI_MAX_VERIFY", "4"))
)
_HOLD_S = max(0.0, float(os.environ.get("HUITZILOPOCHTLI_VERIFY_HOLD_S", "0") or 0))


def verify(public_key: bytes, msg: bytes, sig: bytes) -> Optional[bool]:
    """signing.verify, or None when too many verifies are already running."""
    if not _GATE.acquire(blocking=False):
        return None
    try:
        if _HOLD_S > 0:
            time.sleep(_HOLD_S)
        return signing.verify(public_key, msg, sig)
    finally:
        _GATE.release()
