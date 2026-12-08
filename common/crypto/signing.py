"""Thin sign/verify wrapper over Ed25519. See architecture.md §7.

Callers should import ONLY this module, never common.crypto.ed25519 directly,
so the implementation can be swapped without touching callers.

Uses ``cryptography`` (OpenSSL/C) when installed for >100x faster verification
on the engine and dev hosts, falling back transparently to the vendored
pure-Python ``common.crypto.ed25519`` so ``agent.pyz`` remains 100% stdlib-only.
Set ``HUITZILOPOCHTLI_PURE_PYTHON_CRYPTO=1`` to force the pure-Python backend.
"""

import os

from common.crypto import ed25519

try:
    from cryptography.exceptions import InvalidSignature as _InvalidSignature
    from cryptography.hazmat.primitives import serialization as _serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey as _Ed25519PrivateKey,
        Ed25519PublicKey as _Ed25519PublicKey,
    )
    _HAS_CRYPTOGRAPHY = True
except Exception:
    _InvalidSignature = Exception
    _serialization = None
    _Ed25519PrivateKey = None
    _Ed25519PublicKey = None
    _HAS_CRYPTOGRAPHY = False

# The 8 pure-torsion (small-order) point encodings on Ed25519 (order dividing 8).
# OpenSSL's Ed25519 verifier does not reject all small-order points by default;
# rejecting them up-front preserves parity with common/crypto/ed25519.py.
_SMALL_ORDER_POINTS = frozenset({
    # Order 1 (identity)
    bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000"),
    # Order 2: (0, -1)
    bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    # Order 4: (+/-sqrt(-1), 0)
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000080"),
    # Order 8 (4 points)
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
})

_Q = ed25519.q
_L = ed25519.l


def _use_native() -> bool:
    if not _HAS_CRYPTOGRAPHY:
        return False
    return os.environ.get("HUITZILOPOCHTLI_PURE_PYTHON_CRYPTO", "").strip() not in (
        "1", "true", "yes", "on",
    )


def backend_name() -> str:
    """Return the active Ed25519 backend name ('cryptography' or 'pure-python')."""
    return "cryptography" if _use_native() else "pure-python"


def _is_canonical_point_bytes(raw: bytes) -> bool:
    if len(raw) != 32:
        return False
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    return y < _Q


def keypair() -> tuple:
    """Return (private_key: bytes, public_key: bytes)."""
    if _use_native():
        priv_bytes = os.urandom(32)
        pub_bytes = public_key_from_private(priv_bytes)
        return priv_bytes, pub_bytes
    return ed25519.keypair()


def sign(private_key: bytes, msg_bytes: bytes) -> bytes:
    """Sign canonical message bytes (see common.canon.canonicalize)."""
    if _use_native():
        if not isinstance(private_key, (bytes, bytearray)) or len(private_key) != 32:
            raise ValueError("private_key must be 32 bytes")
        key = _Ed25519PrivateKey.from_private_bytes(bytes(private_key))
        return key.sign(bytes(msg_bytes))
    return ed25519.sign(private_key, msg_bytes)


def verify(public_key: bytes, msg_bytes: bytes, sig: bytes) -> bool:
    """Verify a signature over canonical message bytes."""
    if _use_native():
        if (
            not isinstance(public_key, (bytes, bytearray))
            or not isinstance(sig, (bytes, bytearray))
            or not isinstance(msg_bytes, (bytes, bytearray))
        ):
            return False
        pk = bytes(public_key)
        s = bytes(sig)
        if len(pk) != 32 or len(s) != 64:
            return False
        r_bytes = s[:32]
        if (
            not _is_canonical_point_bytes(pk)
            or not _is_canonical_point_bytes(r_bytes)
            or pk in _SMALL_ORDER_POINTS
            or r_bytes in _SMALL_ORDER_POINTS
        ):
            return False
        s_int = int.from_bytes(s[32:], "little")
        if s_int >= _L:
            return False
        try:
            pub = _Ed25519PublicKey.from_public_bytes(pk)
            pub.verify(s, bytes(msg_bytes))
            return True
        except Exception:
            return False
    return ed25519.verify(public_key, msg_bytes, sig)


def public_key_from_private(private_key: bytes) -> bytes:
    """Re-derive the public key from a private key. Used by the authoring
    toolchain to emit a distributable verification artifact."""
    if _use_native():
        if not isinstance(private_key, (bytes, bytearray)) or len(private_key) != 32:
            raise ValueError("private_key must be 32 bytes")
        key = _Ed25519PrivateKey.from_private_bytes(bytes(private_key))
        return key.public_key().public_bytes(
            encoding=_serialization.Encoding.Raw,
            format=_serialization.PublicFormat.Raw,
        )
    return ed25519.public_key_from_private(private_key)
