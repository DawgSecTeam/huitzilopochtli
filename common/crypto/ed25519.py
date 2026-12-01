"""Vendored pure-Python Ed25519. See architecture.md §7.

Transliterated to Python 3 from the public-domain reference implementation by
Bernstein, Duif, Lange, Schwabe and Yang (https://ed25519.cr.yp.to/python/
ed25519.py); field arithmetic, point representation and algorithms unchanged.
Same public-domain status as the reference.

NOTE: like the reference implementation this code is NOT constant-time; it
signs with long-term box keys (§7 pins it anyway for portability). Risk
scales with who can run timed code on the box — accepted per §7.

Do not modify the arithmetic below; it is pinned to the reference above.
Public surface (used only by signing.py): keypair(), sign(), verify().
"""

import functools
import hashlib
import os


b = 256
q = 2 ** 255 - 19
l = 2 ** 252 + 27742317777372353535851937790883648493


def H(m):
    return hashlib.sha512(m).digest()


def expmod(base, e, m):
    return pow(base, e, m)


def inv(x):
    return expmod(x, q - 2, q)


d = -121665 * inv(121666) % q
_2d = (2 * d) % q
I = expmod(2, (q - 1) // 4, q)


def xrecover(y):
    xx = (y * y - 1) * inv(d * y * y + 1)
    x = expmod(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0:
        x = (x * I) % q
    if x % 2 != 0:
        x = q - x
    return x


By = 4 * inv(5)
Bx = xrecover(By)
B = [Bx % q, By % q]


def edwards(P, Q):
    x1 = P[0]
    y1 = P[1]
    x2 = Q[0]
    y2 = Q[1]
    x3 = (x1 * y2 + x2 * y1) * inv(1 + d * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * inv(1 - d * x1 * x2 * y1 * y2)
    return [x3 % q, y3 % q]


def _ext_add(P, Q):
    """Extended Twisted Edwards addition (RFC 8032 §5.1.4): zero inversions."""
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = (Y1 - X1) * (Y2 - X2) % q
    B_ = (Y1 + X1) * (Y2 + X2) % q
    C = T1 * _2d * T2 % q
    D = Z1 * 2 * Z2 % q
    E = B_ - A
    F = D - C
    G = D + C
    H_ = B_ + A
    return (E * F % q, G * H_ % q, F * G % q, E * H_ % q)


def _ext_dbl(P):
    """Extended Twisted Edwards doubling (RFC 8032 §5.1.4): zero inversions."""
    X1, Y1, Z1, _ = P
    A = X1 * X1 % q
    B_ = Y1 * Y1 % q
    C = 2 * Z1 * Z1 % q
    H_ = A + B_
    xys = (X1 + Y1)
    E = H_ - xys * xys % q
    G = A - B_
    F = C + G
    return (E * F % q, G * H_ % q, F * G % q, E * H_ % q)


def _scalarmult_ext(P, e):
    if e == 0:
        return (0, 1, 1, 0)
    px = P[0] % q
    py = P[1] % q
    base = (px, py, 1, (px * py) % q)
    acc = (0, 1, 1, 0)
    k = e
    while k > 0:
        if k & 1:
            acc = _ext_add(acc, base)
        k >>= 1
        if k:
            base = _ext_dbl(base)
    return acc


def scalarmult(P, e):
    if e == 0:
        return [0, 1]
    X, Y, Z, _ = _scalarmult_ext(P, e)
    zinv = inv(Z)
    return [(X * zinv) % q, (Y * zinv) % q]


def encodeint(y):
    bits = [(y >> i) & 1 for i in range(b)]
    return bytes(
        bytearray(
            sum([bits[i * 8 + j] << j for j in range(8)]) for i in range(b // 8)
        )
    )


def encodepoint(P):
    x = P[0]
    y = P[1]
    bits = [(y >> i) & 1 for i in range(b - 1)] + [x & 1]
    return bytes(
        bytearray(
            sum([bits[i * 8 + j] << j for j in range(8)]) for i in range(b // 8)
        )
    )


def bit(h, i):
    return (h[i // 8] >> (i % 8)) & 1


def _check_private_key(sk) -> bytes:
    if not isinstance(sk, (bytes, bytearray)) or len(sk) != b // 8:
        raise ValueError("private-key length is wrong (expected 32-byte seed)")
    return bytes(sk)


def publickey(sk):
    sk = _check_private_key(sk)
    h = H(sk)
    a = 2 ** (b - 2) + sum(2 ** i * bit(h, i) for i in range(3, b - 2))
    A = scalarmult(B, a)
    return encodepoint(A)


def Hint(m):
    h = H(m)
    return sum(2 ** i * bit(h, i) for i in range(2 * b))


def signature(m, sk, pk):
    sk = _check_private_key(sk)
    h = H(sk)
    a = 2 ** (b - 2) + sum(2 ** i * bit(h, i) for i in range(3, b - 2))
    r = Hint(h[b // 8 : b // 4] + m) % l
    R = scalarmult(B, r)
    S = (r + Hint(encodepoint(R) + pk + m) * a) % l
    return encodepoint(R) + encodeint(S)


def isoncurve(P):
    x = P[0]
    y = P[1]
    return (-x * x + y * y - 1 - d * x * x * y * y) % q == 0


def decodeint(s):
    return sum(2 ** i * bit(s, i) for i in range(0, b))


def decodepoint(s):
    y = sum(2 ** i * bit(s, i) for i in range(0, b - 1))
    if y >= q:
        raise ValueError("non-canonical point encoding (y >= q)")
    x = xrecover(y)
    if x & 1 != bit(s, b - 1):
        x = q - x
    P = [x, y]
    if not isoncurve(P):
        raise ValueError("decoding point that is not on curve")
    # Reject non-canonical encodings (incl. a sign bit that does not match the
    # recovered x): without this, two byte strings decode to one point and
    # signatures become malleable.
    if encodepoint(P) != s:
        raise ValueError("non-canonical point encoding")
    return P


def _is_small_order_point(P) -> bool:
    """True for pure-torsion points (order dividing 8), including identity.

    The reference verifier never rejects these. A public key fixed at the
    identity point, paired with R = B and S = 1, satisfies [S]B = R + [h]A for
    ANY message, so enrollment's proof-of-private-key-possession would accept
    a key nobody holds. Reject them at verification.
    """
    Q = scalarmult(P, 8)
    return Q[0] % q == 0 and Q[1] % q == 1


def checkvalid(s, m, pk):
    if len(s) != b // 4:
        raise ValueError("signature length is wrong")
    if len(pk) != b // 8:
        raise ValueError("public-key length is wrong")
    R = decodepoint(s[0 : b // 8])
    A = decodepoint(pk)
    if _is_small_order_point(R):
        raise ValueError("signature R is a small-order point")
    if _is_small_order_point(A):
        raise ValueError("public key is a small-order point")
    S = decodeint(s[b // 8 : b // 4])
    if S >= l:
        raise ValueError("signature S component >= l (malleable)")
    h = Hint(encodepoint(R) + pk + m) % (8 * l)
    X1, Y1, Z1, _ = _scalarmult_ext(B, S)
    rx = R[0] % q
    ry = R[1] % q
    R_ext = (rx, ry, 1, (rx * ry) % q)
    X2, Y2, Z2, _ = _ext_add(R_ext, _scalarmult_ext(A, h))
    if (X1 * Z2 - X2 * Z1) % q != 0 or (Y1 * Z2 - Y2 * Z1) % q != 0:
        raise ValueError("signature does not pass verification")




def keypair() -> tuple:
    """Return (private_key, public_key) as raw bytes: a fresh 32-byte seed and
    the corresponding 32-byte encoded point.
    """
    private_key = os.urandom(b // 8)
    public_key = publickey(private_key)
    return private_key, public_key


@functools.lru_cache(maxsize=8)
def _cached_public_key(private_key: bytes) -> bytes:
    """Deriving the public key is a full scalar multiplication; hot per
    check-in, so cache by private key (identities are few and fixed)."""
    return publickey(private_key)


def sign(private_key: bytes, msg: bytes) -> bytes:
    """Sign `msg` with `private_key`, returning a 64-byte signature."""
    sk = _check_private_key(private_key)
    return signature(msg, sk, _cached_public_key(sk))


def verify(public_key: bytes, msg: bytes, sig: bytes) -> bool:
    """Return True iff `sig` is a valid signature over `msg` for `public_key`."""
    try:
        checkvalid(sig, msg, public_key)
    except Exception:
        return False
    return True


def public_key_from_private(private_key: bytes) -> bytes:
    """Re-derive the public key from a private key (seed): Ed25519 public keys
    are always deterministically derivable from the seed."""
    return publickey(_check_private_key(private_key))
