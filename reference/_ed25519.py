"""Pure-Python Ed25519 (RFC 8032), standard library only.

This exists so the single-file ``cypherlibrary.pyz`` can sign and verify
with nothing beyond Python 3.10+: the package's one runtime dependency
is a native Ed25519 library, and native code cannot be loaded from
inside a zip archive. When that library is installed it is always
preferred (see ``identity.py``); this module is the fallback for a bare
interpreter, and it produces and accepts exactly the same keys and
signatures.

Honest limits: this implementation is *not* constant-time — Python
big-integer arithmetic and the scalar-multiplication branches leak
timing that a local attacker able to measure many signatures could in
principle use against the signing key — and it is far slower than the
native library. Verification handles only public data, so the timing
concern is about signing. Anyone publishing regularly should install
the package normally so the native library does the signing; the
fallback is for running at all where installing is not an option.

Verification is strict, matching the native library's posture:
canonical point encodings only, ``S`` below the group order, and
small-order public keys and ``R`` values refused, so a signature one
shelf accepts is not one another shelf rejects as malleable.
"""

from __future__ import annotations

import hashlib

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, -1, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)  # sqrt(-1) mod q

# Points are extended twisted-Edwards coordinates (X, Y, Z, T) with
# x = X/Z, y = Y/Z, T = XY/Z, for the curve -x^2 + y^2 = 1 + d x^2 y^2.
_Point = tuple[int, int, int, int]
_IDENTITY: _Point = (0, 1, 1, 0)


def _recover_x(y: int) -> int:
    """The even x for a y on the curve; ValueError if there is none."""
    xx = (y * y - 1) * pow(_D * y * y + 1, -1, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = x * _I % _Q
    if (x * x - xx) % _Q != 0:
        raise ValueError("point is not on the curve")
    if x & 1:
        x = _Q - x
    return x


def _base_point() -> _Point:
    y = 4 * pow(5, -1, _Q) % _Q
    x = _recover_x(y)
    return (x, y, 1, x * y % _Q)


_BASE = _base_point()


def _add(p: _Point, q: _Point) -> _Point:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _Q
    b = (y1 + x1) * (y2 + x2) % _Q
    c = 2 * _D * t1 * t2 % _Q
    d = 2 * z1 * z2 % _Q
    e = (b - a) % _Q
    f = (d - c) % _Q
    g = (d + c) % _Q
    h = (b + a) % _Q
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _double(p: _Point) -> _Point:
    x1, y1, z1, _t1 = p
    a = x1 * x1 % _Q
    b = y1 * y1 % _Q
    c = 2 * z1 * z1 % _Q
    d = (-a) % _Q
    e = ((x1 + y1) * (x1 + y1) - a - b) % _Q
    g = (d + b) % _Q
    f = (g - c) % _Q
    h = (d - b) % _Q
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _multiply(point: _Point, scalar: int) -> _Point:
    result = _IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _double(addend)
        scalar >>= 1
    return result


def _encode(point: _Point) -> bytes:
    x, y, z, _t = point
    z_inv = pow(z, -1, _Q)
    affine_x = x * z_inv % _Q
    affine_y = y * z_inv % _Q
    return (affine_y | ((affine_x & 1) << 255)).to_bytes(32, "little")


def _decode(data: bytes) -> _Point:
    """A point from its 32-byte encoding; canonical encodings only."""
    if len(data) != 32:
        raise ValueError("point encoding must be 32 bytes")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    sign = data[31] >> 7
    if y >= _Q:
        raise ValueError("non-canonical point encoding")
    x = _recover_x(y)
    if x == 0 and sign:
        raise ValueError("non-canonical point encoding")
    if (x & 1) != sign:
        x = _Q - x
    point = (x, y, 1, x * y % _Q)
    if _encode(point) != data:
        raise ValueError("non-canonical point encoding")
    return point


def _is_small_order(point: _Point) -> bool:
    """True for points in the small subgroup (order dividing 8)."""
    return _encode(_multiply(point, 8)) == _encode(_IDENTITY)


def _expand_seed(seed: bytes) -> tuple[int, bytes]:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar, digest[32:]


def public_key(seed: bytes) -> bytes:
    """The 32-byte public key for a 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("seed must be exactly 32 bytes")
    scalar, _prefix = _expand_seed(seed)
    return _encode(_multiply(_BASE, scalar))


def sign(seed: bytes, message: bytes) -> bytes:
    """The 64-byte Ed25519 signature of ``message`` under ``seed``."""
    if len(seed) != 32:
        raise ValueError("seed must be exactly 32 bytes")
    scalar, prefix = _expand_seed(seed)
    public = _encode(_multiply(_BASE, scalar))
    nonce = int.from_bytes(
        hashlib.sha512(prefix + message).digest(), "little"
    ) % _L
    r_encoded = _encode(_multiply(_BASE, nonce))
    challenge = int.from_bytes(
        hashlib.sha512(r_encoded + public + message).digest(), "little"
    ) % _L
    s = (nonce + challenge * scalar) % _L
    return r_encoded + s.to_bytes(32, "little")


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """True if ``signature`` over ``message`` matches ``public``."""
    if len(public) != 32 or len(signature) != 64:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    try:
        a_point = _decode(public)
        r_point = _decode(signature[:32])
    except ValueError:
        return False
    if _is_small_order(a_point) or _is_small_order(r_point):
        return False
    challenge = int.from_bytes(
        hashlib.sha512(signature[:32] + public + message).digest(), "little"
    ) % _L
    left = _encode(_multiply(_BASE, s))
    right = _encode(_add(r_point, _multiply(a_point, challenge)))
    return left == right
