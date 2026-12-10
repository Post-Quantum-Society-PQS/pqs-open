# SPDX-License-Identifier: Apache-2.0
"""secp256k1 public-key recovery for Ethereum signatures (index design R-SIG-5). Standard library only.

It imports only the standard library, so it can be copied on its own. It holds the scanner's one Keccak-256
(classify imports it from here).

Rules (decided in task S08a):
- `v` is the recovery id, 0 or 1 only. Callers map Ethereum's 27/28 (or EIP-155's 35 + 2*id + v) themselves.
  The rare x = r + n case (ids 2 and 3) is not supported: such a signature returns None.
- `msg_hash` must be exactly 32 bytes; `v`, `r`, `s` must be ints (not bool); 1 <= r, s < n. Anything else,
  an r that is no x on the curve, and a result at infinity give None. No input raises.
- High s (s > n/2) is accepted and gives the mathematically right key, as the EVM's ecrecover precompile does
  (EIP-2 limits s only for transaction signatures; Safe adds no check). s is never "fixed".
"""

P = 2 ** 256 - 2 ** 32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

# ---------------------------------------------------------------- Keccak-256 (Ethereum's, not NIST SHA3-256)
_M = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _M


def _permute(a):
    r = 1
    for _ in range(24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        x, y, cur = 1, 0, a[1]
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            cur, a[x + 5 * y] = a[x + 5 * y], _rol(cur, ((t + 1) * (t + 2) // 2) % 64)
        for y in range(0, 25, 5):
            row = a[y:y + 5]
            for x in range(5):
                a[y + x] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5])
        for j in range(7):
            r = ((r << 1) ^ ((r >> 7) * 0x71)) % 256
            if r & 2:
                a[0] ^= 1 << ((1 << j) - 1)
    return a


def keccak256(data):
    """Keccak-256 as Ethereum uses it (not NIST SHA3-256, which hashlib provides)."""
    data = bytearray(data) + b"\x01" + b"\x00" * (-(len(data) + 1) % 136)
    data[-1] |= 0x80
    state = [0] * 25
    for off in range(0, len(data), 136):
        for i in range(17):
            state[i] ^= int.from_bytes(data[off + 8 * i:off + 8 * i + 8], "little")
        state = _permute(state)
    return b"".join(w.to_bytes(8, "little") for w in state[:4])


# ---------------------------------------------------------------- curve arithmetic (Jacobian, a = 0)

def _double(pt):
    x, y, z = pt
    if not y:
        return None
    s = 4 * x * y * y % P
    m = 3 * x * x % P
    nx = (m * m - 2 * s) % P
    return nx, (m * (s - nx) - 8 * pow(y, 4, P)) % P, 2 * y * z % P


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1, z1 = a
    x2, y2, z2 = b
    z1s, z2s = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2s % P, x2 * z1s % P
    s1, s2 = y1 * z2s * z2 % P, y2 * z1s * z1 % P
    if u1 == u2:
        return _double(a) if s1 == s2 else None
    h, r = u2 - u1, s2 - s1
    h2 = h * h % P
    h3 = h * h2 % P
    nx = (r * r - h3 - 2 * u1 * h2) % P
    return nx, (r * (u1 * h2 - nx) - s1 * h3) % P, h * z1 * z2 % P


def _mul(k, pt):
    out = None
    while k:
        if k & 1:
            out = _add(out, pt)
        pt, k = _double(pt) if pt else None, k >> 1
    return out


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def recover_pubkey(msg_hash: bytes, v: int, r: int, s: int) -> bytes | None:
    """64-byte uncompressed X||Y of the signer, or None for any input that is not a valid signature (see top)."""
    if not (isinstance(msg_hash, (bytes, bytearray)) and len(msg_hash) == 32 and _is_int(v) and _is_int(r)
            and _is_int(s) and v in (0, 1) and 0 < r < N and 0 < s < N):
        return None
    y2 = (pow(r, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return None                                   # r is no x on the curve
    if y & 1 != v:
        y = P - y
    e = int.from_bytes(msg_hash, "big") % N
    rinv = pow(r, -1, N)
    q = _add(_mul(s * rinv % N, (r, y, 1)), _mul((-e) * rinv % N, (G[0], G[1], 1)))
    if q is None:
        return None                                   # point at infinity
    x, y, z = q
    zi = pow(z, -1, P)
    zi2 = zi * zi % P
    return (x * zi2 % P).to_bytes(32, "big") + (y * zi2 * zi % P).to_bytes(32, "big")


def pubkey_to_address(pub: bytes) -> str:
    """Lower-case 0x address of a 64-byte X||Y key; ValueError for any other length."""
    if not isinstance(pub, (bytes, bytearray)) or len(pub) != 64:
        raise ValueError("public key must be 64 bytes X||Y")
    return "0x" + keccak256(pub)[12:].hex()


def recover_address(msg_hash: bytes, v: int, r: int, s: int) -> str | None:
    """The signer's lower-case 0x address, or None (never raises)."""
    pub = recover_pubkey(msg_hash, v, r, s)
    return None if pub is None else pubkey_to_address(pub)
