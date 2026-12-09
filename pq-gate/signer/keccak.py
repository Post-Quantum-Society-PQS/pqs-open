"""Keccak-256 as Ethereum uses it (original Keccak padding 0x01, not SHA-3's 0x06). Pure Python, standard
library only. The permutation is generated once as 24 unrolled rounds over 64-bit lanes (`_source`).
"""
from functools import lru_cache
from struct import pack, unpack


_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
       0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
       0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
       0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
# rotation offsets, indexed [x + 5 * y]
_ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
_M = (1 << 64) - 1
RATE = 136


def _source():
    """Source of make(RC, h, l) -> f(a0..a24): 24 unrolled rounds over 64-bit slots.
    A rotation by n inside every slot is (a << n & h[n]) | (a >> 64 - n & l[n])."""
    rots = sorted(set(_ROT) - {0})
    a = [f"a{i}" for i in range(25)]
    src = ["def make(RC, h, l):"]
    src += [f"    h{n}, l{n} = h[{n}], l[{n}]" for n in rots]
    src += [f"    def f({', '.join(a)}):", "        for rc in RC:"]
    for x in range(5):  # theta: column parities
        src.append(f"            c{x} = " + " ^ ".join(a[x + 5 * y] for y in range(5)))
    for x in range(5):
        left, r = (x + 4) % 5, (x + 1) % 5
        src.append(f"            d = c{left} ^ (c{r} << 1 & h1 | c{r} >> 63 & l1)")
        src += [f"            a{x + 5 * y} ^= d" for y in range(5)]
    for x in range(5):  # rho and pi: b[y, 2x + 3y] = rot(a[x, y])
        for y in range(5):
            i, j, n = x + 5 * y, y + 5 * ((2 * x + 3 * y) % 5), _ROT[x + 5 * y]
            src.append(f"            b{j} = a{i} << {n} & h{n} | a{i} >> {64 - n} & l{n}" if n else f"            b{j} = a{i}")
    for y in range(5):  # chi
        for x in range(5):
            src.append(f"            a{x + 5 * y} = b{x + 5 * y} ^ (~b{(x + 1) % 5 + 5 * y} & b{(x + 2) % 5 + 5 * y})")
    src.append("            a0 ^= rc")  # iota
    src += [f"        return {', '.join(a)}", "    return f"]
    return "\n".join(src)


_env = {}
exec(_source(), _env)


@lru_cache(maxsize=8)
def _perm(n):
    """(permutation over n parallel states, rep) where rep has a 1 in the lowest bit of every slot."""
    rep = ((1 << 64 * n) - 1) // _M
    rots = set(_ROT) - {0}
    high = {r: rep * (_M ^ ((1 << r) - 1)) for r in rots}
    low = {r: rep * ((1 << r) - 1) for r in rots}
    return _env["make"]([rc * rep for rc in _RC], high, low), rep


def sponge(data: bytes, pad: int) -> bytes:
    """256-bit sponge with rate 136. pad = 0x01 gives Keccak-256, pad = 0x06 gives SHA3-256."""
    f = _perm(1)[0]
    n = len(data) % RATE
    tail = bytearray(data[len(data) - n:]) + bytes(RATE - n)
    tail[n] ^= pad
    tail[RATE - 1] ^= 0x80
    s = (0,) * 25
    for block in [data[i:i + RATE] for i in range(0, len(data) - n, RATE)] + [bytes(tail)]:
        w = unpack("<17Q", block)
        s = f(*[s[i] ^ w[i] for i in range(17)], *s[17:])
    return pack("<4Q", *s[:4])


def keccak256(data: bytes) -> bytes:
    return sponge(data, 0x01)
