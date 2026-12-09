"""LMS over SHA-256 (RFC 8554): one-time keys, the key tree, signing and the candidate root. Python 3
standard library only. `pqgate/keydir.py` makes keys and signs with it; the tests check signatures with it.

The file name comes from the project's earlier vault prototype, in which LMS was the second leg of a two-key
signer.
"""
import hashlib


def u32(x):
    return x.to_bytes(4, "big")


def u16(x):
    return x.to_bytes(2, "big")


def sha256(b):
    return hashlib.sha256(b).digest()


# ------------------------------------------------------------------ LMS, RFC 8554, SHA-256

OTS = {1: (1, 265, 7), 2: (2, 133, 6), 3: (4, 67, 4), 4: (8, 34, 0)}  # typecode: w, p, ls (Table 1)
LMS_H = {5: 5, 6: 10, 7: 15, 8: 20, 9: 25}  # typecode: h (Table 2)
D_PBLC, D_MESG, D_LEAF, D_INTR = b"\x80\x80", b"\x81\x81", b"\x82\x82", b"\x83\x83"


def lmots_coefs(Q, w, p, ls):
    """The p digits of Q || Cksm(Q), w bits each, most significant first (RFC 8554 section 4.4)."""
    mask = (1 << w) - 1
    n = int.from_bytes(Q, "big")
    d = [(n >> (256 - w * (i + 1))) & mask for i in range(256 // w)]
    c = (sum(mask - x for x in d) << ls) & 0xFFFF
    return (d + [(c >> (16 - w * (i + 1))) & mask for i in range(16 // w)])[:p]


def lmots_chain(I, q, i, x, start, end):
    pre = I + u32(q) + u16(i)
    for j in range(start, end):
        x = sha256(pre + bytes([j]) + x)
    return x


def lmots_secret(seed, I, q, i):
    """RFC 8554 Appendix A: x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)."""
    return sha256(I + u32(q) + u16(i) + b"\xff" + seed)


def lmots_public(seed, I, q, ots):
    w, p, _ = OTS[ots]
    ends = b"".join(lmots_chain(I, q, i, lmots_secret(seed, I, q, i), 0, (1 << w) - 1) for i in range(p))
    return sha256(I + u32(q) + D_PBLC + ends)


def lms_tree(seed, I, lms_type, ots):
    """T[1 .. 2^(h+1) - 1] in the RFC's node numbering; T[0] is unused."""
    n = 1 << LMS_H[lms_type]
    T = [bytes(32)] * (2 * n)
    for q in range(n):
        T[n + q] = sha256(I + u32(n + q) + D_LEAF + lmots_public(seed, I, q, ots))
    for r in range(n - 1, 0, -1):
        T[r] = sha256(I + u32(r) + D_INTR + T[2 * r] + T[2 * r + 1])
    return T


def lms_root_from_leaf(I, h, q, K, T):
    """T[1] as reached from LM-OTS public key K of leaf q along the siblings in T (indexable by node number)."""
    r = (1 << h) + q
    node = sha256(I + u32(r) + D_LEAF + K)
    while r > 1:
        sib = T[r ^ 1]
        node = sha256(I + u32(r >> 1) + D_INTR + (sib + node if r & 1 else node + sib))
        r >>= 1
    return node


def lms_public_key(lms_type, ots, I, root):
    return u32(lms_type) + u32(ots) + I + root


def lms_sign(seed, I, q, lms_type, ots, C, message, T):
    """RFC 8554 Algorithm 3 inside Algorithm 5. T is indexable by node number."""
    w, p, ls = OTS[ots]
    Q = sha256(I + u32(q) + D_MESG + C + message)
    y = b"".join(
        lmots_chain(I, q, i, lmots_secret(seed, I, q, i), 0, a) for i, a in enumerate(lmots_coefs(Q, w, p, ls))
    )
    r = (1 << LMS_H[lms_type]) + q
    path = b"".join(T[(r >> k) ^ 1] for k in range(LMS_H[lms_type]))
    return u32(q) + u32(ots) + C + y + u32(lms_type) + path


def lms_candidate_root(I, lms_type, ots, message, sig):
    """RFC 8554 Algorithm 6a with 4b inside. Returns (Tc, q), or None for a malformed signature."""
    w, p, ls = OTS[ots]
    h = LMS_H[lms_type]
    q = int.from_bytes(sig[:4], "big")
    if len(sig) != 44 + 32 * (p + h) or sig[4:8] != u32(ots) or sig[40 + 32 * p:44 + 32 * p] != u32(lms_type) or q >> h:
        return None
    Q = sha256(I + u32(q) + D_MESG + sig[8:40] + message)
    z = b"".join(
        lmots_chain(I, q, i, sig[40 + 32 * i:72 + 32 * i], a, (1 << w) - 1)
        for i, a in enumerate(lmots_coefs(Q, w, p, ls))
    )
    path = sig[44 + 32 * p:]
    r = (1 << h) + q
    siblings = {(r >> k) ^ 1: path[32 * k:32 * k + 32] for k in range(h)}
    return lms_root_from_leaf(I, h, q, sha256(I + u32(q) + D_PBLC + z), siblings), q
