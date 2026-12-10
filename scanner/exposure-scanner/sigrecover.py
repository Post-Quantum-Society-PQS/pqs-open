# SPDX-License-Identifier: Apache-2.0
"""The sender of a signed transaction, recovered from the transaction's own signature, and the nonce it proves
(`tx_floor`). scan.py uses it to check that a host serves ordinary signed transactions."""
import re

import ecrecover
from classify import keccak256

# ---------------------------------------------------------------- F2: the evidence-chain canary's floor

def _rlp(x):
    """RLP of bytes or nested lists of bytes: attestation/proofread.py's rlp_encode, copied (review F2: the scanner
    loads nothing from outside exposure-scanner/)."""
    if isinstance(x, list):
        body = b"".join(_rlp(i) for i in x)
        return _rlp_len(body, 0xc0) + body
    return x if len(x) == 1 and x[0] < 0x80 else _rlp_len(x, 0x80) + x


def _rlp_len(body, base):
    n = len(body)
    if n < 56:
        return bytes([base + n])
    ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(ln)]) + ln


def _int(i):
    return i.to_bytes((i.bit_length() + 7) // 8, "big")


def _n(x):
    """A JSON quantity as an int: "0x" then hex digits only (no sign, space or underscore), else ValueError."""
    if not (isinstance(x, str) and re.fullmatch(r"0x[0-9a-fA-F]+", x)):
        raise ValueError("not a quantity")
    return int(x, 16)


def _q(x):
    """A JSON quantity as RLP wants it (big-endian, no leading zero byte; 0 is empty)."""
    return _int(_n(x))


def _b(x, size=None):
    if not (isinstance(x, str) and re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*", x)):
        raise ValueError("not whole-byte hex")
    out = bytes.fromhex(x[2:])
    if size is not None and len(out) != size:
        raise ValueError("not %d bytes" % size)
    return out


def tx_floor(tx, chain_id: int):
    """F2: (sender, nonce + 1) of an ordinary signed transaction (type 0x0 to 0x4) of chain `chain_id`, both from the
    transaction itself: the sender is recovered from its signature over its signing payload (EIP-155 legacy, or
    pre-155 v 27/28; EIP-2930, 1559, 4844, 7702 typed), the nonce is its own field. After the block that holds it,
    the sender's nonce is at least nonce + 1. None for any other type (system, deposit, chain-specific), another
    chain id, a signature that does not recover, and a transaction whose signed encoding does not hash to its `hash`
    (a field this code does not know: skipped, never guessed). Any malformed field skips the transaction: never
    raises."""
    try:
        return _tx_floor(tx, chain_id)
    except Exception:                 # review F1: a malformed field skips this transaction, never ends the reading
        return None


def _tx_floor(tx, chain_id):
    t = _n(tx["type"]) if tx.get("type") is not None else 0
    to = b"" if tx.get("to") is None else _b(tx["to"], 20)
    data, r, s = _b(tx["input"]), _n(tx["r"]), _n(tx["s"])
    if t == 0:
        v = _n(tx["v"])
        base = [_q(tx["nonce"]), _q(tx["gasPrice"]), _q(tx["gas"]), to, _q(tx["value"]), data]
        if v in (27, 28):
            rid, payload = v - 27, _rlp(base)
        elif v >= 35 and (v - 35) // 2 == chain_id:
            rid, payload = (v - 35) % 2, _rlp(base + [_int(chain_id), b"", b""])
        else:
            return None
        signed = _rlp(base + [_int(v), _int(r), _int(s)])
    elif t in (1, 2, 3, 4):
        if _n(tx["chainId"]) != chain_id:
            return None
        rid = _n(tx["yParity"] if tx.get("yParity") is not None else tx["v"])
        if rid not in (0, 1):
            return None
        acl = [[_b(a["address"], 20), [_b(k, 32) for k in a["storageKeys"]]] for a in tx.get("accessList") or []]
        fees = [_q(tx["gasPrice"])] if t == 1 else [_q(tx["maxPriorityFeePerGas"]), _q(tx["maxFeePerGas"])]
        fields = [_int(chain_id), _q(tx["nonce"])] + fees + [_q(tx["gas"]), to, _q(tx["value"]), data, acl]
        if t == 3:
            fields += [_q(tx["maxFeePerBlobGas"]), [_b(h, 32) for h in tx["blobVersionedHashes"]]]
        elif t == 4:
            fields.append([[_q(a["chainId"]), _b(a["address"], 20), _q(a["nonce"]),
                            _q(a["yParity"] if a.get("yParity") is not None else a["v"]), _q(a["r"]), _q(a["s"])]
                           for a in tx["authorizationList"]])
        payload = bytes([t]) + _rlp(fields)
        signed = bytes([t]) + _rlp(fields + [_int(rid), _int(r), _int(s)])
    else:
        return None
    if not isinstance(tx["hash"], str) or "0x" + keccak256(signed).hex() != tx["hash"].lower():
        return None
    sender = ecrecover.recover_address(keccak256(payload), rid, r, s)
    return None if sender is None else (sender, _n(tx["nonce"]) + 1)
