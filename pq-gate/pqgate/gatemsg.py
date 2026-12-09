# SPDX-License-Identifier: Apache-2.0
# Unaudited research code. Test networks only. Not for use with funds or admin rights.
"""Shared code of the PQ gate tools (design §5.10.8, owned by GV-00): ABI encoding, the exact messages the
gate signs (§5.1.4), calldata, the Safe transaction hash (§5.10.5), file loaders (§5.3–5.5, §5.10) and a
read-only JSON-RPC client.

Standard library only. Importing this module puts ../signer at the front of sys.path, so
keccak (and, for the other modules, leg2, store, vaultaddr) are imported from there, never copied.

Every loader refuses a missing field, an extra field, a duplicate key, a wrong type, a value out of range, a
non-canonical number and a mixed-case address with a wrong EIP-55 checksum, with GateError(1) and before the
caller writes anything. Nothing is repaired or lower-cased; the parsed object is returned unchanged, except
that a request's `message` field is dropped with a warning (§5.3).
"""
import hashlib
import http.client
import json
import os
import re
import sys
import threading
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "signer"))
from keccak import keccak256  # noqa: E402


class GateError(Exception):
    """One exception for pqsign and pqcollect; `code` is the exit code of §5.7."""

    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def pad32(text: str) -> bytes:
    b = text.encode("ascii")
    if len(b) > 32:
        raise ValueError(f"tag longer than 32 bytes: {text!r}")
    return b.ljust(32, b"\0")


TAG_ACTION = pad32("pq-gate/action/v1")
TAG_PQONLY = pad32("pq-gate/pq-only/v1")
TAG_POP = pad32("pq-gate/signer-key/v1")
FACTORY_DEPLOYER_SALT = pad32("pq-gate/factory/v1")
RESERVED_LEAVES = 32
EVICTION_LEAVES = 16                                # PQGate.EVICTION_LEAVES: the last leaves, key-only actions only
MAX_SIGNERS = 16                                    # PQGate.MAX_SIGNERS (slots 0..15)
MAX_CALLS = 16                                      # PQGate.MAX_CALLS
MAX_DEADLINE_AHEAD = 7 * 86400


@dataclass(frozen=True)
class Call:
    target: int
    value: int
    data: bytes
    min_gas: int


@dataclass(frozen=True)
class GateInit:
    classical: int
    threshold: int
    drop_delay: int
    hatch_delay: int
    lms_keys: tuple[bytes, ...]


# ---------------------------------------------------------------- ABI

def _abi_type(t):
    if t.endswith("[]"):
        return ("array", _abi_type(t[:-2]))
    if t.startswith("(") and t.endswith(")"):
        parts, depth, start = [], 0, 1
        for i, c in enumerate(t[1:-1], 1):
            depth += (c == "(") - (c == ")")
            if c == "," and depth == 0:
                parts.append(t[start:i])
                start = i + 1
        parts.append(t[start:-1])
        return ("tuple", [_abi_type(p) for p in parts])
    m = re.fullmatch(r"(uint|bytes)([1-9][0-9]*)", t)
    if m and m[1] == "uint" and int(m[2]) % 8 == 0 and int(m[2]) <= 256:
        return ("uint", int(m[2]))
    if m and m[1] == "bytes" and int(m[2]) <= 32:
        return ("bytesN", int(m[2]))
    if t in ("address", "bool", "bytes"):
        return (t, None)
    raise GateError(1, f"unsupported ABI type {t!r}")


def _dynamic(t):
    return t[0] in ("bytes", "array") or t[0] == "tuple" and any(_dynamic(c) for c in t[1])


def _head_size(t):
    return sum(_head_size(c) for c in t[1]) if t[0] == "tuple" and not _dynamic(t) else 32


def _word(n):
    return n.to_bytes(32, "big")


def _abi_bad(t, v):
    raise GateError(1, f"ABI value {v!r:.80} does not fit {t[0]}{t[1] if isinstance(t[1], int) else ''}")


def _enc(t, v):
    kind, p = t
    if kind in ("uint", "address"):
        if type(v) is not int or not 0 <= v < 1 << (p if kind == "uint" else 160):
            _abi_bad(t, v)
        return _word(v)
    if kind == "bool":
        if type(v) is not bool:
            _abi_bad(t, v)
        return _word(int(v))
    if kind == "bytesN":
        if type(v) is not bytes or len(v) != p:
            _abi_bad(t, v)
        return v.ljust(32, b"\0")
    if kind == "bytes":
        if type(v) is not bytes:
            _abi_bad(t, v)
        return _word(len(v)) + v.ljust(-(-len(v) // 32) * 32, b"\0")
    if kind == "array":
        if type(v) not in (list, tuple):
            _abi_bad(t, v)
        return _word(len(v)) + _enc_tuple([p] * len(v), v)
    return _enc_tuple(p, v)


def _enc_tuple(types, values):
    if type(values) not in (list, tuple) or len(values) != len(types):
        raise GateError(1, f"ABI: {len(types)} types for value {values!r:.80}")
    head, tail = b"", b""
    size = sum(_head_size(t) for t in types)
    for t, v in zip(types, values):
        e = _enc(t, v)
        if _dynamic(t):
            head += _word(size + len(tail))
            tail += e
        else:
            head += e
    return head + tail


def abi_encode(types: list[str], values: list) -> bytes:
    """Canonical head/tail encoding, as Solidity's abi.encode. Values: int for uintN and address, bool,
    bytes (exact length for bytesN), list or tuple for T[] and tuples."""
    return _enc_tuple([_abi_type(t) for t in types], values)


def selector(signature: str) -> bytes:
    return keccak256(signature.encode("ascii"))[:4]


# ---------------------------------------------------------------- messages and calldata

_CALL = "(address,uint256,bytes,uint256)"
_ACTION = f"(uint64,uint64,{_CALL}[])"
_SIGS = "(uint8,bytes)[]"
_INIT = "(address,uint8,uint32,uint32,bytes[])"


def _calls(calls):
    return [(c.target, c.value, c.data, c.min_gas) for c in calls]


def _init(init):
    return (init.classical, init.threshold, init.drop_delay, init.hatch_delay, list(init.lms_keys))


def action_message(chain_id: int, gate: int, classical: int, nonce: int, deadline: int, calls: list[Call]) -> bytes:
    return abi_encode(["bytes32", "uint256", "address", "address", "uint64", "uint64", _CALL + "[]"],
                      [TAG_ACTION, chain_id, gate, classical, nonce, deadline, _calls(calls)])


def pq_only_message(chain_id: int, gate: int, op: int, nonce: int, deadline: int) -> bytes:
    return abi_encode(["bytes32", "uint256", "address", "uint8", "uint64", "uint64"],
                      [TAG_PQONLY, chain_id, gate, op, nonce, deadline])


def pop_message(chain_id: int, gate: int, slot: int, lms_key: bytes) -> bytes:
    return abi_encode(["bytes32", "uint256", "address", "uint8", "bytes"], [TAG_POP, chain_id, gate, slot, lms_key])


def fingerprint(message: bytes) -> bytes:
    return hashlib.sha256(message).digest()


def key_fingerprint(lms_key: bytes) -> bytes:
    return hashlib.sha256(lms_key).digest()


_KEY_SELECTORS = frozenset(selector(s) for s in ("addSigner(uint8,bytes,bytes)", "replaceSignerKey(uint8,bytes,bytes)",
                                                  "removeSigner(uint8)", "setThreshold(uint8)",
                                                  "cancelClassicalChange()"))


def key_only(gate: int, calls: list[Call]) -> bool:
    """R-EXE-7: at least one call, and every call to the gate, value 0, a key-management selector.
    (data shorter than 4 bytes has a shorter prefix, which is never in the set.)"""
    return len(calls) > 0 and all(c.target == gate and c.value == 0 and c.data[:4] in _KEY_SELECTORS for c in calls)


def init_hash(salt: bytes, init: GateInit) -> bytes:
    return keccak256(abi_encode(["bytes32", _INIT], [salt, _init(init)]))


def execute_calldata(nonce: int, deadline: int, calls: list[Call], sigs: list[tuple[int, bytes]]) -> bytes:
    return selector(f"execute({_ACTION},{_SIGS})") + abi_encode(
        [_ACTION, _SIGS], [(nonce, deadline, _calls(calls)), list(sigs)])


def execute_pq_only_calldata(op: int, nonce: int, deadline: int, sigs: list[tuple[int, bytes]]) -> bytes:
    return selector(f"executePqOnly(uint8,uint64,uint64,{_SIGS})") + abi_encode(
        ["uint8", "uint64", "uint64", _SIGS], [op, nonce, deadline, list(sigs)])


def deploy_calldata(init: GateInit, salt: bytes, pops: list[bytes]) -> bytes:
    return selector(f"deploy({_INIT},bytes32,bytes[])") + abi_encode(
        [_INIT, "bytes32", "bytes[]"], [_init(init), salt, list(pops)])


_SAFE_TX_TYPEHASH = keccak256(b"SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,"
                              b"uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)")
_DOMAIN_TYPEHASH = keccak256(b"EIP712Domain(uint256 chainId,address verifyingContract)")


def safe_tx_hash(chain_id: int, safe: int, tx: dict) -> bytes:
    """EIP-712 hash of a Safe 1.3.0 / 1.4.1 SafeTx. `tx` holds the §5.10.5 fields in their JSON form
    (addresses and data as 0x strings, numbers as decimal strings, operation as an int)."""
    d = lambda f: _dec(256)(tx[f], f)  # noqa: E731
    domain = keccak256(abi_encode(["bytes32", "uint256", "address"], [_DOMAIN_TYPEHASH, chain_id, safe]))
    struct = keccak256(abi_encode(
        ["bytes32", "address", "uint256", "bytes32", "uint8", "uint256", "uint256", "uint256", "address", "address", "uint256"],
        [_SAFE_TX_TYPEHASH, _addr(tx["to"], "to"), d("value"), keccak256(_hex()(tx["data"], "data")),
         _int(0, 255)(tx["operation"], "operation"), d("safeTxGas"), d("baseGas"), d("gasPrice"),
         _addr(tx["gasToken"], "gasToken"), _addr(tx["refundReceiver"], "refundReceiver"), d("nonce")]))
    return keccak256(b"\x19\x01" + domain + struct)


# ---------------------------------------------------------------- numbers and field checks

_DEC = re.compile(r"0|[1-9][0-9]*")
_HEXNUM = re.compile(r"0x[0-9a-fA-F]+")
_HEXB = re.compile(r"0x(?:[0-9a-f]{2})*")
_ADDR = re.compile(r"0x[0-9a-fA-F]{40}")
_ISO = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z")
_CAIP10 = re.compile(r"eip155:(?:[1-9][0-9]*):0x[0-9a-f]{40}")
_POWERS = ("acts-as", "upgrade", "move-funds", "mint", "grant-roles", "pause", "freeze", "veto", "rate-limit",
           "parameter", "other-limited")


MAX_FILE_BYTES = 1 << 20   # the design gives no limit; 1 MiB per file, and per line of the append-only log
_BAD_TEXT = re.compile("[\x00-\x1f\x7f-\x9f\ud800-\udfff]")   # C0, DEL, C1, lone surrogates


def _fail(where, what):
    raise GateError(1, f"{where}: {what}")


def _cut(x):
    """File content repeated in an error text, cut to 80 characters."""
    t = str(x)
    return t if len(t) <= 80 else t[:80] + "..."


# reviewer-kept choice: request numbers may be 0x hex as well as decimal (§5.3 vs §5.10; plan Q10)
def num(text: str, bits: int) -> int:
    """A number of a request (§5.3): decimal, or 0x hex; no sign, no spaces, below 2^bits."""
    if type(text) is str and _DEC.fullmatch(text):
        n = int(text)
    elif type(text) is str and _HEXNUM.fullmatch(text):
        n = int(text[2:], 16)
    else:
        raise GateError(1, f"not a decimal or 0x hex number: {text!r:.80}")
    if n >= 1 << bits:
        raise GateError(1, f"number {text:.80} does not fit {bits} bits")
    return n


def _dec(bits, lo=0):
    def check(v, w):
        if type(v) is not str or not _DEC.fullmatch(v):
            _fail(w, "must be a decimal string")
        n = int(v)
        if not lo <= n < 1 << bits:
            _fail(w, "out of range")
        return n
    return check


def _num(bits, lo=0):
    def check(v, w):
        try:
            n = num(v, bits)
        except GateError as e:
            _fail(w, e.message)
        if n < lo:
            _fail(w, "out of range")
        return n
    return check


def _int(lo, hi):
    def check(v, w):
        if type(v) is not int or not lo <= v <= hi:
            _fail(w, f"must be an integer from {lo} to {hi}")
        return v
    return check


def _bool(v, w):
    if type(v) is not bool:
        _fail(w, "must be true or false")
    return v


def _str(v, w):
    if type(v) is not str:
        _fail(w, "must be a string")
    if _BAD_TEXT.search(v):
        _fail(w, "control character or lone surrogate in text")
    return v


def _text(v, w):
    if _str(v, w) == "":
        _fail(w, "must not be empty")
    return v


def _hex(*lengths):
    """0x and lower-case hex digits; byte length in `lengths` if given."""
    def check(v, w):
        if type(v) is not str or not _HEXB.fullmatch(v):
            _fail(w, "must be 0x and lower-case hex bytes")
        b = bytes.fromhex(v[2:])
        if lengths and len(b) not in lengths:
            _fail(w, f"must be {' or '.join(map(str, lengths))} bytes")
        return b
    return check


def _addr(v, w):
    if type(v) is not str or not _ADDR.fullmatch(v):
        _fail(w, "must be a 20-byte 0x address")
    body = v[2:]
    if body != body.lower():
        h = keccak256(body.lower().encode()).hex()
        good = "".join(c.upper() if int(h[i], 16) >= 8 else c for i, c in enumerate(body.lower()))
        if body != good:
            _fail(w, "mixed-case address with a wrong EIP-55 checksum")
    return int(body, 16)


def _iso(v, w):
    if type(v) is not str or not _ISO.fullmatch(v):
        _fail(w, "must be an ISO-8601 UTC time ending in Z")
    try:
        datetime.fromisoformat(v[:-1])
    except ValueError:
        _fail(w, "not a real time")
    return v


def _const(c):
    def check(v, w):
        if type(v) is not str or v != c:
            _fail(w, f"must be {c!r}")
        return v
    return check


def _enum(*options):
    def check(v, w):
        if type(v) is not str or v not in options:
            _fail(w, f"must be one of {', '.join(options)}")
        return v
    return check


def _null_or(inner):
    return lambda v, w: None if v is None else inner(v, w)


def _list(inner, lo=0, hi=None):
    def check(v, w):
        if type(v) is not list or len(v) < lo or hi is not None and len(v) > hi:
            _fail(w, f"must be a list of {lo} to {hi if hi is not None else 'any number of'} items")
        return [inner(x, f"{w}[{i}]") for i, x in enumerate(v)]
    return check


def _obj(fields, optional=None):
    """An object with exactly these fields (plus any of `optional`); returns the checked values."""
    optional = optional or {}

    def check(v, w):
        if type(v) is not dict:
            _fail(w, "must be an object")
        missing = [k for k in fields if k not in v]
        extra = [k for k in v if k not in fields and k not in optional]
        if missing or extra:
            _fail(w, f"missing fields {_cut(missing)}, unknown fields {_cut(extra)}")
        return {k: (fields.get(k) or optional[k])(x, f"{w}.{k}") for k, x in v.items()}
    return check


def _lms_key(v, w):
    b = _hex(56)(v, w)
    if b[:4] not in (b"\0\0\0\x06", b"\0\0\0\x07", b"\0\0\0\x08") or b[4:8] != b"\0\0\0\x03":
        _fail(w, "LMS key must have lmsType 6, 7 or 8 and otsType 3")
    return b


_HEIGHT = {6: 10, 7: 15, 8: 20}


def _sig_shape(sig, q, w, lms_type=None):
    """lmsSig against its own q and parameter set (§5.2: u32 q ‖ u32 otsType ‖ C ‖ y[67] ‖ u32 lmsType ‖
    path[h]), and against the key's lmsType when the file carries the key."""
    t = int.from_bytes(sig[2184:2188], "big")
    if int.from_bytes(sig[:4], "big") != q:
        _fail(w, "q differs from the q inside lmsSig")
    if sig[4:8] != b"\0\0\0\x03" or t not in _HEIGHT or len(sig) != 44 + 32 * (67 + _HEIGHT[t]):
        _fail(w, "lmsSig is not a W4 signature of the length its lmsType gives")
    if lms_type is not None and t != lms_type:
        _fail(w, "lmsSig's lmsType differs from lmsKey's")
    if q >= 1 << _HEIGHT[t]:
        _fail(w, "q is beyond the key's 2^h leaves")


_H32 = _hex(32)
_U64 = _dec(64)
_CHAIN = _dec(256, 1)
_SLOT = _int(0, MAX_SIGNERS - 1)
_U32 = _int(0, (1 << 32) - 1)
_SIG_LENGTHS = tuple(44 + 32 * (67 + h) for h in (10, 15, 20))


# ---------------------------------------------------------------- file kinds

def _check_init(v, w):
    o = _obj({"version": _const("pq-gate/init/1"), "chainId": _CHAIN, "factory": _addr, "salt": _H32,
              "classical": _addr, "threshold": _int(1, MAX_SIGNERS), "dropDelay": _dec(32, 259200), "hatchDelay": _dec(32),
              "lmsKeys": _list(_lms_key, 1, MAX_SIGNERS), "names": _list(_str, 1, MAX_SIGNERS)})(v, w)
    if len({k[8:24] for k in o["lmsKeys"]}) != len(o["lmsKeys"]):
        _fail(w, "two lmsKeys share a key or an identifier")
    if o["threshold"] > len(o["lmsKeys"]):
        _fail(w, "threshold above the number of keys")
    if len(o["names"]) != len(o["lmsKeys"]):
        _fail(w, "names and lmsKeys differ in length")
    if o["hatchDelay"] != 0 and (o["hatchDelay"] < 604800 or o["classical"] == 0):
        _fail(w, "hatchDelay must be 0 or at least 604800, and 0 when classical is zero")


def _check_calls(v, w):
    _obj({"version": _const("pq-gate/calls/1"),
          "calls": _list(_obj({"target": _addr, "value": _const("0"), "data": _hex(), "minGas": _dec(256)}), 0, MAX_CALLS)})(v, w)


def _check_request(v, w):
    if type(v) is dict and "message" in v:
        del v["message"]
        print("WARNING: request carries a message field; ignored", file=sys.stderr)
    fields = {"version": _const("pq-gate/request/1"), "kind": _enum("action", "pq-only"), "chainId": _num(256, 1),
              "gate": _addr, "nonce": _num(64), "deadline": _num(64)}
    optional = {"fingerprint": _H32, "note": _str}
    null = lambda x, w: x is None or _fail(w, "must be null for this kind")  # noqa: E731
    if type(v) is dict and v.get("kind") == "action":
        fields.update(classical=_addr, calls=_list(_obj({"target": _addr, "value": _num(256), "data": _hex(),
                                                         "minGas": _num(256)}), 0, MAX_CALLS))
        optional.update(op=null)
    else:
        fields.update(op=_int(1, 2))
        optional.update(classical=_null_or(_addr), calls=null)
    o = _obj(fields, optional)(v, w)
    if o["kind"] == "action":
        o["_calls"] = [Call(c["target"], c["value"], c["data"], c["minGas"]) for c in o["calls"]]
        o["_message"] = action_message(o["chainId"], o["gate"], o["classical"], o["nonce"], o["deadline"], o["_calls"])
    else:
        o["_message"] = pq_only_message(o["chainId"], o["gate"], o["op"], o["nonce"], o["deadline"])
    if "fingerprint" in o and o["fingerprint"] != fingerprint(o["_message"]):
        _fail(w, "fingerprint is not SHA-256 of the request's message")
    return o


def _sig_fields(kind):
    return {"version": _const("pq-gate/sig/1"), "kind": kind, "chainId": _CHAIN, "gate": _addr, "slot": _SLOT,
            "lmsId": _hex(16), "q": _U32, "fingerprint": _H32, "lmsSig": _hex(*_SIG_LENGTHS)}


def _check_sig(v, w):
    o = _obj(_sig_fields(_enum("action", "pq-only")) | {"nonce": _U64})(v, w)
    _sig_shape(o["lmsSig"], o["q"], w)
    return o


def pop_leaf_reserved(lms_type: int, q: int) -> bool:
    """PQGate._install (R-INI-4): the gate refuses a pop at q >= 2^h - RESERVED_LEAVES (ReservedLeaf). KeyError for an
    lmsType outside 6..8. The one copy of this boundary: _check_pop and pqsign's carried-pop check use it."""
    return q >= (1 << _HEIGHT[lms_type]) - RESERVED_LEAVES


def _check_pop(v, w):
    o = _obj(_sig_fields(_const("pop")) | {"lmsKey": _lms_key, "popFor": _enum("init", "add", "replace")})(v, w)
    if o["lmsId"] != o["lmsKey"][8:24]:
        _fail(w, "lmsId differs from the identifier in lmsKey")
    _sig_shape(o["lmsSig"], o["q"], w, int.from_bytes(o["lmsKey"][:4], "big"))
    if pop_leaf_reserved(o["lmsKey"][3], o["q"]):
        _fail(w, f"q is in the last {RESERVED_LEAVES} leaves: the gate refuses this pop (ReservedLeaf)")
    if o["fingerprint"] != fingerprint(pop_message(o["chainId"], o["gate"], o["slot"], o["lmsKey"])):
        _fail(w, "fingerprint is not SHA-256 of the pop message")


_SAFE_TX = _obj({"safe": _addr, "safeVersion": _str, "chainId": _CHAIN, "to": _addr, "value": _const("0"),
                 "data": _hex(), "operation": _int(0, 0), "safeTxGas": _const("0"), "baseGas": _const("0"),
                 "gasPrice": _const("0"), "gasToken": _addr, "refundReceiver": _addr, "nonce": _dec(256),
                 "safeTxHash": _H32})


def _check_bundle(v, w):
    o = _obj({"version": _const("pq-gate/bundle/1"), "chainId": _CHAIN, "gate": _addr,
              "kind": _enum("action", "pq-only"), "request": _check_request, "fingerprint": _H32,
              "signatures": _list(_check_sig, 1, MAX_SIGNERS), "gateCalldata": _hex(), "safeTx": _null_or(_SAFE_TX)})(v, w)
    req = o["request"]
    if (req["kind"], req["chainId"], req["gate"]) != (o["kind"], o["chainId"], o["gate"]):
        _fail(w, "request differs from the bundle in kind, chainId or gate")
    for i, s in enumerate(o["signatures"]):
        if (s["kind"], s["chainId"], s["gate"], s["nonce"], s["fingerprint"]) != \
                (o["kind"], o["chainId"], o["gate"], req["nonce"], o["fingerprint"]):
            _fail(f"{w}.signatures[{i}]", "differs from the bundle in kind, chainId, gate, nonce or fingerprint")
        if s["lmsId"] in {x["lmsId"] for x in o["signatures"][:i]}:
            _fail(f"{w}.signatures[{i}]", "lmsId repeats an earlier signature's")
        if i and s["slot"] <= o["signatures"][i - 1]["slot"]:
            _fail(f"{w}.signatures[{i}]", "slots must be strictly ascending")
    if o["fingerprint"] != fingerprint(req["_message"]):
        _fail(w, "fingerprint is not SHA-256 of the request's message")
    pairs = [(s["slot"], s["lmsSig"]) for s in o["signatures"]]
    if o["kind"] == "action":
        calldata = execute_calldata(req["nonce"], req["deadline"], req["_calls"], pairs)
    else:
        calldata = execute_pq_only_calldata(req["op"], req["nonce"], req["deadline"], pairs)
    if o["gateCalldata"] != calldata:
        _fail(w, "gateCalldata differs from the calldata rebuilt from the request and the signatures")
    tx = o["safeTx"]
    if (tx is not None) != (o["kind"] == "action" and req["classical"] != 0):
        _fail(w, "safeTx must be present exactly for an action while the gate has a classical approver")
    if tx is not None:
        if tx["safe"] == o["gate"]:
            _fail(f"{w}.safeTx", "the Safe is the gate itself")
        if tx["safe"] != req["classical"]:
            _fail(f"{w}.safeTx", "the Safe is not the request's classical approver")
        if (tx["chainId"], tx["to"], tx["data"], tx["gasToken"], tx["refundReceiver"]) != \
                (o["chainId"], o["gate"], o["gateCalldata"], 0, 0):
            _fail(f"{w}.safeTx", "must match the bundle's chainId, gate and gateCalldata, with zero gasToken and refundReceiver")
        if tx["safeTxHash"] != safe_tx_hash(tx["chainId"], tx["safe"], v["safeTx"]):
            _fail(f"{w}.safeTx.safeTxHash", "does not match the transaction")


def _check_binding(v, w):
    o = _obj({"version": _const("pq-gate/binding/1"), "mode": _enum("init", "existing"), "chainId": _CHAIN,
              "factory": _addr, "factoryDeployerSalt": _H32, "logic": _addr, "gate": _addr, "slot": _SLOT,
              "initHash": _null_or(_H32)})(v, w)
    if o["factoryDeployerSalt"] != FACTORY_DEPLOYER_SALT:
        _fail(w, "factoryDeployerSalt is not pad32('pq-gate/factory/v1')")
    if (o["initHash"] is None) != (o["mode"] == "existing"):
        _fail(w, "initHash must be null exactly when mode is existing")


def _check_state(v, w):
    _obj({"version": _const("pq-gate/state/1"), "next": _U32,
          "last": _null_or(_obj({"q": _U32, "fingerprint": _H32, "kind": _enum("action", "pq-only", "pop"),
                                 "nonce": _null_or(_U64), "deadline": _null_or(_U64)})),
          "pending": _null_or(_H32), "retired": _bool, "stopped": _bool})(v, w)


def _check_keybook(v, w):
    o = _obj({"version": _const("pq-gate/keybook/1"),
              "entries": _list(_obj({"name": _text, "slot": _SLOT, "lmsKey": _lms_key, "keyFingerprint": _H32,
                                     "how": _enum("ceremony", "second-channel"), "checkedWith": _str,
                                     "added": _iso}))})(v, w)
    if len({e["slot"] for e in o["entries"]}) != len(o["entries"]):
        _fail(w, "two entries for one slot")
    if len({e["lmsKey"][8:24] for e in o["entries"]}) != len(o["entries"]):
        _fail(w, "two entries share a key or an identifier")
    for i, e in enumerate(o["entries"]):
        if e["keyFingerprint"] != key_fingerprint(e["lmsKey"]):
            _fail(f"{w}.entries[{i}]", "keyFingerprint is not SHA-256 of lmsKey")


def _check_addressbook(v, w):
    _obj({"version": _const("pq-gate/addressbook/1"), "entries": _list(_obj({"address": _addr, "label": _str}))})(v, w)


# reviewer-kept choice: CAIP-10 addresses are lower case only (control-spec "All ids are exact lower-case strings")
def _caip10(v, w):
    if type(v) is not str or not _CAIP10.fullmatch(v):
        _fail(w, "must be CAIP-10 eip155:<chain>:0x<lower-case address>")
    return v


def _check_handoff(v, w):
    approval = {"reason": _text, "approvedBy": _text}
    _obj({"version": _const("pq-gate/handoff/1"), "chainId": _CHAIN, "block": _int(0, (1 << 64) - 1), "gate": _addr,
          "pattern": _enum("T1-timelock-proposer", "T2-proxyadmin-owner"),
          "protected": _list(_obj({"address": _addr, "label": _str})),
          "rights": _list(_obj({"target": _caip10, "power": _enum(*_POWERS)}), 1),
          "acceptedHatch": _null_or(_obj({"delaySeconds": _U32} | approval)),
          "noHatchAccepted": _null_or(_obj(approval)),
          "pendingOperations": _list(_obj({"id": _H32, "decision": _enum("cancel", "keep")} | approval)),
          "proxyAdmins": _list(_obj({"proxy": _addr, "proxyAdmin": _addr}))})(v, w)


_LOG_ENTRY = {
    "request": {"file": _str},
    "sig": {"slot": _SLOT, "lmsId": _hex(16), "q": _U32, "sigSha256": _H32},
    "leaf-reuse": {"slot": _SLOT, "lmsId": _hex(16), "q": _U32, "otherFingerprint": _H32},
    "bundle": {"slots": _list(_SLOT, 1, MAX_SIGNERS), "file": _str},
    "cancel": {"cancelsFingerprint": _H32},
    "key-status": {"slot": _SLOT, "lmsId": _hex(16), "state": _enum("live", "stopped", "retired"), "by": _str},
}
_EVIDENCE = _obj({"q": _U32, "txHash": _H32, "blockNumber": _int(0, (1 << 64) - 1), "blockHash": _H32,
                  "sigSha256": _H32, "messageFingerprint": _H32})


def _check_log_line(v, w):
    entry = v.get("entry") if type(v) is dict else None
    _enum(*_LOG_ENTRY)(entry, f"{w}.entry")
    base = {"version": _const("pq-gate/log/1"), "time": _iso, "entry": _str, "chainId": _CHAIN, "gate": _addr,
            "nonce": _U64, "kind": _enum("action", "pq-only"), "fingerprint": _H32}
    optional = {}
    if entry == "key-status":
        # reviewer-kept choice: a holder's report is about no request, so nonce, kind and fingerprint may be null
        base.update(nonce=_null_or(_U64), kind=_null_or(base["kind"]), fingerprint=_null_or(_H32))
        if v.get("state") == "retired":
            optional = {"evidence": _EVIDENCE}
    _obj(base | _LOG_ENTRY[entry], optional)(v, w)


_KINDS = {"init": _check_init, "calls": _check_calls, "request": _check_request, "sig": _check_sig,
          "pop": _check_pop, "bundle": _check_bundle, "binding": _check_binding, "state": _check_state,
          "keybook": _check_keybook, "addressbook": _check_addressbook, "handoff": _check_handoff}


def _parse(text, where):
    def pairs(items):
        d = {}
        for k, x in items:
            if k in d:
                _fail(where, f"duplicate key {_cut(repr(k))}")
            d[k] = x
        return d

    def constant(name):
        _fail(where, f"{name} is not JSON")
    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, RecursionError) as e:
        raise GateError(1, f"{where}: not valid JSON ({str(e)[:80]})") from None


def load(path: str, kind: str) -> dict:
    """Read and check one file of §5.3–5.5 / §5.10; GateError(1) on any fault. A `log` (JSON lines) comes
    back as {"entries": [line, …]}."""
    if kind != "log" and kind not in _KINDS:
        raise GateError(2, f"unknown file kind {kind!r}")
    try:
        with open(path, "rb") as f:
            raw = f.read() if kind == "log" else f.read(MAX_FILE_BYTES + 1)
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise GateError(1, f"{path}: cannot read ({_cut(e)})") from None
    if kind != "log" and len(raw) > MAX_FILE_BYTES:
        _fail(path, f"larger than {MAX_FILE_BYTES} bytes")
    if kind == "log":
        if text and not text.endswith("\n"):
            _fail(path, "last line is incomplete")
        entries = []
        for i, line in enumerate(text.split("\n")[:-1], 1):
            if len(line.encode("utf-8", "surrogatepass")) > MAX_FILE_BYTES:
                _fail(f"{path}:{i}", f"line longer than {MAX_FILE_BYTES} bytes")
            if not (line.startswith("{") and line.endswith("}")):
                _fail(f"{path}:{i}", "each line must be one JSON object")
            entries.append(_parse(line, f"{path}:{i}"))
            _check_log_line(entries[-1], f"{path}:{i}")
        return {"entries": entries}
    obj = _parse(text, path)
    _KINDS[kind](obj, path)
    return obj


# ---------------------------------------------------------------- read-only RPC

_READ_METHODS = frozenset({"eth_chainId", "eth_blockNumber", "eth_getBlockByNumber", "eth_call", "eth_getCode",
                           "eth_getLogs", "eth_getTransactionReceipt", "eth_getTransactionByHash"})


_RPC_MAX_BYTES = 8 << 20     # largest reply read; a bigger one is refused
_RPC_DEADLINE = 60.0         # seconds for one whole call, connect to last byte
_RPC_SOCKET_TIMEOUT = 30     # per socket operation, inside the deadline


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None          # urllib then raises HTTPError for the 3xx: refused, never followed


# no proxy (environment or system settings) and no redirects: the reply comes from the URL given, or not at all
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def rpc(url: str, method: str, params: list) -> object:
    """One JSON-RPC read. Any method outside the read-only allow-list, or a URL that is not http(s), is
    GateError(2) before any connection; a transport fault, a redirect, a reply over _RPC_MAX_BYTES or deeper than
    the JSON parser allows, no complete reply within _RPC_DEADLINE seconds, or an error reply is GateError(4).
    Proxy settings are ignored. Error texts name the host only, never the full URL (it may carry an access key)."""
    if method not in _READ_METHODS:
        raise GateError(2, f"rpc method {method!r:.60} is not on the read-only allow-list")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise GateError(2, "rpc endpoint must be an http or https URL")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    where = f"rpc {method} at {parts.hostname}"
    box = {}

    def call():
        try:
            with _OPENER.open(req, timeout=_RPC_SOCKET_TIMEOUT) as r:
                raw = r.read(_RPC_MAX_BYTES + 1)
            box["reply"] = None if len(raw) > _RPC_MAX_BYTES else json.loads(raw)
            box["big"] = len(raw) > _RPC_MAX_BYTES
        except (OSError, ValueError, http.client.HTTPException, RecursionError) as e:
            box["fault"] = type(e).__name__

    # ponytail: a thread past the deadline is abandoned, not killed; it ends at its next socket timeout. Fine for
    # one-shot CLI tools; a long-running caller would want a selector loop instead.
    worker = threading.Thread(target=call, daemon=True)
    worker.start()
    worker.join(_RPC_DEADLINE)
    if worker.is_alive():
        raise GateError(4, f"{where}: no complete reply within {_RPC_DEADLINE:.0f} s")
    if "fault" in box:
        raise GateError(4, f"{where}: {box['fault']}")
    if box.get("big"):
        raise GateError(4, f"{where}: reply larger than {_RPC_MAX_BYTES} bytes")
    reply = box.get("reply")
    if type(reply) is not dict or reply.get("id") != 1 or "error" in reply or "result" not in reply:
        raise GateError(4, f"{where}: error or malformed reply")
    return reply["result"]
