#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Unaudited research code. Test networks only. Not for use with funds or admin rights.
"""pqsign: the signer's tool for one hash-based key, one gate, one slot (design §5.7, §6.7; owned by GV-08b).

Every chain read goes through `common_block` (R-ST-3): both endpoints of endpoints.json, heads no older than
MAX_HEAD_AGE, B = the lower head minus READ_MARGIN, the same block hash at B, every value read at that hash. A failed
read, a disagreement or anything unclear never counts as the favourable answer: nothing is signed. Every `sign`,
actions included, reads both `nonce()` and `pqNonce()` (an action is checked against `nonce`, a PQ-only request against
`pqNonce`, R-PQO-6), so a failed or differing read of either, or a gate without `pqNonce()`, stops every `sign`
(exit 4 or 3). Leaf state, the
journal and every key file belong to KeyDir; this tool never touches them itself. A signature is made only through
KeyDir.sign, which forces the journal to disk first (R-ST-1).

Exit codes (§5.7): 0 done, 1 refused, 2 usage, 3 state (stopped, or a common-block condition failed), 4 chain or
address check failed, 5 declined at the prompt. Run as `python3 pqgate/pqsign.py <command> …` in pq-gate/.
"""
import argparse
import errno
import hashlib
import json
import os
import re
import sys
import termios
import time
import urllib.parse
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gatemsg as gm  # noqa: E402  (first: puts signer/ on sys.path)
from gatemsg import GateError  # noqa: E402
import decode  # noqa: E402
import gateaddr  # noqa: E402
import keydir  # noqa: E402
from keydir import KeyDir  # noqa: E402
from keccak import keccak256  # noqa: E402
import leg2  # noqa: E402

TTY = "/dev/tty"            # the terminal confirmations are read from (never stdin); tests point it at a file
MAX_HEAD_AGE = 120          # seconds (R-ST-3)
READ_MARGIN = 2             # blocks (R-ST-3)

_SIGNER_T = ["bool", "bytes16", "uint32", "uint8", "uint8", "bytes32"]
_CALL_T = "(address,uint256,bytes,uint256)"
_EXEC_T = [f"(uint64,uint64,{_CALL_T}[])", "(uint8,bytes)[]"]
_PQ_T = ["uint8", "uint64", "uint64", "(uint8,bytes)[]"]
_DEPLOY_T = ["(address,uint8,uint32,uint32,bytes[])", "bytes32", "bytes[]"]
_SAFE_T = ["address", "uint256", "bytes", "uint8", "uint256", "uint256", "uint256", "address", "address", "bytes"]
SEL_EXECUTE = gm.selector(f"execute({_EXEC_T[0]},{_EXEC_T[1]})")
SEL_EXEC_PQ = gm.selector("executePqOnly(uint8,uint64,uint64,(uint8,bytes)[])")
SEL_DEPLOY = gm.selector(f"deploy({_DEPLOY_T[0]},bytes32,bytes[])")
SEL_SAFE_EXEC = gm.selector(f"execTransaction({','.join(_SAFE_T)})")
SEL_KEYCALLS = (gm.selector("addSigner(uint8,bytes,bytes)"), gm.selector("replaceSignerKey(uint8,bytes,bytes)"))
_EVENTS = {"0x" + keccak256(s.encode()).hex(): kind for s, kind in (
    ("ActionExecuted(uint64,bytes32,uint8[],uint32[])", "action"),
    ("PqOnlyExecuted(uint64,uint8,uint8[],uint32[])", "pq-only"),
    ("SignerSet(uint8,bytes16,bytes,uint32)", "pop"))}
_PQ_ONLY_TEXT = {
    1: "PQ-ONLY OPERATION 1: PROPOSE REMOVING THE CLASSICAL APPROVER (the gate becomes PQ-only after dropDelay)",
    2: "PQ-ONLY OPERATION 2: CANCEL THE PENDING HATCH, IF ANY; either way it uses up only this pqNonce, never the "
       "action nonce"}
_QTY = re.compile(r"0x[0-9a-fA-F]{1,64}")
_H32 = re.compile(r"0x[0-9a-fA-F]{64}")
_DATA = re.compile(r"0x(?:[0-9a-fA-F]{2})*")


def _hx(b):
    return "0x" + b.hex()


def _a(n):
    return "0x%040x" % n


def _unhex(s):
    return bytes.fromhex(s[2:])


def _host(url):
    return urllib.parse.urlsplit(url).hostname


def _qty(x, what):
    if type(x) is not str or not _QTY.fullmatch(x):
        raise GateError(4, f"malformed {what} in an endpoint's reply; nothing signed or written")
    return int(x, 16)


def _hash(x, what):
    if type(x) is not str or not _H32.fullmatch(x):
        raise GateError(4, f"malformed {what} in an endpoint's reply; nothing signed or written")
    return x.lower()


def _data(x, what):
    """The bytes of a hex answer. Anything else (an object, a list, a number, null, odd or bad hex) is a failed
    read: GateError(4). Every endpoint answer that is sliced or decoded as bytes goes through here."""
    if type(x) is not str or not _DATA.fullmatch(x):
        raise GateError(4, f"malformed {what} in an endpoint's reply; nothing signed or written")
    return bytes.fromhex(x[2:])


def _span(s):
    return f"{s // 60} min {s % 60} s" if s >= 60 else f"{s} s"


def _iso_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- chain reads (R-ST-3)

def common_block(urls: tuple[str, str], now: int) -> tuple[int, str]:
    """(B, block hash) both endpoints agree on, or GateError(3) naming the condition that failed."""
    heads = []
    for name, u in zip("AB", urls):
        n = _qty(gm.rpc(u, "eth_blockNumber", []), "block number")
        blk = gm.rpc(u, "eth_getBlockByNumber", [hex(n), False])
        if type(blk) is not dict or _qty(blk.get("number"), "block number") != n:
            raise GateError(4, f"endpoint {name} ({_host(u)}) did not return its own head block {n}; nothing signed")
        age = now - _qty(blk.get("timestamp"), "block timestamp")
        if age > MAX_HEAD_AGE:
            raise GateError(3, f"endpoint {name} ({_host(u)}) head is {_span(age)} old (more than {MAX_HEAD_AGE} s); "
                               "nothing signed or written. Retry, or fix the endpoint or the clock")
        heads.append(n)
    b = min(heads) - READ_MARGIN
    hashes = []
    for name, u in zip("AB", urls):
        blk = gm.rpc(u, "eth_getBlockByNumber", [hex(b), False]) if b >= 0 else None
        if blk is None:
            raise GateError(3, f"endpoint {name} ({_host(u)}) has no block B = {b}; nothing signed or written")
        if type(blk) is not dict or _qty(blk.get("number"), "block number") != b:
            raise GateError(4, f"endpoint {name} ({_host(u)}) did not return block B = {b}; nothing signed or written")
        hashes.append(_hash(blk.get("hash"), "block hash"))
    if hashes[0] != hashes[1]:
        raise GateError(3, f"block hashes differ at B = {b} (endpoint A {hashes[0]}, endpoint B {hashes[1]}); "
                           "nothing signed or written")
    return b, hashes[0]


def _chain_at(urls, now, chain_id):
    """Both endpoints serve the bound chain; then the common block."""
    for name, u in zip("AB", urls):
        got = _qty(gm.rpc(u, "eth_chainId", []), "chain id")
        if got != chain_id:
            raise GateError(4, f"endpoint {name} ({_host(u)}) serves chain {got}, not {chain_id}; nothing signed")
    return common_block(urls, now)


def _view(urls, h, gate, data, types, what):
    """One gate view read at block hash h from each endpoint: [values from A, values from B]."""
    out = []
    for name, u in zip("AB", urls):
        raw = _data(gm.rpc(u, "eth_call", [{"to": _a(gate), "data": _hx(data)}, {"blockHash": h}]), what)
        try:
            out.append(tuple(decode._decode(types, raw)))
        except decode._Bad:
            raise GateError(4, f"endpoint {name} ({_host(u)}) gave a malformed {what}; nothing signed") from None
    return out


def _same(pair, what, b):
    if pair[0] != pair[1]:
        raise GateError(3, f"the endpoints disagree on {what} at B = {b}; nothing signed or written")
    return pair[0]


def _signers(urls, h, gate, slot):
    return _view(urls, h, gate, gm.selector("signer(uint8)") + slot.to_bytes(32, "big"), _SIGNER_T, f"signer({slot})")


def _gate(urls, b, h, gate):
    one = lambda sig, t: _same([v[0] for v in _view(urls, h, gate, gm.selector(sig), [t], sig)], sig, b)  # noqa: E731
    hatch = _same(_view(urls, h, gate, gm.selector("hatch()"), ["bytes32", "uint40", "uint40"], "hatch()"), "hatch()", b)
    return {"nonce": one("nonce()", "uint64"), "pq_nonce": one("pqNonce()", "uint64"),
            "classical": one("classical()", "address"),
            "threshold": one("threshold()", "uint8"), "active": one("activeSlots()", "uint16"),
            "hatch_pending": hatch[0] != bytes(32)}


def _own(s, pub):
    """signer(slot) shows this directory's own key, active."""
    return s[0] and (s[1], s[3], s[4], s[5]) == (pub[8:24], int.from_bytes(pub[:4], "big"), 3, pub[24:])


def _no_code(urls, b, h, gate):
    for name, u in zip("AB", urls):
        if gm.rpc(u, "eth_getCode", [_a(gate), {"blockHash": h}]) != "0x":
            raise GateError(4, f"endpoint {name} shows code (or no clear answer) at the bound gate {_a(gate)} at B = {b}: "
                               "the binding can no longer change")


# ---------------------------------------------------------------- the two rules of the contract update (GV-30)

def check_nonce(req: dict, gate_state: dict) -> None:
    """R-EXE-12a: sign only the gate's current counter for the request's kind: `nonce()` for an action, `pqNonce()`
    for a PQ-only operation (R-PQO-6). Both were read at the common block by _gate; there is no fallback."""
    name, cur = ("pqNonce", gate_state["pq_nonce"]) if req["kind"] == "pq-only" else ("nonce", gate_state["nonce"])
    if req["nonce"] != cur:
        raise GateError(4, f"the request's nonce {req['nonce']} is not the gate's current {name} {cur} "
                           "(R-EXE-12a); nothing signed")


def signer_only_leaves(req: dict, gate: int, hatch_pending: bool) -> tuple[bool, bool]:
    """(key_only, hatch_pending) for KeyDir.sign, whose R-ST-8 refusal opens the reserved leaves only to key-only
    actions (R-EXE-7) and to the PQ-only operations. The one place this tool decides that range for a request."""
    return req["kind"] == "action" and gm.key_only(gate, req["_calls"]), req["kind"] == "pq-only" and hatch_pending


# ---------------------------------------------------------------- local inputs

def _binding(kd):
    b = kd.binding()
    if b is None:
        raise GateError(1, "this key directory is not bound to a gate; run bind")
    return {"chain": int(b["chainId"]), "gate": int(b["gate"], 16), "slot": b["slot"], "mode": b["mode"],
            "factory": int(b["factory"], 16)}


def _bound(req, bnd, where):
    if (req["chainId"], req["gate"]) != (bnd["chain"], bnd["gate"]):
        raise GateError(1, f"{where} is for chain {req['chainId']}, gate {_a(req['gate'])}; this key is bound to chain "
                           f"{bnd['chain']}, gate {_a(bnd['gate'])} (R-KEY-3); nothing signed")
    return req


def _request(path, bnd):
    return _bound(gm._KINDS["request"](gm.load(path, "request"), path), bnd, path)


def _read_nofollow(path):
    """An output file's bytes; None if there is none. A link (ELOOP) or an unreadable entry raises OSError."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        return f.read()


def _taken(path):
    stem, ext = os.path.splitext(path)
    return GateError(1, f"{path} holds another request's signature (or a file this tool does not recognise) that has not "
                        f"been moved away; it is never replaced. Move it (for example to {stem}-<n>{ext}) and run again. "
                        "No new leaf used; nothing written")


def _read_out(path):
    try:
        return _read_nofollow(path)
    except OSError as e:
        raise GateError(1, f"{path} cannot be read without following a link ({e.strerror}); move it away. No new "
                           "leaf used; nothing written") from None


def _reissue(kd, msg):
    """True when KeyDir.sign would re-issue its last journalled signature (R-ST-2) instead of using a new leaf.
    Mirrors KeyDir.sign's own test; a new leaf is never used while an output file exists (ruling 4).
    Keep the backend test: an HSM key whose `last` matches is refused by KeyDir.sign before any leaf only because
    KeyDir.recover() re-appends a missing state.last journal line (the journal repair); without that repair, dropping
    the test would let an HSM key sign at a new leaf while an output file exists."""
    last = kd.state()["last"]
    return kd.key()["backend"] == "soft" and last is not None and last["fingerprint"] == _hx(gm.fingerprint(msg))


def _out_free(path, data=None):
    """Before any leaf is used or anything is written: `path` must be absent, or hold exactly `data` when given."""
    old = _read_out(path)
    if old is not None and old != data:
        raise _taken(path)


def _again(key, path, rerun, new):
    """What to do after an exit 3 at W7: a soft key re-issues (R-ST-2); a hardware module never does (R-ST-7)."""
    if key["backend"] == "soft":
        return f"move {path} away, then {rerun}: it gives the same signature at the same leaf (R-ST-2)"
    return f"a hardware module cannot re-issue it (R-ST-7): the leaf is spent and this signature is lost; tell the " \
           f"coordinator, who needs {new}"


def _release(path, data, used, again, reissue=False):
    """Write an output after its leaf is journalled (W7), never over a different file. On a re-issue (no new leaf) a
    different file is refused with exit 1; otherwise any failure is GateError(3) saying what was already done
    (`used`) and how to get the file (`again`); never a traceback."""
    old = _read_out(path) if reissue else None
    if old is not None:
        if old != data:
            raise _taken(path)
        return
    try:
        old = _read_nofollow(path)
        if old is None:
            keydir.write_out(path, data)
        elif old != data:
            raise OSError(errno.EEXIST, "a different file appeared there")
    except OSError as e:
        raise GateError(3, f"{used}, but {path} was not written ({e.strerror or e}); {again}") from None


def _ask(prompt):
    """One line typed at the terminal (never stdin), at most 64 characters; None without a terminal."""
    try:
        fd = os.open(TTY, os.O_RDWR | os.O_NOCTTY)
    except OSError:
        return None
    try:
        if os.isatty(fd):
            termios.tcflush(fd, termios.TCIFLUSH)     # discard anything typed before the prompt appeared
            os.write(fd, prompt.encode())
        # a file or pipe given as TTY (tests) has no input queue to discard: it is read as it is
        got = b""
        while (c := os.read(fd, 1)) not in (b"", b"\n"):
            got += c
            if len(got) > 64:
                return None
        return got.decode("ascii", "replace")
    finally:
        os.close(fd)


def _flag_addr(v, name):
    try:
        return gm._addr(v, name)
    except GateError as e:
        raise GateError(2, e.message) from None


def _leaves(key, nxt):
    top = 1 << keydir.HEIGHT[key["lmsType"]]
    left = top - nxt
    low = "  WARNING: few leaves left, replace this key (R-MGT-6)" if left * 10 < top or left < 1024 else ""
    return f"leaves left: {left} of {top} (the last {gm.RESERVED_LEAVES} only for key management and PQ-only, the " \
           f"last {gm.EVICTION_LEAVES} only for key management){low}"


def _display(kd, req, now, quorum=None):
    """§6.7 step 3: the decoded action (key book checked) and the deadline."""
    counter = "pqNonce" if req["kind"] == "pq-only" else "nonce"
    print(f"REQUEST: {req['kind']} at {counter} {req['nonce']} for gate {_a(req['gate'])} on chain {req['chainId']}")
    if req["kind"] == "action":
        try:
            lines = decode.decode_action(req["gate"], req["_calls"], kd.addressbook(), kd.keybook(), quorum=quorum)
        except decode.KeyNotInBook as e:
            raise GateError(1, f"{e} (R-ST-11); nothing signed") from None
        print(decode.render(lines))
        _carried_pops(req)
    else:
        print(_PQ_ONLY_TEXT[req["op"]])
    left = req["deadline"] - now
    when = datetime.fromtimestamp(req["deadline"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    print(f"DEADLINE: {when} UTC ({'in %d h %d min' % divmod(left // 60, 60) if left >= 0 else 'PASSED'})")


def _target_codes(kd, req, now, chain_id):
    """F2-1 option B: a call with data to an address with no code makes the gate refuse the whole action
    (NoCodeAtTarget, option A); a value-only call to it succeeds and runs nothing. One line per distinct call target
    whose code at the common block (R-ST-3) is empty, or is not known (a failed read or differing endpoints; never
    taken as "has code"). Shows only; refuses nothing."""
    targets = list(dict.fromkeys(c.target for c in req.get("_calls") or []))
    if not targets:
        return
    try:
        urls = kd.endpoints()
        b, h = _chain_at(urls, now, chain_id)
    except GateError as e:
        b, why = None, e.message
    lines = []
    for t in targets:
        if b is not None:
            try:
                codes = [_data(gm.rpc(u, "eth_getCode", [_a(t), {"blockHash": h}]), "code") for u in urls]
                why = None if codes[0] == codes[1] else f"the endpoints disagree at B = {b}"
            except GateError as e:
                why = e.message
        if why is not None:
            lines.append(decode.Line(0, "danger", f"TARGET CODE UNKNOWN: {_a(t)} ({why}); a call with data to an "
                                                  "address with no code makes the gate refuse the whole action; a "
                                                  "value-only call to it succeeds and runs nothing: check this target "
                                                  "yourself"))
        elif not codes[0]:
            lines.append(decode.Line(0, "danger", f"TARGET HAS NO CODE: {_a(t)} at B = {b}; a call with data to it "
                                                  "makes the gate refuse the whole action (NoCodeAtTarget); a "
                                                  "value-only call succeeds and runs nothing. A target that an "
                                                  "earlier call in this action creates also shows here as having no "
                                                  "code"))
    if lines:
        print(decode.render(lines))


def _carried_pops(req):
    """RV3-1: a pop inside an addSigner/replaceSignerKey call of the action at a leaf the gate refuses (the rule of
    gatemsg._check_pop), or one whose call, key type or q cannot be read, is refused: never signed, never passed."""
    for i, c in enumerate(req["_calls"], 1):
        if c.target != req["gate"] or c.data[:4] not in SEL_KEYCALLS:
            continue
        try:
            _, key, pop = decode._decode(["uint8", "bytes", "bytes"], c.data[4:])
            if len(pop) < 4:
                raise ValueError("pop shorter than its 4-byte q")
            if not gm.pop_leaf_reserved(int.from_bytes(key[:4], "big"), int.from_bytes(pop[:4], "big")):
                continue
            why = f"its pop is at leaf {int.from_bytes(pop[:4], 'big')}, in the last {gm.RESERVED_LEAVES} leaves of the " \
                  "key: the gate refuses it (ReservedLeaf)"
        except (decode._Bad, IndexError, KeyError, ValueError) as e:
            why = f"its key or pop cannot be read ({str(e) or type(e).__name__}): the gate would refuse it"
        raise GateError(1, f"CALL {i}: {why}; nothing signed")


def _tail(req, fp):
    """§6.7 step 3, last: the note as untrusted text; then the fingerprint to compare."""
    if req.get("note"):
        print(decode.render([decode.Line(0, "warn", "UNTRUSTED TEXT from the request, checked by nobody: " + req["note"])]))
    print(f"FINGERPRINT: {_hx(fp)}  (compare {fp.hex()[:8]} with the other signers over a second channel)")


# ---------------------------------------------------------------- commands

def cmd_keygen(a):
    with KeyDir(a.dir) as kd:
        k = kd.create(a.lms_type, a.backend, a.adapter, a.hsm_label)
    pub = _unhex(k["publicKey"])
    print(f"public key: {k['publicKey']}\nidentifier: {k['lmsId']}\nkey fingerprint: {gm.key_fingerprint(pub).hex()[:16]}")


def cmd_bind(a):
    now = int(time.time())
    factory = _flag_addr(a.factory, "--factory")
    base = {"version": "pq-gate/binding/1", "chainId": str(a.chain_id), "factory": _a(factory),
            "factoryDeployerSalt": _hx(gm.FACTORY_DEPLOYER_SALT), "slot": a.slot}
    with KeyDir(a.dir) as kd:
        kd.recover()
        pub = _unhex(kd.key()["publicKey"])
        old = kd.binding()
        if a.existing:
            if a.gate is None or a.init or a.expect_gate:
                raise GateError(2, "bind --existing takes --gate, not --init or --expect-gate")
            gate = _flag_addr(a.gate, "--gate")
            urls = kd.endpoints()
            _chain_at(urls, now, a.chain_id)   # R-ST-3 freshness; check_existing then reads at its own agreed block
            logic, limits = gateaddr.check_existing(urls, factory, gate, a.factory_artifact, chain_id=a.chain_id)
            for line in limits:
                print(f"LIMIT OF THIS CHECK: {line}")
            new = base | {"mode": "existing", "logic": _a(logic), "gate": _a(gate), "initHash": None}
        else:
            if a.init is None or a.gate:
                raise GateError(2, "bind takes --init (or --existing with --gate)")
            gateaddr.check_factory(factory, a.factory_artifact)
            init = gm.load(a.init, "init")
            if int(init["chainId"]) != a.chain_id or int(init["factory"], 16) != factory:
                raise GateError(1, f"{a.init} names another chain or factory than --chain-id and --factory")
            keys = tuple(_unhex(k) for k in init["lmsKeys"])
            if a.slot >= len(keys) or keys[a.slot] != pub:
                raise GateError(1, f"{a.init} does not hold this directory's own key at slot {a.slot}")
            ih = gm.init_hash(_unhex(init["salt"]), gm.GateInit(int(init["classical"], 16), init["threshold"],
                                                               int(init["dropDelay"]), int(init["hatchDelay"]), keys))
            gate = gateaddr.predict(factory, ih)
            if a.expect_gate is not None and _flag_addr(a.expect_gate, "--expect-gate") != gate:
                raise GateError(4, f"the derived gate {_a(gate)} is not --expect-gate {a.expect_gate}; nothing written")
            new = base | {"mode": "init", "logic": _a(gateaddr.logic_address(factory)), "gate": _a(gate),
                          "initHash": _hx(ih)}
        if old is not None and old != new:     # a re-bind: only while the bound gate has no code (and KeyDir checks
            urls = kd.endpoints()              # that no action or PQ-only signature was released)
            b, h = _chain_at(urls, now, int(old["chainId"]))
            _no_code(urls, b, h, int(old["gate"], 16))
        if old != new:
            kd.write_binding(new)
    print(f"bound: slot {a.slot} of gate {_a(gate)} on chain {a.chain_id} (mode {new['mode']})")


def cmd_pop(a):
    now = int(time.time())
    with KeyDir(a.dir) as kd:
        kd.recover()
        key, bnd = kd.key(), _binding(kd)
        pub, slot = _unhex(key["publicKey"]), bnd["slot"]
        if (a.for_ == "init") != (bnd["mode"] == "init"):
            raise GateError(1, f"pop --for {a.for_} does not fit a binding made with mode {bnd['mode']}")
        if a.for_ != "init":
            urls = kd.endpoints()
            b, h = _chain_at(urls, now, bnd["chain"])
            s = _same(_signers(urls, h, bnd["gate"], slot), f"signer({slot})", b)
            if a.for_ == "add" and s[0]:
                raise GateError(1, f"slot {slot} is active on the gate at B = {b}: addSigner would revert; nothing signed")
            if a.for_ == "replace" and (not s[0] or (s[1], s[5]) == (pub[8:24], pub[24:])):
                raise GateError(1, f"slot {slot} is not active with another key at B = {b}: replaceSignerKey does not fit; "
                                   "nothing signed")
        msg = gm.pop_message(bnd["chain"], bnd["gate"], slot, pub)
        again = _reissue(kd, msg)
        if not again:
            _out_free(a.out)
        q, sig = kd.sign(msg, "pop", None, None, None, None, False, False)
        out = {"version": "pq-gate/sig/1", "kind": "pop", "chainId": str(bnd["chain"]), "gate": _a(bnd["gate"]),
               "slot": slot, "lmsId": key["lmsId"], "q": q, "fingerprint": _hx(gm.fingerprint(msg)), "lmsSig": _hx(sig),
               "lmsKey": key["publicKey"], "popFor": a.for_}
        _release(a.out, (json.dumps(out, indent=1) + "\n").encode(), f"leaf {q} was used and journalled",
                 _again(key, a.out, "run pop again with the same binding", "a new proof of possession"), again)
    print(f"proof of possession for slot {slot} at leaf {q}; wrote {a.out}. Key fingerprint "
          f"{gm.key_fingerprint(pub).hex()[:16]}: read it to each other signer over a call")


def cmd_endpoints_set(a):
    parts = [urllib.parse.urlsplit(u) for u in (a.rpc, a.rpc2)]
    if any(p.scheme not in ("http", "https") or not p.hostname for p in parts):
        raise GateError(1, "two http or https URLs needed; nothing written")
    if parts[0].hostname == parts[1].hostname:
        raise GateError(1, f"both endpoints have the same host ({parts[0].hostname}); choose two operators (R-ST-3); "
                           "nothing written")
    # Not built: writing endpoints.json needs a KeyDir method.
    raise GateError(1, "endpoints set cannot write endpoints.json yet: KeyDir has no writer for it; nothing written")


def cmd_status(a):
    now = int(time.time())
    with KeyDir(a.dir) as kd:
        kd.recover()
        st, key, bnd = kd.state(), kd.key(), _binding(kd)
        print(f"gate {_a(bnd['gate'])} on chain {bnd['chain']}, slot {bnd['slot']} (binding mode {bnd['mode']})")
        print(f"local next {st['next']}; {_leaves(key, st['next'])}")
        print(f"retired: {st['retired']}; stopped: {st['stopped']}")
        urls = kd.endpoints()
        b, h = _chain_at(urls, now, bnd["chain"])
        pub = _unhex(key["publicKey"])
        for name, s in zip("AB", _signers(urls, h, bnd["gate"], bnd["slot"])):
            print(f"endpoint {name} at B = {b}: slot {'active' if s[0] else 'INACTIVE'}, "
                  f"{'your key' if _own(s, pub) else 'NOT YOUR KEY'}, on-chain next {s[2]}"
                  + ("  CHAIN AHEAD OF LOCAL NEXT: sign will stop this key; run check-consumed" if s[2] > st["next"] else ""))


def cmd_retire(a):
    with KeyDir(a.dir) as kd:
        kd.recover()
        kd.retire()
    print("retired: this key never signs again")


def cmd_restart(a):
    now = int(time.time())
    with KeyDir(a.dir) as kd:
        kd.recover()
        st, bnd = kd.state(), _binding(kd)
        urls = kd.endpoints()
        b, h = _chain_at(urls, now, bnd["chain"])
        x, y = (s[2] for s in _signers(urls, h, bnd["gate"], bnd["slot"]))
        print(f"slot {bnd['slot']}: local next {st['next']}; endpoint A says {x}, endpoint B says {y} at B = {b}")
        if x != y or max(x, y) > st["next"]:
            raise GateError(3, "the endpoints disagree or show the chain ahead; still stopped. Run check-consumed, "
                               "or replace a lying endpoint (R-ST-3)")
        if _ask(f"Type the on-chain next ({x}) to restart: ") != str(x):
            raise GateError(5, "the on-chain next was not typed; still stopped")
        kd.restart([x, y])
    print("restarted")


def cmd_keybook_add(a):
    with KeyDir(a.dir) as kd:
        kd.recover()
        bnd = _binding(kd)
        pop = gm.load(a.pop, "pop")
        if (int(pop["chainId"]), int(pop["gate"], 16)) != (bnd["chain"], bnd["gate"]):
            raise GateError(1, f"{a.pop} is for another chain or gate than this key's binding; nothing added")
        key, sig = _unhex(pop["lmsKey"]), _unhex(pop["lmsSig"])
        msg = gm.pop_message(bnd["chain"], bnd["gate"], pop["slot"], key)
        if leg2.lms_candidate_root(key[8:24], int.from_bytes(key[:4], "big"), 3, msg, sig) != (key[24:], pop["q"]):
            raise GateError(1, f"{a.pop}: the signature does not verify against its key and popMessage; nothing added")
        kfp = gm.key_fingerprint(key)
        print(f"key for slot {pop['slot']}, key fingerprint {kfp.hex()[:16]}")
        typed = _ask("Type the first 16 hex digits the slot's holder reads out to you over a call: ")
        if typed is None or typed.lower() != kfp.hex()[:16]:
            raise GateError(5, "the key fingerprint typed does not match; nothing added")
        kd.keybook_add({"name": a.name, "slot": pop["slot"], "lmsKey": pop["lmsKey"], "keyFingerprint": _hx(kfp),
                        "how": a.how, "checkedWith": a.checked_with, "added": _iso_now()})
    print(f"added to your key book: slot {pop['slot']}")


def cmd_show(a):
    now = int(time.time())
    with KeyDir(a.dir) as kd:          # a read-only directory (binding and address book only) is enough
        bnd = _binding(kd)
        if a.request:
            req, bundle = _request(a.request, bnd), None
        else:
            bundle = gm.load(a.bundle, "bundle")
            req = _bound(gm._KINDS["request"](bundle["request"], a.bundle), bnd, a.bundle)
        print("SHOW READS THE CHAIN ONLY FOR THE CODE OF EACH CALL TARGET: classical, nonce and slots are as the "
              "file states them; sign checks them on chain")
        _display(kd, req, now)
        _target_codes(kd, req, now, bnd["chain"])
        _tail(req, gm.fingerprint(req["_message"]))
    if bundle:
        print("signatures: " + ", ".join(f"slot {s['slot']} leaf {s['q']}" for s in bundle["signatures"]))
        tx = bundle["safeTx"]
        if tx:
            h = gm.safe_tx_hash(int(tx["chainId"]), int(tx["safe"], 16), tx)
            print(f"safeTxHash: {_hx(h)} (Safe {tx['safe']}, Safe nonce {tx['nonce']}): compare with your wallet")


def cmd_sign(a):
    now = int(time.time())
    with KeyDir(a.dir) as kd:
        kd.recover()
        st, key, bnd = kd.state(), kd.key(), _binding(kd)
        if st["retired"]:
            raise GateError(1, "this key is retired and never signs again")
        if st["stopped"]:
            raise GateError(3, "this key is stopped; run check-consumed, then restart (R-ST-3)")
        req = _request(a.request, bnd)
        gate, slot, pub = bnd["gate"], bnd["slot"], _unhex(key["publicKey"])
        again = _reissue(kd, req["_message"])
        if not again:
            _out_free("sig.json")
        urls = kd.endpoints()
        b, h = _chain_at(urls, now, bnd["chain"])
        pair = _signers(urls, h, gate, slot)
        for name, s in zip("AB", pair):
            if not _own(s, pub):
                raise GateError(4, f"endpoint {name}: slot {slot} is not active with this directory's key at B = {b}; "
                                   "nothing signed")
        kd.check_chain([s[2] for s in pair])          # chain ahead or endpoints differing: stopped, never retired
        g = _gate(urls, b, h, gate)
        check_nonce(req, g)
        if req["kind"] == "action" and req["classical"] != g["classical"] or \
                req["kind"] == "pq-only" and req.get("classical") not in (None, g["classical"]):
            raise GateError(4, f"the request's classical approver differs from the gate's {_a(g['classical'])}; nothing signed")
        if req["kind"] == "pq-only" and g["classical"] == 0:
            raise GateError(4, "the gate has no classical approver: executePqOnly would revert (NoClassical); "
                               "in phase 2 an empty action is the cancel")
        if req["deadline"] < now or req["deadline"] > now + gm.MAX_DEADLINE_AHEAD:
            raise GateError(1, f"deadline {req['deadline']} is in the past or more than 7 days after this clock ({now}) "
                               "(R-ST-12); nothing signed")
        if req["kind"] == "action":
            msg = gm.action_message(bnd["chain"], gate, g["classical"], req["nonce"], req["deadline"], req["_calls"])
        else:
            msg = gm.pq_only_message(bnd["chain"], gate, req["op"], req["nonce"], req["deadline"])
        fp = gm.fingerprint(msg)
        _display(kd, req, now, quorum=(g["threshold"], bin(g["active"]).count("1")))
        if req["kind"] == "action":
            print(f"SIMULATION at B = {b}: each call alone, from the gate's address; state changes of earlier calls are "
                  "NOT carried into later ones")
            for i, c in enumerate(req["_calls"], 1):
                for name, u in zip("AB", urls):
                    try:
                        gm.rpc(u, "eth_call", [{"from": _a(gate), "to": _a(c.target), "value": hex(c.value),
                                                "data": _hx(c.data)}, {"blockHash": h}])
                        res = "succeeds"
                    except GateError as e:
                        # ponytail: gatemsg.rpc does not hand back the endpoint's error data, so no revert reason here
                        res = f"FAILED (reverted, or the endpoint refused): {e.message}"
                    print(f"  call {i}, endpoint {name}: {res}")
        if g["hatch_pending"]:
            print("A HATCH IS PENDING on the gate")
        print(f"slot {slot}, local next {st['next']}; {_leaves(key, st['next'])}")
        _tail(req, fp)
        if a.yes:
            # ponytail: --yes is for tests and is not refused outside them; that refusal (and the refusal of GV-26 test
            # keys) must exist before any real key is used
            print("NO HUMAN READ THIS REQUEST")
        elif not decode.confirm(fp, TTY):
            raise GateError(5, "not confirmed; nothing signed")
        key_only, hatch_pending = signer_only_leaves(req, gate, g["hatch_pending"])
        pq = req["kind"] == "pq-only"
        q, sig = kd.sign(msg, req["kind"], req["op"] if pq else None, req["nonce"], req["deadline"],
                         None if pq else len(req["_calls"]), key_only, hatch_pending)
        out = {"version": "pq-gate/sig/1", "kind": req["kind"], "chainId": str(bnd["chain"]), "gate": _a(gate),
               "nonce": str(req["nonce"]), "slot": slot, "lmsId": key["lmsId"], "q": q, "fingerprint": _hx(fp),
               "lmsSig": _hx(sig)}
        _release("sig.json", (json.dumps(out, indent=1) + "\n").encode(), f"leaf {q} was used and journalled",
                 _again(key, "sig.json", "run the same request again", "a new request"), again)
    print(f"signed at leaf {q}; wrote sig.json")


def _uses(url, b, bnd, pub, nxt):
    """(q, txHash, blockNumber, blockHash) of every log of the gate up to B that uses this slot at a leaf >= nxt."""
    logs = gm.rpc(url, "eth_getLogs", [{"address": _a(bnd["gate"]), "topics": [list(_EVENTS)], "fromBlock": "0x0",
                                        "toBlock": hex(b)}])
    out = set()
    try:
        for g in logs:
            topics = [t.lower() for t in g["topics"]]
            kind = _EVENTS.get(topics[0])
            if g.get("removed") is True or int(g["address"], 16) != bnd["gate"] or kind is None or \
                    _qty(g["blockNumber"], "log block") > b:
                continue
            data = _data(g["data"], "log data")
            if kind == "action":
                _, slots, leaves = decode._decode(["bytes32", "uint8[]", "uint32[]"], data)
            elif kind == "pq-only":
                _, slots, leaves = decode._decode(["uint8", "uint8[]", "uint32[]"], data)
            else:
                _, key, first = decode._decode(["bytes16", "bytes", "uint32"], data)
                mine = int(topics[1], 16) == bnd["slot"] and key == pub and first > 0
                slots, leaves = ([bnd["slot"]], [first - 1]) if mine else ([], [])
            out |= {(q, _hash(g["transactionHash"], "transaction hash"), _qty(g["blockNumber"], "log block"),
                     _hash(g["blockHash"], "log block hash")) for s, q in zip(slots, leaves) if s == bnd["slot"] and q >= nxt}
    except (decode._Bad, KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
        raise GateError(4, f"malformed log from {_host(url)} ({type(e).__name__}); nothing written") from None
    return out


def _signed(tx, bnd, pub):
    """(message, this slot's signature, what) found in a transaction: a direct gate call, one inside a Safe
    execTransaction, or the factory's deploy. Any other nesting gives nothing (no proof)."""
    chain, gate, slot = bnd["chain"], bnd["gate"], bnd["slot"]
    to, data, classicals = int(tx["to"], 16), _data(tx["input"], "transaction input"), [int(tx["from"], 16), 0]
    if to != gate and data[:4] == SEL_SAFE_EXEC:
        v = decode._decode(_SAFE_T, data[4:])
        if v[0] != gate:
            return []
        classicals, to, data = [to], gate, v[2]
    s, body, out = data[:4], data[4:], []
    if to == gate and s == SEL_EXECUTE:
        (nonce, deadline, calls), sigs = decode._decode(_EXEC_T, body)
        calls = [gm.Call(*c) for c in calls]
        what = f"action at nonce {nonce}, deadline {deadline}, {len(calls)} call(s)"
        out += [(gm.action_message(chain, gate, c, nonce, deadline, calls), sg, what)
                for c in classicals for sl, sg in sigs if sl == slot]
        for c in calls:
            if c.target == gate and c.data[:4] in SEL_KEYCALLS:
                sl, k, pop = decode._decode(["uint8", "bytes", "bytes"], c.data[4:])
                if sl == slot and k == pub:
                    out.append((gm.pop_message(chain, gate, slot, pub), pop, "proof of possession inside an action"))
    elif to == gate and s == SEL_EXEC_PQ:
        op, nonce, deadline, sigs = decode._decode(_PQ_T, body)
        out += [(gm.pq_only_message(chain, gate, op, nonce, deadline), sg, f"PQ-only operation {op} at nonce {nonce}")
                for sl, sg in sigs if sl == slot]
    elif to == bnd["factory"] and s == SEL_DEPLOY:
        init, _, pops = decode._decode(_DEPLOY_T, body)
        if slot < min(len(init[4]), len(pops)) and init[4][slot] == pub:
            out.append((gm.pop_message(chain, gate, slot, pub), pops[slot], "proof of possession in the deployment"))
    return out


def cmd_check_consumed(a):
    now = int(time.time())
    with KeyDir(a.dir) as kd:
        kd.recover()
        st, key, bnd = kd.state(), kd.key(), _binding(kd)
        pub, nxt = _unhex(key["publicKey"]), st["next"]
        urls = kd.endpoints()
        b, h = _chain_at(urls, now, bnd["chain"])
        a_uses, b_uses = (_uses(u, b, bnd, pub, nxt) for u in urls)
        if a_uses != b_uses:
            raise GateError(3, f"the endpoints disagree on the gate's logs up to B = {b}: nothing is retired on this and "
                               "the key stays as it is. Check a third source you trust and tell the other signers (R-ST-3)")
        if not a_uses:
            print(f"no use of slot {bnd['slot']} at a leaf at or above {nxt} in the gate's logs up to B = {b}")
            return 0
        found = None
        for (q, tx, number, block_hash), u in ((c, u) for c in sorted(a_uses) for u in urls):
            try:
                pairs = _signed(gm.rpc(u, "eth_getTransactionByHash", [tx]), bnd, pub)
            except (decode._Bad, KeyError, TypeError, ValueError, AttributeError, IndexError):
                continue     # not decodable here: no proof from this answer
            found = next(((q, tx, number, block_hash, m, sg, what) for m, sg, what in pairs
                          if leg2.lms_candidate_root(pub[8:24], key["lmsType"], 3, m, sg) == (pub[24:], q)), None)
            if found:
                break
        if found is None:
            print(f"NO PROOF: no signature of your key at a leaf at or above {nxt}. Treat this as an endpoint fault "
                  "(R-ST-3, endpoints disagree).")
            return 1
        q, tx, number, block_hash, msg, sig, what = found
        print(f"slot {bnd['slot']}, leaf {q} (your local next is {nxt}), transaction {tx} in block {number}; the signature "
              f"verifies under YOUR key {gm.key_fingerprint(pub).hex()[:16]} over: {what} (message fingerprint "
              f"{_hx(gm.fingerprint(msg))}). Another copy of this key directory signed it.")
        evidence = {"q": q, "txHash": tx, "blockNumber": number, "blockHash": block_hash,
                    "sigSha256": _hx(hashlib.sha256(sig).digest()), "messageFingerprint": _hx(gm.fingerprint(msg))}
        data = (json.dumps(evidence, indent=1) + "\n").encode()
        _out_free("retire.json", data=data)
        if _ask("Type retire to retire this key: ") != "retire":
            raise GateError(5, "not retired; nothing written")
        kd.retire(evidence)
        _release("retire.json", data, "the key is retired and the evidence is in its journal's retire line",
                 "copy the evidence from that line, or move retire.json away and run check-consumed again")
    print("retired. Send retire.json to the coordinator (pqcollect key-status --state retired --evidence retire.json)")


# ---------------------------------------------------------------- main

def _pos_int(v):
    n = int(v)
    if n <= 0:
        raise ValueError(v)
    return n


def _parser():
    p = argparse.ArgumentParser(prog="pqsign")
    sub = p.add_subparsers(dest="cmd", required=True)

    def cmd(name, fn, where=sub):
        c = where.add_parser(name)
        c.set_defaults(fn=fn)
        c.add_argument("--dir", required=True)
        return c
    c = cmd("keygen", cmd_keygen)
    c.add_argument("--lms-type", type=int, choices=(6, 7, 8), required=True)
    c.add_argument("--backend", choices=("soft", "hsm"), default="soft")
    c.add_argument("--adapter")
    c.add_argument("--hsm-label")
    c = cmd("bind", cmd_bind)
    c.add_argument("--chain-id", type=_pos_int, required=True)
    c.add_argument("--factory", required=True)
    c.add_argument("--factory-artifact", required=True)
    c.add_argument("--slot", type=int, required=True)
    c.add_argument("--init")
    c.add_argument("--expect-gate")
    c.add_argument("--existing", action="store_true", help="bind to a live gate; such a binding can never be changed "
                   "(its gate has code), so a key bound to the wrong slot is replaced by a new key")
    c.add_argument("--gate")
    c = cmd("pop", cmd_pop)
    c.add_argument("--for", dest="for_", choices=("init", "add", "replace"), required=True)
    c.add_argument("--out", default="pop.json")
    c = cmd("set", cmd_endpoints_set, sub.add_parser("endpoints").add_subparsers(dest="sub", required=True))
    c.add_argument("--rpc", required=True)
    c.add_argument("--rpc2", required=True)
    cmd("check-consumed", cmd_check_consumed)
    c = cmd("add", cmd_keybook_add, sub.add_parser("keybook").add_subparsers(dest="sub", required=True))
    c.add_argument("--pop", required=True)
    c.add_argument("--name", required=True)
    c.add_argument("--how", choices=("ceremony", "second-channel"), required=True)
    c.add_argument("--checked-with", required=True)
    c = cmd("show", cmd_show)
    g = c.add_mutually_exclusive_group(required=True)
    g.add_argument("--request")
    g.add_argument("--bundle")
    c = cmd("sign", cmd_sign)
    c.add_argument("--request", required=True)
    c.add_argument("--yes", action="store_true")
    cmd("status", cmd_status)
    cmd("retire", cmd_retire)
    cmd("restart", cmd_restart)
    return p


def main(argv: list[str] | None = None) -> int:
    try:
        a = _parser().parse_args(argv)
    except SystemExit as e:
        return 0 if e.code in (0, None) else 2
    try:
        return a.fn(a) or 0
    except GateError as e:
        print(f"pqsign: {e.message}", file=sys.stderr)
        return e.code


if __name__ == "__main__":
    sys.exit(main())
