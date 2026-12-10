# SPDX-License-Identifier: Apache-2.0
"""Selector sweep: which functions of a contract are gated, by which role, and whether the contract can be shown to
have no privileged path (package S03b; index design 5.4 G, R-DISC-7, R-DISC-9, R-DISC-13; pattern 37).

Read only: `eth_getCode` and `eth_call` at the pinned block, nothing else. A call no endpoint answered raises
`rpc.RpcError`, which is let through: it is never read as a revert or as a pass. `None` from `chain.send` for an
`eth_call` means "reverted", and only that.

Every doubt goes the safe way: `roles_swept` is true only when every R-DISC-13 condition was shown; `unknown_interface`
is true whenever the dispatcher cannot be listed or the walk ended unsure (S03b r6); `is_absent` is true only when
every R-DISC-9 condition was shown.

Absence is proven, never detected (ruling 6). No rule over bytecode can show that a contract has no
privileged path: `is_absent` also needs a complete entry for T's code hash in `OWNERLESS`. The driver (S12a) gives a
contract nobody was found to control `unknown-interface` whenever `is_absent` is false ("not resolved", never "no
route found"); `unknown_interface` in the sweep's result stays the dispatcher's own flag.

Selectors (ruling 12, replacing the forms of ruling 7 and correcting ruling 11): `selector_walk` walks the code from
its entry with abstract values and lists the constants compared for equality with the selector. Where it cannot
follow the selector it says "not sure", and `roles_swept` is then false. Limit for the method text (P02): a walk that
says "sure" has followed every path the selector can steer within the step budget; it does not model memory, so any
selector byte copied to memory makes it "not sure" (in practice every calldata-forwarding proxy). A wallet kind found by reads a contract can imitate exempts its execute function from
gating (the gap of S07a ruling 7, closed by Q-16).

Revert data. rpc.py returns None for a revert and drops its data. The sweep reads revert data only through an optional
`chain.revert_data(call: dict, block_tag: str) -> str | None` (the `0x` hex data of that reverted call, or None). A chain
without it gives no revert data: no role is then found from revert data (R-DISC-13 step 2), which leaves `roles_swept`
false, the safe side.

OpenZeppelin revert forms, checked against the published source (read 7 December 2026):
- v5: `error AccessControlUnauthorizedAccount(address account, bytes32 neededRole);` raised by `_checkRole` as
  `revert AccessControlUnauthorizedAccount(account, role);`
  https://github.com/OpenZeppelin/openzeppelin-contracts/blob/932fddf69a699a9a80fd2396fd1a2ab91cdda123/contracts/access/IAccessControl.sol
  https://github.com/OpenZeppelin/openzeppelin-contracts/blob/932fddf69a699a9a80fd2396fd1a2ab91cdda123/contracts/access/AccessControl.sol
  (tag v5.0.0, commit 932fddf69a699a9a80fd2396fd1a2ab91cdda123)
- v4: `revert(string(abi.encodePacked("AccessControl: account ", Strings.toHexString(account), " is missing role ",
  Strings.toHexString(uint256(role), 32))))`, i.e. `Error(string)` with lower-case hex (toHexString writes lower case)
  https://github.com/OpenZeppelin/openzeppelin-contracts/blob/dc44c9f1a4c3b10af99492eed84f83ed244203f6/contracts/access/AccessControl.sol
  (tag v4.9.6, commit dc44c9f1a4c3b10af99492eed84f83ed244203f6)
"""
import datetime
import hashlib
import json
import re

import powertest
from classify import keccak256
from powertest import _answer, _bare, _encode, _passes, argv_call, fill_args
from rpc import RpcError

_V5 = keccak256(b"AccessControlUnauthorizedAccount(address,bytes32)")[:4]
_ERROR_STRING = bytes.fromhex("08c379a0")
_V4_TEXT = re.compile(rb"AccessControl: account (0x[0-9a-f]{40}) is missing role (0x[0-9a-f]{64})")
_CLONE = re.compile(rb"\x36\x3d\x3d\x37\x3d\x3d\x3d\x36\x3d\x73.{20}\x5a\xf4\x3d\x82\x80\x3e\x90\x3d\x91\x60\x2b\x57\xfd\x5b\xf3",
                    re.S)
DELEGATECALL = 0xf4
# Kinds whose own CS 4.3 rule counts `acts-as` (a wallet's, timelock's, gate's, token vote's execute): never gated.
OWN_RULE_KINDS = ("multisig", "quorum", "timelock", "pq-gate", "token-vote")
STANDING_KINDS = ("getter", "slot", "registry-link", "code-hash", "auditor")   # a controller by its own read
ZERO_SELECTOR = "0x00000000"
SINGLETON_SLOT = "0x0"
# Singleton address -> (codeHash, version), copied from Safe's published deployment records (the safe-deployments
# repository, v1.0.0 to v1.5.0 and the L2 builds), mainnet entries only, as fetched on 2026-12-09. An AI model copied
# the values; no person has checked them against the records.
# ponytail: mainnet only; add a chain's entries when a row reads a Safe there
SAFE_PUBLISHED = {"eip155:1": {
    "0xb6029ea3b2c51d09a50b53ca8012feeb05bda35a": ("0xe1f1593df76e69abc2d692792c80f329457551d5e83dde597546a1d58764da80", "1.0.0"),
    "0x34cfac646f301356faa8b21e94227e3583fe3f5f": ("0x56b8be58b5ad629a621593a2e5e5e8e9a28408dc06e95597497b303902772e45", "1.1.1"),
    "0x6851d6fdfafd08c0295c392436245e5bc78b0185": ("0x2ae2d1231f0d754a7fa4f5e5d0e5554085e1b500d8e09f95aaaaa3f49c0db922", "1.2.0"),
    "0xd9db270c1b5e3bd161e8c8503c55ceabee709552": ("0xbba688fbdb21ad2bb58bc320638b43d94e7d100f6f3ebaab0a4e4de6304b1c2e", "1.3.0"),
    "0x69f4d1788e39c87893c980c06edf4b7f686e2938": ("0xbba688fbdb21ad2bb58bc320638b43d94e7d100f6f3ebaab0a4e4de6304b1c2e", "1.3.0"),
    "0x3e5c63644e683549055b9be8653de26e0b4cd36e": ("0x21842597390c4c6e3c1239e434a682b054bd9548eee5e9b1d6a4482731023c0f", "1.3.0"),
    "0xfb1bffc9d739b8d520daf37df666da4c687191ea": ("0x21842597390c4c6e3c1239e434a682b054bd9548eee5e9b1d6a4482731023c0f", "1.3.0"),
    "0x41675c099f32341bf84bfc5382af534df5c7461a": ("0x1fe2df852ba3299d6534ef416eefa406e56ced995bca886ab7a553e6d0c5e1c4", "1.4.1"),
    "0x29fcb43b46531bca003ddc8fcb67ffe91900c762": ("0xb1f926978a0f44a2c0ec8fe822418ae969bd8c3f18d61e5103100339894f81ff", "1.4.1"),
    "0xff51a5898e281db6dfc7855790607438df2ca44b": ("0xdda019cbd7c867a533a2a86e5c53434fdc50b13122b5a5ddb4a8df61b31c20f2", "1.5.0"),
    "0xedd160febbd92e350d4d398fb636302fccd67c7e": ("0x180193227186ccb85316c94db1f0d156ed932b14712cfaac78901899178572dc", "1.5.0"),
}}


def published_singleton(chain, nid, block, version):
    """A Safe proxy's singleton (slot 0), as a node id, when the address and the keccak of its code read at the block
    match one SAFE_PUBLISHED entry of the VERSION the proxy answered; else None. Only the sweep follows
    it. No code, a failed read or a mismatch changes nothing: the proxy is swept as before (unknown-interface stays).
    ponytail: the proxy's own code is not matched (spec code list safe-proxy-runtime is empty, NR-1)."""
    chain_id, at = nid.rsplit(":", 1)
    try:
        w = chain.send([("eth_getStorageAt", [at, SINGLETON_SLOT, hex(block)])])[0]
        if not (isinstance(w, str) and re.fullmatch(r"0x0{24}[0-9a-fA-F]{40}", w)):
            return None
        s = "0x" + w[-40:].lower()
        entry = SAFE_PUBLISHED.get(chain_id, {}).get(s)
        if entry is None or entry[1] != version:
            return None
        code = chain.send([("eth_getCode", [s, hex(block)])])[0]
    except RpcError:
        return None
    if not (isinstance(code, str) and re.fullmatch(r"0x([0-9a-fA-F]{2})+", code)):
        return None
    return chain_id + ":" + s if "0x" + keccak256(bytes.fromhex(code[2:])).hex() == entry[0] else None

# Ownerless table (ruling 6): code hash (`0x` + 64 lower-case
# hex) -> {"chain": CAIP-2 id, "code_hash": the same key, "analyses": [{"by", "path_or_text", "conclusion":
# "no-privileged-path", "storage": "any"}, ...], "signoff": {"by", "utc"}, optional "waives": ["fallback-effects"]
# with "waiver_reason"}; no other keys. `"storage": "any"` is the analysis's statement that it holds for any storage.
OWNERLESS = {
    # One entry, classified by an AI model; no person has checked it. Two analyses by AI agents (a bytecode walk, and
    # the published source tied to the bytecode; the files named in path_or_text are not published) and the signing
    # agent's own reading of the verified source ("lead" in the values is the AI agent that led the project) found:
    # every function is open to anyone and touches only the caller's own balance or allowance row; no stored address
    # is compared with the caller; no owner, admin, upgrade or self-destruct.
    "0xd0a06b12ac47863b5c7be4185c2deaad1c61557033f56c7d4ea74429cbb25e23": {
        "chain": "eip155:1",
        "code_hash": "0xd0a06b12ac47863b5c7be4185c2deaad1c61557033f56c7d4ea74429cbb25e23",
        "analyses": [
            {"by": "analyst-A", "conclusion": "no-privileged-path", "storage": "any",
             "path_or_text": "index/internal/analyses/ownerless-r13-A.json sha256 "
                             "aef80cded39d38634bace3dc690321dff7bb3f25f26f58a8c11b90aaeed42d79"},
            {"by": "analyst-B", "conclusion": "no-privileged-path", "storage": "any",
             "path_or_text": "index/internal/analyses/ownerless-r13-B.json sha256 "
                             "fa90f0360fe474e1fa0a6e703a726ae4a80238f255527f5463effd9da3b2748f"},
        ],
        "signoff": {"by": "lead", "utc": "2026-12-08T04:22:11Z"},
        "waives": ["fallback-effects"],
        "waiver_reason": "the fallback only runs the deposit body: it adds the value sent to the caller's own balance "
                         "and logs it, for any selector alike; it reads no stored address and gives no caller a power "
                         "over another account (analyses A and B; source read by the lead)",
    },
}
_UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?Z")


def _name(x):
    """Ruling 13: a name is printable ASCII only; the folded form compared, None when not a valid name."""
    if not isinstance(x, str) or any(not " " <= ch <= "~" for ch in x):
        return None
    # S03b retest 2: people are compared on lower-case ASCII letters and digits only ("a.b" = "a b" = "ab").
    # ponytail: look-alikes such as "a1ice" for "alice" stay different people; the owner checks the names by eye.
    folded = "".join(ch for ch in x.lower() if ch.isascii() and ch.isalnum())
    return folded or None


def _signed(s) -> bool:
    """S07a rulings 5 and 8b: `by` a valid name (ruling 13); `utc` a Z time with a clock part, not later than now."""
    if not isinstance(s, dict) or _name(s.get("by")) is None:
        return False
    utc = s.get("utc")
    if not isinstance(utc, str) or not _UTC.fullmatch(utc):
        return False
    try:
        t = datetime.datetime.fromisoformat(utc[:-1] + "+00:00")
    except ValueError:
        return False
    return t <= datetime.datetime.now(datetime.timezone.utc)


WAIVABLE = {"fallback-effects"}   # r13 ruling: the only walk doubt an entry may answer
_KEYS = {"chain", "code_hash", "analyses", "signoff", "waives", "waiver_reason"}   # round 5: nothing else
_ANALYSIS_KEYS, _SIGNOFF_KEYS = {"by", "path_or_text", "conclusion", "storage"}, {"by", "utc"}
_CAIP2 = re.compile(r"[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}")


def _waivers(code_hash, chain=None):
    """The set of walk reasons a complete OWNERLESS entry waives (empty: none); None when there is no complete entry.
    Round 5: the entry names its own `chain` (CAIP-2) and `code_hash` (the table key); with `chain` given it counts
    only for that chain. A key outside the defined ones, at any level, makes the entry invalid.
    An entry may carry `"waives": ["fallback-effects"]` with a non-empty `"waiver_reason"` string; any other value of
    `waives`, or `waives` without such a reason, makes the entry invalid."""
    e = OWNERLESS.get(code_hash) if isinstance(code_hash, str) else None
    # ponytail: one entry per code hash, so the same bytes are cleared on one chain only; key by (chain, hash) if needed
    if not isinstance(e, dict) or not set(e) <= _KEYS or e.get("code_hash") != code_hash \
            or not isinstance(e.get("chain"), str) or not _CAIP2.fullmatch(e["chain"]) \
            or chain is not None and e["chain"] != chain:
        return None
    if not _signed(e.get("signoff")) or not set(e["signoff"]) <= _SIGNOFF_KEYS:
        return None
    analyses = e.get("analyses")
    if not isinstance(analyses, list) or len(analyses) < 2:
        return None
    agents = []
    for a in analyses:
        if not isinstance(a, dict) or not set(a) <= _ANALYSIS_KEYS or _name(a.get("by")) is None \
                or a.get("conclusion") != "no-privileged-path" or a.get("storage") != "any":
            return None
        agents.append(_name(a["by"]))
    # different agents; the signer is none of them (ruling 13)
    if len(set(agents)) != len(agents) or _name(e["signoff"]["by"]) in agents:
        return None
    if "waives" not in e:
        return set()
    w, why = e["waives"], e.get("waiver_reason")
    if not isinstance(w, list) or not w or not all(isinstance(x, str) and x in WAIVABLE for x in w) \
            or not isinstance(why, str) or not why.strip():
        return None
    return set(w)


def ownerless(code_hash, chain=None) -> bool:
    """True only for a complete OWNERLESS entry: at least two analyses by different agents (printable ASCII names,
    compared folded), a signer who is not one of them, each concluding exactly `no-privileged-path` for any
    storage, the sign-off, its own chain and code hash, no other keys, and a well-formed waiver if any. With
    `chain`, only an entry for that chain counts. Anything else, of any type, is False, never an exception."""
    return _waivers(code_hash, chain) is not None


# ---------------------------------------------------------------- code

def _ops(code: bytes):
    """(position, opcode, push data) with PUSH data skipped."""
    out, i = [], 0
    while i < len(code):
        op = code[i]
        n = op - 0x5f if 0x60 <= op <= 0x7f else 0
        out.append((i, op, code[i + 1:i + 1 + n]))
        i += 1 + n
    return out


STEP_BUDGET = 200000    # ponytail: one budget per code; a dispatcher larger than this reads as not sure
_W = (1 << 256) - 1
_ZERO_BIT, _FREE_BIT = -1, -2   # a bit of a tagged value: calldata bit p (0 = first bit), a zero, or free input


class _NotSure(Exception):
    """The walk cannot follow the selector. args[0] is the reason code (default "selector-unfollowed")."""
    def __init__(self, reason="selector-unfollowed"):
        super().__init__(reason)


def _tag_load(k):
    """calldataload(k), k a constant: value bit i (0 = lowest) is calldata bit 8k + 255 - i."""
    return ("t", tuple(8 * k + 255 - i if 8 * k + 255 - i < 256 else _FREE_BIT for i in range(256)))


def _solve(bits, c):
    """The selector for which a tagged value can equal c: None when it never can. Not sure when c leaves a bit of
    the selector (calldata bits 0..31) open, so that one comparison would match several selectors."""
    need = {}
    for i in range(256):
        cb, e = (c >> i) & 1, bits[i]
        if e == _ZERO_BIT:
            if cb:
                return None
        elif e != _FREE_BIT:
            if need.setdefault(e, cb) != cb:
                return None
    if any(p not in need for p in range(32)):
        raise _NotSure
    return "0x%08x" % sum(need[p] << (31 - p) for p in range(32))


# S03b r7: with _FOLD, _ENDS and _op this covers every opcode live at Osaka (Fusaka fork), CLZ 0x1e included. An
# opcode not covered ends the walk unsure ("unknown-opcode"): the table may fall behind the chain again.
_SIMPLE = {   # opcode -> (pops, pushes) for everything the walk does not model: tagged input = not sure
    0x05: (2, 1), 0x06: (2, 1), 0x07: (2, 1), 0x08: (3, 1), 0x09: (3, 1), 0x0a: (2, 1), 0x0b: (2, 1),
    0x12: (2, 1), 0x13: (2, 1), 0x17: (2, 1), 0x1a: (2, 1), 0x1d: (2, 1), 0x1e: (1, 1), 0x20: (2, 1),
    0x30: (0, 1), 0x31: (1, 1), 0x32: (0, 1), 0x33: (0, 1), 0x34: (0, 1), 0x36: (0, 1), 0x38: (0, 1),
    0x39: (3, 0), 0x3a: (0, 1), 0x3b: (1, 1), 0x3c: (4, 0), 0x3d: (0, 1), 0x3e: (3, 0), 0x3f: (1, 1),
    0x40: (1, 1), 0x41: (0, 1), 0x42: (0, 1), 0x43: (0, 1), 0x44: (0, 1), 0x45: (0, 1), 0x46: (0, 1),
    0x47: (0, 1), 0x48: (0, 1), 0x49: (1, 1), 0x4a: (0, 1), 0x50: (1, 0), 0x51: (1, 1), 0x52: (2, 0),
    0x53: (2, 0), 0x54: (1, 1), 0x55: (2, 0), 0x58: (0, 1), 0x59: (0, 1), 0x5a: (0, 1), 0x5b: (0, 0),
    0x5c: (1, 1), 0x5d: (2, 0), 0x5e: (3, 0), 0xa0: (2, 0), 0xa1: (3, 0), 0xa2: (4, 0), 0xa3: (5, 0),
    0xa4: (6, 0), 0xf0: (3, 1), 0xf1: (7, 1), 0xf2: (7, 1), 0xf4: (6, 1), 0xf5: (4, 1), 0xfa: (6, 1),
}
_ENDS = {0x00: 0, 0xf3: 2, 0xfd: 2, 0xfe: 0, 0xff: 1}   # opcode -> pops: the path ends
_FOLD = {0x01: lambda a, b: a + b, 0x02: lambda a, b: a * b, 0x03: lambda a, b: a - b,
         0x04: lambda a, b: a // b if b else 0, 0x06: lambda a, b: a % b if b else 0,
         0x0a: lambda a, b: pow(a, b, 1 << 256), 0x10: lambda a, b: int(a < b), 0x11: lambda a, b: int(a > b),
         0x14: lambda a, b: int(a == b), 0x16: lambda a, b: a & b, 0x17: lambda a, b: a | b,
         0x18: lambda a, b: a ^ b, 0x1b: lambda a, b: b << a if a < 256 else 0,
         0x1c: lambda a, b: b >> a if a < 256 else 0}


def _tagged(v):
    return isinstance(v, tuple)


def _pow2(v):
    return isinstance(v, int) and v > 0 and v & (v - 1) == 0


def selector_walk(code: bytes):
    """(selectors, sure): `walk_reasons` with sure = no reason."""
    found, reasons = walk_reasons(code)
    return found, not reasons


def walk_reasons(code: bytes):
    """(selectors, set of reasons the walk is not sure; empty = sure). Ruling 12: a bounded walk from the entry over a stack of abstract values (a constant,
    an unknown, a value derived from calldataload(0), or an equality test of it). Every constant compared with the
    selector by EQ, XOR or SUB is listed; a branch taken on a match is a function body and is not walked; every
    other path, both sides of each other conditional jump, is walked to its end. `sure` is False when the selector
    reaches anything the walk does not follow (memory, storage, a call, a hash, other arithmetic, a jump target),
    when a jump target is not a known constant, or when STEP_BUDGET runs out.
    Reason codes: "fallback-effects" (a path no selector matched changes state, calls out or logs; the walk goes on
    along it), and, each ending the walk: "ranged-end" (a path after a range test reaches STOP, RETURN or an
    effect), "step-budget" (STEP_BUDGET or the stack limit ran out), "unknown-opcode" (an opcode the table does not
    know, S03b r7), "selector-unfollowed" (anything else)."""
    b = bytes(code)
    ops = {pos: (op, d) for pos, op, d in _ops(b)}
    dests = {pos for pos, (op, _) in ops.items() if op == 0x5b}
    found, seen, work, steps, reasons = set(), set(), [(0, (), False)], 0, set()
    try:
        while work:
            pc, st, ranged = work.pop()
            while True:
                if (pc, st, ranged) in seen:
                    break
                seen.add((pc, st, ranged))
                steps += 1
                if steps > STEP_BUDGET or len(st) > 1024:
                    raise _NotSure("step-budget")
                op, d = ops.get(pc, (0x00, b""))   # past the end: an implicit STOP (a ranged-end on a ranged path)
                nxt = pc + 1 + len(d)
                st, pc, ranged = _step(op, d, st, pc, nxt, dests, found, work, ranged, reasons)
                if pc is None:
                    break
    except _NotSure as e:
        reasons.add(e.args[0])
    return sorted(found), reasons


_EFFECTS = {0x55, 0x5d, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xf0, 0xf1, 0xf2, 0xf4, 0xf5, 0xff}   # state, calls, logs
_RANGE = ("rng",)   # the result of LT or GT on the selector


def _step(op, d, st, pc, nxt, dests, found, work, ranged, reasons):
    """One instruction on a walked path. Returns (stack, next pc or None when the path ends here, ranged).
    Every walked path is one where no selector matched (a matched side is never walked). S03b retest 2: such a
    path that can change state, call out or log answers selectors no list shows: not sure. `ranged` marks a path that
    passed a range test (LT, GT) on the selector: it may end only in REVERT or INVALID, since a STOP or RETURN there
    could be a function the range picked out without an equality test (binary search adds EQ leaves, so it stays
    sure). The r13 ruling, round 5: an effect adds "fallback-effects" and the path is walked on, so a selector
    compared after it is still found; on a ranged path it ends the walk ("ranged-end")."""
    if op in _EFFECTS:
        reasons.add("fallback-effects")
    if ranged and op in _EFFECTS | {0x00, 0xf3}:
        raise _NotSure("ranged-end")
    if op == 0x57 and len(st) >= 2 and st[-2] == _RANGE:        # JUMPI on a range test: both sides, ranged
        if not isinstance(st[-1], int):
            raise _NotSure
        if st[-1] in dests:
            work.append((st[-1], st[:-2], True))
        return st[:-2], nxt, True
    st, pc = _op(op, d, st, pc, nxt, dests, found, lambda t, s: work.append((t, s, ranged)))
    return st, pc, ranged


def _op(op, d, st, pc, nxt, dests, found, push):
    """One instruction. Returns (stack, next pc or None when the path ends here)."""
    def pop(n):
        if len(st) < n:
            raise _Underflow
        return st[len(st) - n:][::-1], st[:len(st) - n]      # top first

    def taint(vals):
        if any(_tagged(v) for v in vals):
            raise _NotSure

    try:
        if 0x60 <= op <= 0x7f or op == 0x5f:
            return st + (int.from_bytes(d, "big") if len(d) == op - 0x5f or op == 0x5f
                         else int.from_bytes(d.ljust(op - 0x5f, b"\0"), "big"),), nxt
        if 0x80 <= op <= 0x8f:
            n = op - 0x7f
            if len(st) < n:
                return st, None
            return st + (st[-n],), nxt
        if 0x90 <= op <= 0x9f:
            n = op - 0x8f
            if len(st) < n + 1:
                return st, None
            s = list(st)
            s[-1], s[-1 - n] = s[-1 - n], s[-1]
            return tuple(s), nxt
        if op == 0x50:                                          # POP: any value may be dropped
            return pop(1)[1], nxt
        if op in _ENDS:
            v, st = pop(_ENDS[op])
            taint(v)
            return st, None
        if op == 0x56:                                          # JUMP
            (dest,), st = pop(1)
            if not isinstance(dest, int):
                raise _NotSure
            return st, (dest if dest in dests else None)
        if op == 0x57:                                          # JUMPI
            (dest, cond), st = pop(2)
            if not isinstance(dest, int):
                raise _NotSure
            target = dest if dest in dests else None
            if _tagged(cond) and cond[0] == "t":                # jump when the value is not zero
                cond = ("ne", _compared(found, cond, 0))
            if isinstance(cond, int):
                return st, (target if cond else nxt)
            if _tagged(cond) and cond[0] in ("eq", "ne"):     # the matched side is a function body: not walked
                return st, (nxt if cond[0] == "eq" else target)
            if _tagged(cond):
                raise _NotSure
            if target is not None:
                push(target, st)
            return st, nxt
        if op == 0x35:                                          # CALLDATALOAD
            (k,), st = pop(1)
            if _tagged(k):
                raise _NotSure
            if isinstance(k, int) and k >= 4:
                return st + (None,), nxt
            return st + (_tag_load(k) if isinstance(k, int) else ("o",),), nxt
        if op == 0x37:                                          # CALLDATACOPY
            (m, k, n), st = pop(3)
            taint((m, k, n))
            if not (isinstance(k, int) and k >= 4) and n != 0:
                raise _NotSure                                  # ponytail: selector bytes into memory, unfollowed
            return st, nxt
        if op == 0x19 or op == 0x15:                            # NOT, ISZERO
            (a,), st = pop(1)
            if isinstance(a, int):
                return st + ((~a & _W) if op == 0x19 else int(a == 0),), nxt
            if op == 0x15 and _tagged(a):
                if a == _RANGE:
                    return st + (_RANGE,), nxt
                if a[0] == "eq":
                    return st + (("ne", a[1]),), nxt
                if a[0] == "ne":
                    return st + (("eq", a[1]),), nxt
                return st + (("eq", _compared(found, a, 0)),), nxt
            taint((a,))
            return st + (None,), nxt
        if op in (0x01, 0x02, 0x03, 0x04, 0x06, 0x0a, 0x10, 0x11, 0x14, 0x16, 0x17, 0x18, 0x1b, 0x1c):
            (a, c), st = pop(2)
            if isinstance(a, int) and isinstance(c, int):
                return st + (_FOLD[op](a, c) & _W,), nxt
            return st + (_binary(op, a, c, found),), nxt
        if op in _SIMPLE:
            n, m = _SIMPLE[op]
            v, st = pop(n)
            taint(v)
            return st + (None,) * m, nxt
        raise _NotSure("unknown-opcode")                         # S03b r7: only 0xfe is a sure INVALID
    except _Underflow:
        return st, None


class _Underflow(Exception):
    pass


def _compared(found, t, c):
    """An equality test of tagged value t with constant c: its selector is listed (None: it can never match)."""
    if t[0] != "t":
        raise _NotSure
    s = _solve(t[1], c)
    if s is not None:
        found.add(s)
    return s


def _binary(op, a, c, found):
    """A two-input operation with at least one input not constant (a is the top of the stack)."""
    if not (_tagged(a) or _tagged(c)):
        return None
    top = _tagged(a)                                            # the tagged input is on top of the stack
    t, k = (a, c) if top else (c, a)
    if t[0] != "t" or _tagged(k) or k is None:
        raise _NotSure
    bits = t[1]
    if op in (0x14, 0x18, 0x03):                                # EQ, XOR, SUB: an equality test
        s = _compared(found, t, k)
        return ("eq", s) if op == 0x14 else ("ne", s)
    if op in (0x10, 0x11):                                      # LT, GT: a split, not listed
        return _RANGE
    if op == 0x16:                                              # AND with a constant
        return ("t", tuple(bits[i] if (k >> i) & 1 else _ZERO_BIT for i in range(256)))
    shift = None
    if op == 0x1c and not top:                                  # SHR: the shift is on top
        shift = -k
    elif op == 0x1b and not top:                                # SHL
        shift = k
    elif op == 0x04 and top and _pow2(k):                       # DIV by 2^n
        shift = -(k.bit_length() - 1)
    elif op == 0x02 and _pow2(k):                               # MUL by 2^n
        shift = k.bit_length() - 1
    if shift is None:
        raise _NotSure
    return ("t", tuple(bits[i - shift] if 0 <= i - shift < 256 else _ZERO_BIT for i in range(256)))


WALK_ENDS = {"selector-unfollowed", "ranged-end", "step-budget", "unknown-opcode"}   # reasons that end the walk early


def _wide(code: bytes) -> set:
    """S03b r6: every PUSH1 to PUSH4 constant at an instruction boundary, padded to 4 bytes (push data skipped, a
    truncated push at the end left out)."""
    return {"0x" + d.rjust(4, b"\0").hex() for _, op, d in _ops(bytes(code)) if 0x60 <= op <= 0x63 and len(d) == op - 0x5f}


def walk_ended_unsure(code: bytes) -> bool:
    """True when the walk ended before following every path (a reason other than "fallback-effects")."""
    return bool(walk_reasons(code)[1] & WALK_ENDS)


def selectors(code: bytes) -> list:
    """The probe list, sorted, unique. S03b r6: the walk's list; when the walk ended unsure, that list plus every
    PUSH1 to PUSH4 constant (`_wide`), so a selector the walk could not follow is still probed. The wider list never
    removes the doubt (`unknown_interface` stays true). Selector 0x00000000 never counts as a dispatcher (ruling 7)."""
    found, reasons = walk_reasons(code)
    return sorted(set(found) | _wide(code)) if reasons & WALK_ENDS else found


_BZZR0 = bytes.fromhex("a165627a7a72305820")     # CBOR map of one key "bzzr0" -> 32-byte string


def is_solc(code: bytes) -> bool:
    """The `solc` hint (rulings 2 and 14:37 1): the code ends in a solc CBOR metadata trailer, either one
    (its length in the last two bytes) holding the key "solc", or the older one whose only key is bzzr0:
    a1 65 'bzzr0' 58 20 <32 bytes> 00 29, exactly, at the very end. A pasted trailer cannot be told apart."""
    b = bytes(code)
    if len(b) < 2:
        return False
    if len(b) >= 43 and b[-43:-34] == _BZZR0 and b[-2:] == b"\x00\x29":
        return True
    n = int.from_bytes(b[-2:], "big")
    return 0 < n <= len(b) - 2 and b"\x64solc" in b[-2 - n:-2]


def _trailer_length(code: bytes) -> int:
    """Bytes of the solc metadata trailer at the end (0 when `is_solc` is false): data, never opcodes."""
    b = bytes(code)
    if not is_solc(b):
        return 0
    if len(b) >= 43 and b[-43:-34] == _BZZR0 and b[-2:] == b"\x00\x29":
        return 43
    return int.from_bytes(b[-2:], "big") + 2


_DELEGATING = (0xf4, 0xf2)                       # DELEGATECALL, CALLCODE
_RUN_ENDS = (0x00, 0x56, 0xf3, 0xfd, 0xfe, 0xff)  # STOP, JUMP, RETURN, REVERT, INVALID, SELFDESTRUCT


def _delegates(code: bytes) -> bool:
    """A DELEGATECALL or CALLCODE at an instruction boundary of the EVM's own linear walk (push data skipped; the
    EVM's jump-destination analysis is this same walk). One inside the metadata trailer is passed over only when the
    trailer cannot run (ruling 5): the instruction just before it ends a run, and no JUMPDEST lies at
    an instruction boundary inside it. Otherwise a pasted trailer could hide a delegate call."""
    b = bytes(code)
    start = len(b) - _trailer_length(b)
    ops = _ops(b)
    before = [op for pos, op, _ in ops if pos < start]
    inert = start < len(b) and bool(before) and before[-1] in _RUN_ENDS and \
        not any(op == 0x5b for pos, op, _ in ops if pos >= start)
    return any(op in _DELEGATING and not (inert and pos >= start) for pos, op, _ in ops)


def is_clone(code: bytes) -> bool:
    """EIP-1167 minimal proxy, exactly."""
    return bool(_CLONE.fullmatch(bytes(code)))


def _proxy_form(code: bytes) -> bool:
    """A code whose interface is someone else's: the EIP-1167 form, or solc code with no listed selector that
    delegates. Its own functions (an admin branch) are not listed, so it never supports `roles_swept`."""
    return is_clone(code) or (is_solc(code) and not _listed(code) and _delegates(code))


def _listed(code: bytes) -> list:
    """The selectors the walk listed that count as a dispatcher found: selector 0 never does (ruling 7). The wide
    list of an unsure walk is never a dispatcher found."""
    return [s for s in selector_walk(code)[0] if s != ZERO_SELECTOR]


# ---------------------------------------------------------------- revert data

def revert_role(data: bytes):
    """(account, role) named by OpenZeppelin's two AccessControl revert forms, else None. Strict ABI shapes."""
    d = bytes(data)
    if len(d) == 68 and d[:4] == _V5 and not any(d[4:16]):
        return "0x" + d[16:36].hex(), "0x" + d[36:68].hex()
    if d[:4] == _ERROR_STRING and len(d) >= 68 and (len(d) - 4) % 32 == 0:
        off, n = int.from_bytes(d[4:36], "big"), int.from_bytes(d[36:68], "big")
        if off != 32 or len(d) != 68 + -(-n // 32) * 32 or any(d[68 + n:]):
            return None
        m = _V4_TEXT.fullmatch(d[68:68 + n])
        if m:
            return m.group(1).decode(), m.group(2).decode()
    return None


# ---------------------------------------------------------------- records (5.6 shape, as powertest makes them)

def _record(records, chain_id, argv, output, outcome, compare, supports=()):
    rid = "s-" + hashlib.sha256(json.dumps(argv).encode()).hexdigest()[:12]
    rec = records.setdefault(rid, {"id": rid, "chain": chain_id, "argv": argv, "output": output,
                                   "outcome": outcome, "compare": compare, "supports": []})
    rec["supports"] = sorted(set(rec["supports"]) | set(supports))
    return rec


def _call_record(records, chain_id, argv, result):
    return _record(records, chain_id, argv, result or "", "revert" if result is None else
                   ("absent" if result == "0x" else "value"), "revert" if result is None else "exact")


# ---------------------------------------------------------------- the sweep

def _dictionary(spec):
    """selector -> [(entry, signature, args template or None)] for every main and alternate signature."""
    out = {}
    for e in spec["probes"]["functions"]:
        for t in [{"signature": e["signature"], "args": e.get("args")}] + list(e.get("alternates") or []):
            sig = t["signature"]
            s = "0x" + keccak256(sig.encode())[:4].hex()
            out.setdefault(s, []).append((e, sig, t.get("args") if e.get("args") is not None else None))
    return out


def _role_name_map(spec):
    return {r["signature"]: r["role"] for r in spec["probes"]["roles"] if r.get("role")}


def _held(edges, x, at, t, names):
    """Roles x holds on T (role-check items on edges x->T, list fields of T naming x) and whether x is a controller
    by a read of its own (a getter such as owner(), a slot, ...)."""
    roles, standing = set(), False
    for e in edges:
        if e.get("from") == x and e.get("to") == at:
            for i in e.get("evidence", []):
                if i.get("kind") == "role-check":
                    r = i.get("role")
                    roles.add(names.get(r, r) if r is not None else i.get("signature"))
                elif i.get("kind") in STANDING_KINDS:
                    standing = True
    for f in powertest.LIST_FIELDS:
        if x in (t.get(f) or []):
            roles.add("field:" + f)
    if x == t.get("classical"):
        roles.add("field:classical")
    return roles, standing


def _sim_item(edges, x, at, sigs):
    for e in edges:
        if e.get("from") == x and e.get("to") == at:
            for i in e.get("evidence", []):
                if i.get("kind") == "simulated-call" and i.get("from") == x and i.get("signature") in sigs:
                    return {k: v for k, v in i.items() if k != "commands"}
    return None


def sweep(chain, graph: dict, at: str, spec: dict, block: int, implementations, power_outcomes: dict) -> dict:
    """5.4 G items 1 to 5 on T. `implementations`: every address whose code serves T at the block (T itself for a
    plain contract, the implementation of a proxy, every facet of a diamond); None when the set is not known.
    `power_outcomes`: what `powertest.test_powers` returned for T."""
    at = at.lower()
    chain_id = at.rsplit(":", 1)[0] if ":" in at else None
    prefix = chain_id + ":" if chain_id else ""
    bare = _bare(at)
    nodes = {n.get("id"): n for n in graph.get("nodes", [])}
    t = nodes.get(at, {})
    edges = list(graph.get("edges", [])) + list(power_outcomes.get("edges", []))
    names = _role_name_map(spec)
    records = {}
    sure = implementations is not None          # every R-DISC-13 condition holds so far
    unknown = False

    # items 1 and 4: code of T and of every implementation
    addrs = [bare]
    for i in implementations or []:
        if _bare(i) not in addrs:
            addrs.append(_bare(i))
    code_hash, sels, why = None, set(), set()
    for a in addrs:
        code = chain.send([("eth_getCode", [a, hex(block)])])[0]
        if not (isinstance(code, str) and re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*", code)):
            raise RpcError("not a code answer: %r" % (code,))
        _record(records, chain_id, ["cast", "code", a, "-b", str(block), "-r", "$RPC_1"], code,
                "absent" if code == "0x" else "value", "no-code" if code == "0x" else "exact")
        raw = bytes.fromhex(code[2:])
        if a == bare:
            code_hash = "0x" + keccak256(raw).hex()
        walked, reasons = walk_reasons(raw)
        sels.update(walked)
        why |= reasons                           # ruling 12: the walk could not follow the selector everywhere
        if reasons & WALK_ENDS:                  # S03b r6: probe every PUSH1-4 constant too; the doubt stays
            sels.update(_wide(raw))
            unknown = True
        found = _listed(raw)                     # ruling 7: selector 0 alone is no dispatcher
        if not raw or not is_solc(raw) and not is_clone(raw) or not found and not _proxy_form(raw):
            unknown = True                       # ruling 2: a dispatcher the rule cannot list
            sure = False
        if _proxy_form(raw) or _delegates(raw) and (a != bare or len(addrs) == 1):
            sure = False                         # ruling 9: code run elsewhere that this sweep did not list
    if unknown:
        sure = False

    # contrast sender and placeholders, as the power test used them
    ss = powertest.senders(graph, at, keyless=True)     # the contrast choice, as the power test makes it
    used = {i.get("contrast_from") for e in power_outcomes.get("edges", []) for i in e.get("evidence", [])}
    contrast = powertest.CONTRAST_ALT if powertest.CONTRAST_ALT in used else powertest.contrast_for(at, ss)
    base = {"dead": powertest.CONTRAST, "zero": powertest.ZERO, "self": bare, "role": "0x" + "00" * 32}
    impl = powertest._implementation(chain, at, spec, block)
    if impl:
        base["implementation"] = impl
    passing = power_outcomes.get("passing", {})
    dictionary = _dictionary(spec)
    gated, roles = set(), {}
    get_revert = getattr(chain, "revert_data", None)

    def contrast_call(signature, args, data):
        call = {"from": contrast, "to": bare, "data": data}
        r = _answer(chain.send([("eth_call", [call, hex(block)])])[0])
        argv = argv_call(at, signature, args, contrast, block)
        rec = _call_record(records, chain_id, argv, r)
        return r, call, rec

    if hasattr(chain, "prefetch"):     # X-BATCH: every selector outside the dictionary is called below, whatever the answers
        chain.prefetch([("eth_call", [{"from": contrast, "to": bare, "data": s}, hex(block)])
                        for s in sorted(sels) if s not in dictionary])
    for s in sorted(sels):
        if s not in dictionary:
            r, _, _ = contrast_call(s, [], s)                    # raw selector, no arguments
            if r is None:
                sure = False                     # a function outside the dictionary reverted: its power is unknown
            continue
        for entry, sig, tmpl in dictionary[s]:
            power = entry["power"]
            sigs = {entry["signature"]} | {a["signature"] for a in entry.get("alternates") or []}
            passers = sorted({x for x in passing.get(entry["signature"], []) if isinstance(x, str)
                              and (x.rsplit(":", 1)[0] if ":" in x else chain_id) == chain_id}
                             | {e["from"] for e in edges if e.get("to") == at and e.get("from")
                                and _sim_item(edges, e["from"], at, sigs)})
            own_rule = power == "acts-as" and t.get("kind") in OWN_RULE_KINDS
            try:
                args = fill_args(tmpl, base) if tmpl is not None else None
                data = _encode(sig, args) if args is not None else None
            except (KeyError, ValueError, TypeError):
                data = None
            if data is None:                     # not simulated (Q-11): doubt, never absence
                sure = False
                if not passers and not own_rule:
                    gated.add(power)
                continue
            r, call, rec = contrast_call(sig, args, data)
            if _passes(r):
                continue                         # open to anyone: identified
            if own_rule:
                continue                         # T's own rule counts it (R-DISC-7); identified as T itself
            if not passers:
                gated.add(power)                 # R-DISC-7
            # R-DISC-13 step 1 and step 3, per passing sender
            credited, unaccounted = [], False
            for x in passers:
                if x == at:
                    continue                     # guarded by T itself
                held, standing = _held(edges, x, at, t, names)
                item = _sim_item(edges, x, at, sigs)
                if len(held) == 1 and not standing and item and not next(iter(held)).startswith("field:"):
                    credited.append((next(iter(held)), item))
                elif not held and any(e.get("from") == x and e.get("to") == at for e in edges):
                    continue                     # a controller with its own edge
                else:
                    unaccounted = True
            for role, item in credited:
                roles.setdefault((role, power, "simulated"), []).append(item)
            if passers and not unaccounted:
                continue                         # every passing sender accounted for (steps 1 and 3)
            # step 2: the contrast call's revert data names the missing role
            who = None
            if r is None and get_revert is not None:
                rd = get_revert(call, hex(block))
                if isinstance(rd, str) and re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*", rd):
                    who = revert_role(bytes.fromhex(rd[2:]))
            if who and who[0] == contrast:       # it must name the account that called
                rec.update(output=rd.lower(), compare="revert-data",
                           supports=sorted(set(rec["supports"]) | {"roles:%s:%s:%s" % (at, who[1], power)}))
                roles.setdefault((who[1], power, "default"), [])
            else:
                sure = False                     # step 4: the guard is not identified
    roles_list = [{"role": r, "power": p, "power_basis": b, "evidence": ev}
                  for (r, p, b), ev in sorted(roles.items())]
    # `roles_swept_but_walk`: every R-DISC-13 condition but the walk's held; `walk_reasons`: why the walk was not sure
    return {"gated_powers": [{"power": p, "code": "power-not-established"} for p in sorted(gated)],
            "roles": roles_list, "roles_swept": bool(sure) and not why, "roles_swept_but_walk": bool(sure),
            "walk_reasons": sorted(why), "chain": chain_id, "code_hash": code_hash, "selectors": sorted(sels),
            "unknown_interface": unknown, "evidence": [records[k] for k in sorted(records)]}


# ---------------------------------------------------------------- absence (R-DISC-9, pattern 37)

def absence_reads_template(spec: dict) -> dict:
    """The reads `is_absent` needs, each answered empty: fill in what the chain answered.
    `code`: T's runtime code (hex); `slots`: every slot of slots.json and of probes.json's slot reads -> word;
    `getters`: every probe-list getter with an argument template, and `implementation()` -> answer (None = revert);
    `roles`: every probe-list role id -> its `getRoleMemberCount` answer; `controllers`: every controller found by a
    membership check, a candidate, a log or an edge into T (ids)."""
    zero = "0x" + "0" * 64
    return {"code": "0x",
            "slots": {s["slot"]: zero for s in spec["slots"]["items"] + spec["probes"]["slot_reads"]},
            "getters": dict({g["signature"]: None for g in spec["probes"]["getters"] if g.get("args", []) is not None},
                            **{"implementation()": None}),
            "roles": {r["role"]: zero for r in spec["probes"]["roles"] if r.get("role")},
            "controllers": []}


def _empty_word(v):
    return v is None or (isinstance(v, str) and re.fullmatch(r"0x0*", v) is not None)


def _waived(sweep_result: dict):
    """The walk reasons T's complete OWNERLESS entry waives on the sweep's chain; None when there is no such entry."""
    chain = sweep_result.get("chain")
    return _waivers(sweep_result.get("code_hash"), chain) if isinstance(chain, str) else None


def swept(sweep_result: dict) -> bool:
    """S03b ruling 14: the sweep identified every guard. `roles_swept` true, or the r13 stand-in: a complete
    OWNERLESS entry for the code hash and chain waives every walk reason (a non-empty list) and
    `roles_swept_but_walk` is true. False means a function of unknown power may exist: the driver doubts the node."""
    if sweep_result.get("roles_swept") is True:
        return True
    waived, why = _waived(sweep_result), sweep_result.get("walk_reasons")
    return waived is not None and isinstance(why, list) and bool(why) and set(why) <= waived \
        and sweep_result.get("roles_swept_but_walk") is True


def is_absent(reads: dict, sweep_result: dict) -> bool:
    """R-DISC-9: no proxy slot set, no implementation getter answering, not a clone, no probe getter or role answering
    with a controller, no selector matching the dictionary or failing R-DISC-7, and a dispatcher the sweep could
    list (selector 0 not counted, ruling 7). Every read named by `absence_reads_template` must be present; any missing
    read refuses absence. Besides: T's code hash has a complete OWNERLESS entry (ruling 6), and the sweep identified
    every guard, `roles_swept` true, so no selector outside the dictionary reverted unexplained (ruling 8). The r13
    ruling: when the walk's only reason is "fallback-effects" and the entry waives it, `roles_swept_but_walk` true
    stands in for `roles_swept`; every other walk reason still refuses."""
    if _waived(sweep_result) is None or not swept(sweep_result):
        return False
    from graph import load_spec
    spec = load_spec()
    need = absence_reads_template(spec)
    try:
        code = bytes.fromhex(reads["code"][2:])
        if not code or keccak256(code).hex() != (sweep_result.get("code_hash") or "")[2:]:
            return False
        if is_clone(code) or code[:3] == b"\xef\x01\x00" or _delegates(code):
            return False
        for k in ("slots", "getters", "roles"):
            if not set(need[k]) <= set(reads[k]) or not all(_empty_word(reads[k][x]) for x in reads[k]):
                return False
        if reads["controllers"]:
            return False
    except (KeyError, TypeError, ValueError, AttributeError):
        return False
    dict_sels = set(_dictionary(spec))
    sels = sweep_result.get("selectors") or []
    return (sweep_result.get("unknown_interface") is False and not sweep_result.get("gated_powers")
            and any(s != ZERO_SELECTOR for s in sels) and not dict_sels & set(sels))
