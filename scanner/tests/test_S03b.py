# SPDX-License-Identifier: Apache-2.0
"""The selector sweep, gated powers and roles (exposure-scanner/sweep.py; package S03b). No network: a fake chain
answers per sender. Every contract here is made up."""
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import graph  # noqa: E402
import powertest  # noqa: E402
import sweep  # noqa: E402
from classify import keccak256, sel, word  # noqa: E402
from rpc import RpcError  # noqa: E402

SPEC = graph.load_spec()
BLOCK = 1000
P = "eip155:1:"
TOKEN, ADMIN, MINTER, OTHER, IMPL = ("0x" + c * 40 for c in "12345")
DEAD = powertest.CONTRAST
FIXTURE = os.path.join(ROOT, "index", "internal", "fixtures", "26570444", "pass1")
MINTER_ROLE = "0x" + keccak256(b"MINTER_ROLE").hex()
PAUSER_ROLE = "0x" + keccak256(b"PAUSER_ROLE").hex()
ZERO_ROLE = "0x" + "00" * 32
TRUE = "0x" + "0" * 63 + "1"


def solc_code(sigs, delegatecall=False, trailer=True):
    """A made-up solc-shaped runtime: a PUSH4/DUP2/EQ/PUSH2/JUMPI dispatcher and a CBOR trailer naming solc."""
    body = bytes.fromhex("608060405260043610600f575f80fd5b5f3560e01c")
    for s in sigs:
        body += b"\x80\x63" + bytes.fromhex(sel(s)[2:]) + b"\x14\x61\x00\x10\x57"
    body += bytes.fromhex("5f80fd")
    if delegatecall:
        body += bytes.fromhex("5f5f5f5f5f5af4")      # ... GAS DELEGATECALL
    if trailer:
        meta = b"\xa1\x64solc\x43\x00\x08\x14"
        body += meta + len(meta).to_bytes(2, "big")
    return "0x" + body.hex()


def data(signature, *args):
    return sel(signature) + "".join(word(a) for a in args)


def v5_error(account, role):
    return sel("AccessControlUnauthorizedAccount(address,bytes32)") + word(account) + role[2:]


def v4_error(account, role):
    text = ("AccessControl: account %s is missing role %s" % (account, role)).encode()
    pad = text.ljust(-(-len(text) // 32) * 32, b"\0")
    return "0x08c379a0" + "%064x" % 32 + "%064x" % len(text) + pad.hex()


class FakeChain:
    """codes {addr: hex}; answers {(to, from, calldata): result}, any call not listed reverts (None);
    reverts {(to, from, calldata): revert data}; errors: calldata whose call no endpoint answered."""

    def __init__(self, codes, answers=None, reverts=None, errors=()):
        self.codes, self.answers, self.reverts, self.errors = codes, answers or {}, reverts or {}, set(errors)
        self.sent = []

    def send(self, items):
        out = []
        for method, params in items:
            self.sent.append((method, params))
            assert params[-1] == hex(BLOCK), "every read is pinned to the block"
            if method == "eth_getCode":
                out.append(self.codes.get(params[0], "0x"))
            elif method == "eth_getStorageAt":
                out.append("0x" + "0" * 64)
            elif method == "eth_call":
                c = params[0]
                if c["data"] in self.errors:
                    raise RpcError("all endpoints failed")
                out.append(self.answers.get((c["to"], c["from"], c["data"])))
            else:
                raise AssertionError(method)
        return out

    def revert_data(self, call, block_tag):
        assert block_tag == hex(BLOCK)
        return self.reverts.get((call["to"], call["from"], call["data"]))


def node(addr, kind="contract", **fields):
    n = {"id": P + addr, "kind": kind, "status": "resolved", "reasons": [], "label": None, "proxy": None}
    n.update(fields)
    return n


def edge(frm, to, power, items, basis="default"):
    return {"id": graph.edge_id(P + frm, P + to, power), "from": P + frm, "to": P + to, "power": power,
            "via": [], "delay_seconds": 0, "delay_is_floor": False, "condition": None, "bound": None,
            "power_basis": basis, "evidence": items, "status": "established"}


def role_item(at, role):
    return {"kind": "role-check", "at": P + at, "role": role, "signature": "hasRole(bytes32,address)"}


def g(nodes, edges=()):
    return {"control_spec": "control-1", "nodes": nodes, "edges": list(edges)}


NO_OUTCOMES = {"edges": [], "evidence": [], "disputed": [], "passing": {}}


def run(chain, gr, at=TOKEN, impls="self", outcomes=None):
    impls = [P + at] if impls == "self" else impls
    return sweep.sweep(chain, gr, P + at, SPEC, BLOCK, impls, outcomes or NO_OUTCOMES)


def outcomes_for(chain, gr, at=TOKEN):
    """The power test's own output, as S12a passes it."""
    return powertest.test_powers(chain, gr, P + at, SPEC, BLOCK, "0x" + "ab" * 32)


HDR = bytes.fromhex("608060405260043610600f575f80fd5b5f3560e01c")   # free memory pointer, size check, msg.sig
END = bytes.fromhex("5f80fd")                                          # PUSH0 DUP1 REVERT
META = b"\xa1\x64solc\x43\x00\x08\x14"
TRAIL = META + len(META).to_bytes(2, "big")


def eqd(selector_hex):
    """DUP1 PUSH4 s EQ PUSH2 JUMPI: one plain dispatcher arm."""
    return b"\x80\x63" + bytes.fromhex(selector_hex[2:]) + b"\x14\x61\x00\x10\x57"


OPS = dict(STOP=0, ADD=1, AND=0x16, LT=0x10, GT=0x11, EQ=0x14, ISZERO=0x15, SHR=0x1c, CALLER=0x33, CALLVALUE=0x34, CDL=0x35,
           CDS=0x36, SLOAD=0x54, SSTORE=0x55, JUMP=0x56, JUMPI=0x57, PUSH0=0x5f, DUP1=0x80, POP=0x50, LOG0=0xa0, TSTORE=0x5d,
           CALL=0xf1, RETURN=0xf3, REVERT=0xfd, SELFDESTRUCT=0xff)


def asm(src):
    """A tiny assembler for made-up code: OPNAME, 0xHEX (shortest PUSH), @label (PUSH2), :label (JUMPDEST)."""
    def enc(labels):
        out, pos = b"", {}
        for t in src.split():
            if t.startswith(":"):
                pos[t[1:]] = len(out)
                out += b"\x5b"
            elif t.startswith("@"):
                out += b"\x61" + labels.get(t[1:], 0).to_bytes(2, "big")
            elif t.startswith("0x"):
                v = bytes.fromhex(t[2:].rjust(len(t[2:]) + len(t[2:]) % 2, "0"))
                out += bytes([0x5f + len(v)]) + v
            else:
                out += bytes([OPS[t]])
        return out, pos
    return enc(enc({})[1])[0] + TRAIL


def hexcode(*parts):
    return "0x" + b"".join(parts).hex()


class ExtractionTest(unittest.TestCase):
    """Ruling 10: expected selectors stated literally, never read back from the rule's own output."""

    def test_plain_dispatcher(self):
        code = HDR + eqd("0x70a08231") + eqd("0xa9059cbb") + END + TRAIL
        self.assertEqual(sweep.selectors(code), ["0x70a08231", "0xa9059cbb"])

    def test_binary_search_dispatcher(self):
        # solc's split for large contracts: GT and LT pivots (not selectors), then EQ leaves on both sides
        split = lambda op, pivot, dest: b"\x80\x63" + bytes.fromhex(pivot) + op + b"\x61" + dest.to_bytes(2, "big") + b"\x57"
        left = eqd("0x18160ddd") + eqd("0x70a08231") + END
        right = b"\x5b" + eqd("0xa9059cbb") + eqd("0xdd62ed3e") + END
        dest = len(HDR) + 2 * len(split(b"\x11", "70a08231", 0)) + len(left)
        code = HDR + split(b"\x11", "70a08231", dest) + split(b"\x10", "80000000", dest) + left + right + TRAIL
        self.assertEqual(sweep.selector_walk(code), (["0x18160ddd", "0x70a08231", "0xa9059cbb", "0xdd62ed3e"], True))

    # ruling 12: each form as a hand-built dispatcher after three plain arms; the list is stated literally
    LISTED = ["0x06fdde03", "0x313ce567", "0x40c10f19", "0x95d89b41"]       # name, decimals, mint, symbol
    DECOYS = ["0x06fdde03", "0x313ce567", "0x95d89b41"]
    M = bytes.fromhex("40c10f19")                                         # mint(address,uint256)
    FORMS = {
        "plain EQ": (b"\x80\x63" + M + b"\x14\x61\x00\x10\x57", LISTED, True),
        "PUSH32 against the whole word": (b"\x5f\x35\x7f" + M + b"\0" * 28 + b"\x14\x61\x00\x10\x57", LISTED, True),
        "masked word, PUSH4 PUSH1 e0 SHL, EQ ISZERO": (bytes.fromhex("6001600160e01b0319") + b"\x5f\x35\x16\x63" + M +
                                                       bytes.fromhex("60e01b1415610010") + b"\x57", LISTED, True),
        "XOR": (b"\x80\x63" + M + b"\x18\x61\x00\x10\x57", LISTED, True),
        "SUB": (b"\x80\x63" + M + b"\x03\x61\x00\x10\x57", LISTED, True),
        "EQ ISZERO JUMPI": (b"\x80\x63" + M + b"\x14\x15\x61\x00\x10\x57", LISTED, True),
        "EQ DUP1 PUSH JUMPI": (b"\x80\x63" + M + b"\x14\x80\x61\x00\x10\x57", LISTED, True),
        "two stack ops before EQ": (b"\x63" + M + b"\x81\x81\x14\x61\x00\x10\x57", LISTED, True),
        "SWAP1 before JUMPI (the jump target is the match)": (b"\x80\x63" + M + b"\x14\x61\x00\x10\x90\x57", LISTED, False),
        "PUSH1 k PUSH4 x SWAP1 SHL": (b"\x60\xe0\x63" + M + b"\x90\x1b\x5f\x35\x14\x61\x00\x10\x57", LISTED, True),
        "PUSH5 x<<8 against SHR 216": (b"\x5f\x35\x60\xd8\x1c\x64" + M + b"\x00\x14\x61\x00\x10\x57", LISTED, True),
        "shift given by PUSH2": (b"\x63" + M + b"\x61\x00\xe0\x1b\x5f\x35\x14\x61\x00\x10\x57", LISTED, True),
        "MUL by 2^224": (b"\x63" + M + b"\x7c\x01" + b"\0" * 28 + b"\x02\x5f\x35\x14\x61\x00\x10\x57", LISTED, True),
        "jump table": (bytes.fromhex("5f3560e01c600f1661010001515600"), DECOYS, False),
    }

    def form_code(self, body):
        return HDR + DECOY + body + END + TRAIL

    def test_dispatcher_forms(self):
        for name, (body, want, sure) in self.FORMS.items():
            with self.subTest(name):
                code = self.form_code(body)
                self.assertEqual(sweep.selector_walk(code), (want, sure))
                if sure:
                    self.assertEqual(sweep.selectors(code), want)
                else:                                   # S03b r6: an unsure walk end probes the wide list too
                    self.assertTrue(sweep.walk_ended_unsure(code))
                    self.assertLessEqual(set(want) | {"0x00000004", "0x0000000f", "0x00000080"},
                                         set(sweep.selectors(code)))
                res = run(open_chain(hexcode(code), ["name()", "symbol()", "decimals()"]), g([node(TOKEN)]))
                self.assertFalse(res["roles_swept"])          # mint gated, or the walk was not sure
                if sure:
                    self.assertEqual(res["gated_powers"], [{"power": "mint", "code": "power-not-established"}])
        # the decoys alone: a sure list, swept
        res = run(open_chain(hexcode(self.form_code(b"")), ["name()", "symbol()", "decimals()"]), g([node(TOKEN)]))
        self.assertEqual(sweep.selector_walk(self.form_code(b"")), (self.DECOYS, True))
        self.assertTrue(res["roles_swept"])

    def test_fallback_reads_selector_again(self):
        pre = HDR + DECOY + b"\x50"                                       # POP the selector
        f = len(pre) + 4 + len(END)
        code = pre + b"\x61" + f.to_bytes(2, "big") + b"\x56" + END + \
            b"\x5b\x5f\x35\x60\xe0\x1c\x63\x41\xc0\xe1\xb5\x14\x61\x00\x10\x57" + END + TRAIL   # kill()
        self.assertEqual(sweep.selector_walk(code), (["0x06fdde03", "0x313ce567", "0x41c0e1b5", "0x95d89b41"], True))

    def test_not_sure(self):
        mem = self.form_code(b"\x5f\x52")                               # MSTORE(0, selector)
        jump = self.form_code(b"\x5f\x51\x56")                         # JUMP to a loaded value
        tagged_jump = self.form_code(b"\x56")                            # JUMP to the selector
        for code in (mem, jump, tagged_jump):
            self.assertEqual(sweep.selector_walk(code), (self.DECOYS, False))
            res = run(open_chain(hexcode(code), ["name()", "symbol()", "decimals()"]), g([node(TOKEN)]))
            self.assertFalse(res["roles_swept"])
            with ownerless(hexcode(code)):
                self.assertFalse(sweep.is_absent(dict(absent_reads(), code=hexcode(code)), res))

    def counted(self, limit):
        """Wraps the walk's step so that a walk ignoring its budget fails after `limit` steps, never by hanging."""
        real, calls = sweep._step, []

        def step(*a):
            calls.append(1)
            if len(calls) > limit:
                raise AssertionError("the walk ignored its step budget")
            return real(*a)
        return mock.patch.object(sweep, "_step", step), calls

    def test_step_budget(self):
        pre = HDR + DECOY + b"\x50\x5f"
        loop = len(pre)
        code = pre + b"\x5b\x60\x01\x01\x61" + loop.to_bytes(2, "big") + b"\x56" + TRAIL      # a counter that never ends
        patch, calls = self.counted(sweep.STEP_BUDGET + 10)
        with patch:
            self.assertEqual(sweep.selector_walk(code), (self.DECOYS, False))
        with mock.patch.object(sweep, "STEP_BUDGET", 20):
            self.assertFalse(sweep.selector_walk(self.form_code(b""))[1])
            self.assertEqual(sweep.walk_reasons(self.form_code(b""))[1], {"step-budget"})
        patch, calls = self.counted(400)
        with mock.patch.object(sweep, "STEP_BUDGET", 100), patch:
            res = run(open_chain(hexcode(code), ["name()", "symbol()", "decimals()"]), g([node(TOKEN)]))
        self.assertFalse(res["roles_swept"])

    def test_budget_bounds_the_work(self):
        """The walk stops within STEP_BUDGET steps on a loop that never ends: counted in steps, never in seconds. If the
        budget were ignored, the counting wrapper stops the walk after a fixed number of steps and the test fails."""
        pre = HDR + DECOY + b"\x50\x5f"
        code = pre + b"\x5b\x60\x01\x01\x61" + len(pre).to_bytes(2, "big") + b"\x56" + TRAIL
        real, calls = sweep._step, []

        def counted(*a):
            calls.append(1)
            if len(calls) > 400:
                raise AssertionError("the walk ignored its step budget")
            return real(*a)

        with mock.patch.object(sweep, "STEP_BUDGET", 100), mock.patch.object(sweep, "_step", counted):
            self.assertFalse(sweep.selector_walk(code)[1])
        self.assertLessEqual(len(calls), 100)

    def test_more_not_sure(self):
        M = self.M
        cases = {
            "calldataload at an unknown offset": b"\x36\x35\x63" + M + b"\x14\x61\x00\x10\x57",
            "calldata from offset 0 copied to memory": b"\x36\x5f\x5f\x37",
            "the selector as a shift amount": b"\x60\xff\x81\x1c",
            "a constant divided by the selector": b"\x80\x60\x02\x04",
            "ADD to the selector": b"\x80\x60\x01\x01",
            "the selector against an unknown": b"\x80\x33\x14\x61\x00\x10\x57",
            "the selector against itself": b"\x80\x80\x14\x61\x00\x10\x57",
            "a word at offset 1, its free low byte set": b"\x60\x01\x35\x7f" + b"\xff" * 32 + b"\x14\x61\x00\x10\x57",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(sweep.selector_walk(self.form_code(body)), (self.DECOYS, False))
        # arguments copied from offset 4 are not the selector: still sure
        self.assertEqual(sweep.selector_walk(self.form_code(b"\x36\x60\x04\x5f\x37")), (self.DECOYS, True))

    def test_zero_and_xor_continuations(self):
        Z = "0x00000000"
        # ISZERO of the selector, and a jump taken when it is not zero: selector 0 is compared, the list stays sure
        self.assertEqual(sweep.selector_walk(self.form_code(b"\x80\x15\x61\x00\x10\x57")), ([Z] + self.DECOYS, True))
        self.assertEqual(sweep.selector_walk(self.form_code(b"\x80\x61\x00\x10\x57")), ([Z] + self.DECOYS, True))
        # XOR jumps on a mismatch: the jump side continues the dispatch and is walked (kill() found there)
        pre = HDR + DECOY + b"\x80\x63" + self.M + b"\x18\x61"
        dest = len(pre) + 3 + len(END)
        code = pre + dest.to_bytes(2, "big") + b"\x57" + END + b"\x5b" + eqd(sel("kill()")) + END + TRAIL
        self.assertEqual(sweep.selector_walk(code),
                         (["0x06fdde03", "0x313ce567", "0x40c10f19", "0x41c0e1b5", "0x95d89b41"], True))

    # S03b retest 2: a range split, or a path where no selector matched, must not hide a function
    MINT = "0x40c10f19"
    NAME = "0x06fdde03"
    GUARD = "CALLER 0x00 SLOAD EQ @ok JUMPI PUSH0 PUSH0 REVERT :ok 0x01 0x00 SSTORE STOP"
    DISPATCH = "PUSH0 CDL 0xe0 SHR DUP1 0x06fdde03 EQ @nm JUMPI "
    TAIL = " PUSH0 PUSH0 REVERT :nm PUSH0 PUSH0 RETURN"

    def test_range_leaf_not_sure(self):
        m = int(self.MINT, 16)
        for lo, hi in ((m, m), (m - 1, m + 1)):          # one selector, then a range of three
            code = asm(self.DISPATCH + "DUP1 0x%x GT @out JUMPI DUP1 0x%x LT @out JUMPI " % (hi, lo) + self.GUARD
                       + " :out" + self.TAIL)
            self.assertEqual(sweep.selector_walk(code), ([self.NAME], False))

    def test_range_leaf_without_effects_not_sure(self):
        """A range test that picks out a function that only stops or returns: not sure, on either side of the jump."""
        m = int(self.MINT, 16)
        for split in ("DUP1 0x%x GT @in JUMPI" % (m - 1), "DUP1 0x%x GT ISZERO @in JUMPI" % m):
            for body in ("STOP", "PUSH0 PUSH0 RETURN"):
                with self.subTest(split=split, body=body):
                    code = asm(self.DISPATCH + split + " PUSH0 PUSH0 REVERT :in " + body + self.TAIL)
                    self.assertEqual(sweep.selector_walk(code), ([self.NAME], False))

    def test_range_split_then_equality_stays_sure(self):
        """A compiler's binary search: GT splits followed by EQ leaves on each side, unmatched paths revert."""
        code = asm(self.DISPATCH + "DUP1 0x70a08231 GT @hi JUMPI DUP1 0x18160ddd EQ @f JUMPI PUSH0 PUSH0 REVERT "
                   ":hi DUP1 0xa9059cbb EQ @f JUMPI PUSH0 PUSH0 REVERT :f " + self.GUARD + self.TAIL)
        self.assertEqual(sweep.selector_walk(code), (["0x06fdde03", "0x18160ddd", "0xa9059cbb"], True))

    def test_unmatched_path_with_effects_not_sure(self):
        """No selector pinned, and the path can change state, call out or log: it answers selectors not listed."""
        for body in (self.GUARD,                                                   # fallback guarded by an owner
                     "CDS 0x44 EQ @f JUMPI PUSH0 PUSH0 REVERT :f " + self.GUARD,       # dispatch on calldata size
                     "PUSH0 PUSH0 LOG0 STOP",                                        # a receive that only logs
                     "PUSH0 PUSH0 PUSH0 PUSH0 PUSH0 CALLER 0x01 CALL STOP",
                     "CALLER SELFDESTRUCT"):
            with self.subTest(body):
                code = asm(self.DISPATCH + body + self.TAIL)
                self.assertEqual(sweep.selector_walk(code), ([self.NAME], False))
        for body in ("PUSH0 PUSH0 REVERT", "STOP", "PUSH0 PUSH0 RETURN"):           # a plain fallback stays sure
            with self.subTest(body):
                self.assertEqual(sweep.selector_walk(asm(self.DISPATCH + body + self.TAIL)), ([self.NAME], True))
        res = run(FakeChain({TOKEN: hexcode(asm(self.DISPATCH + self.GUARD + self.TAIL))},
                            {(TOKEN, DEAD, self.NAME): "0x" + "0" * 64}), g([node(TOKEN)]))
        self.assertFalse(res["roles_swept"])

    def test_partial_selector_compare_not_sure(self):
        """A test on part of the selector (two low bytes) matches many selectors: not sure, nothing listed for it."""
        code = self.form_code(b"\x80\x61\xff\xff\x16\x61\x0f\x19\x14\x61\x00\x10\x57")
        self.assertEqual(sweep.selector_walk(code), (self.DECOYS, False))

    def test_constants_not_listed(self):
        """Error(string), Panic(uint256) and a bytes4 mask never meet the selector: not listed, list still sure."""
        body = (bytes.fromhex("6308c379a060e01b5f52") + bytes.fromhex("634e487b7160e01b602052")
                + b"\x7f\xff\xff\xff\xff" + b"\0" * 28 + bytes.fromhex("604052")
                + b"\x80\x64\x01" + self.M + b"\x14\x61\x00\x10\x57")   # above 32 bits: the selector never equals it
        self.assertEqual(sweep.selector_walk(self.form_code(body)), (self.DECOYS, True))

    def test_false_zero_is_no_dispatcher(self):
        """Ruling 7: selector 0 alone never counts as a dispatcher found."""
        code = hexcode(HDR, b"\x60\x00\x81\x14\x61\x00\x10\x57", bytes.fromhex("5f3560e01c600f1661010001515600"),
                       END, TRAIL)
        self.assertEqual(sweep.selector_walk(bytes.fromhex(code[2:]))[0], ["0x00000000"])
        self.assertIn("0x00000000", sweep.selectors(bytes.fromhex(code[2:])))      # S03b r6: plus the wide list
        res = run(FakeChain({TOKEN: code}, {(TOKEN, DEAD, "0x00000000"): "0x"}), g([node(TOKEN)]))
        self.assertTrue(res["unknown_interface"])
        self.assertFalse(res["roles_swept"])
        with ownerless(code):
            self.assertFalse(sweep.is_absent(dict(absent_reads(), code=code), res))

    def test_recorded_transparent_proxy_admin_selectors(self):
        """The recorded transparent proxy (code hash 0x4d9be648c5...): its admin functions are listed. Expected values
        computed here from the standard signature text."""
        path = os.path.join(FIXTURE, "calls.jsonl")
        if not os.path.exists(path):
            self.skipTest("pass 1 fixture absent: " + path)
        code = None
        with open(path) as f:
            for line in f:
                d = json.loads(line)
                if d["method"] == "eth_getCode" and isinstance(d["result"], str) and len(d["result"]) > 2:
                    raw = bytes.fromhex(d["result"][2:])
                    if keccak256(raw).hex().startswith("4d9be648c5"):
                        code = raw
                        break
        self.assertIsNotNone(code)
        want = {"0x" + keccak256(s.encode())[:4].hex() for s in
                ("admin()", "implementation()", "changeAdmin(address)", "upgradeTo(address)",
                 "upgradeToAndCall(address,bytes)")}
        self.assertEqual(want - set(sweep.selectors(code)), set())

    def test_bzzr0_trailer_is_solc(self):
        """Ruling (14:37) 1: the older solc trailer whose only key is bzzr0, exact shape and length."""
        bzzr0 = bytes.fromhex("a165627a7a72305820") + b"\x11" * 32 + bytes.fromhex("0029")
        body = bytes.fromhex(solc_code(ELEVEN, trailer=False)[2:])
        self.assertTrue(sweep.is_solc(body + bzzr0))
        self.assertFalse(sweep.is_solc(body))
        self.assertFalse(sweep.is_solc(body + bzzr0 + b"\x00"))            # not at the end
        self.assertFalse(sweep.is_solc(body + bzzr0 + body))                # in the middle
        self.assertFalse(sweep.is_solc(body + bzzr0[:20] + bytes.fromhex("0029")))   # truncated
        self.assertFalse(sweep.is_solc(body + bzzr0[:-3] + bytes.fromhex("0029")))   # one hash byte short
        self.assertFalse(sweep.is_solc(bzzr0[1:]))                          # too short to hold it
        self.assertFalse(sweep.is_solc(body + bzzr0[:-2] + bytes.fromhex("002a")))   # wrong length
        bad_key = bytes.fromhex("a165627a7a72315820") + b"\x11" * 32 + bytes.fromhex("0029")   # bzzr1 alone
        self.assertFalse(sweep.is_solc(body + bad_key))
        # old solc code with eleven plain selectors can be absent (R-DISC-9 reference shape), with its table entry
        code = "0x" + (body + bzzr0).hex()
        with ownerless(code):
            res = run(open_chain(code), g([node(TOKEN)]))
            self.assertFalse(res["unknown_interface"])
            self.assertTrue(sweep.is_absent(dict(absent_reads(), code=code), res))
        # a 0xf4 byte inside the trailer's hash is data, not a DELEGATECALL
        for trailer in (bytes.fromhex("a165627a7a72305820") + b"\xf4" * 32 + bytes.fromhex("0029"),
                        b"\xa1\x64solc\x43\xf4\xf4\xf4" + (10).to_bytes(2, "big")):
            code = "0x" + (body + trailer).hex()
            with ownerless(code):
                res = run(open_chain(code), g([node(TOKEN)]))
                self.assertTrue(sweep.is_absent(dict(absent_reads(), code=code), res))
        # a real DELEGATECALL in the code before the trailer still refuses absence
        code = "0x" + (body + bytes.fromhex("5f5f5f5f5f5af4") + bzzr0).hex()
        with ownerless(code):
            res = run(open_chain(code), g([node(TOKEN)]))
            self.assertFalse(sweep.is_absent(dict(absent_reads(), code=code), res))


class DelegateTest(unittest.TestCase):
    """Ruling 5 (14:40): a 0xf4 or 0xf2 in the trailer is passed over only when the trailer cannot run."""
    BZZR0_F4 = bytes.fromhex("a165627a7a72305820") + b"\xf4" * 32 + bytes.fromhex("0029")

    def body(self, end="00"):
        return bytes.fromhex(solc_code(ELEVEN, trailer=False)[2:-6] + end)   # drop the final PUSH0 DUP1 REVERT

    def test_normal_trailer_not_counted(self):
        for end in ("00", "56", "f3", "fd", "fe", "ff"):
            self.assertFalse(sweep._delegates(self.body(end) + self.BZZR0_F4), end)
        cbor = b"\xa1\x64solc\x43\xf4\xf4\xf4"
        self.assertFalse(sweep._delegates(self.body("fd") + cbor + len(cbor).to_bytes(2, "big")))

    def test_jumpdest_in_trailer_counts(self):
        trailer = bytes.fromhex("a165627a7a72305820") + b"\x5b\xf4" + b"\x00" * 30 + bytes.fromhex("0029")
        self.assertTrue(sweep.is_solc(self.body("fd") + trailer))
        self.assertTrue(sweep._delegates(self.body("fd") + trailer))

    def test_falling_into_trailer_counts(self):
        for end in ("01", "5b", "57"):              # ADD, JUMPDEST, JUMPI: the run goes on into the trailer
            self.assertTrue(sweep._delegates(self.body(end) + self.BZZR0_F4), end)
        # a PUSH whose data reaches into the trailer: no instruction ends the run before it
        self.assertTrue(sweep._delegates(self.body("fd") + b"\x61" + self.BZZR0_F4))

    def test_callcode_counts(self):
        self.assertTrue(sweep._delegates(self.body("f2fd") + self.BZZR0_F4))
        self.assertTrue(sweep._delegates(self.body("f4fd") + self.BZZR0_F4))

    def test_push_data_not_counted(self):
        self.assertFalse(sweep._delegates(self.body("63f4f4f2f4fd") + self.BZZR0_F4))
        self.assertFalse(sweep._delegates(bytes.fromhex("7f" + "f4" * 32 + "00")))


class RevertFormatTest(unittest.TestCase):
    def test_both_openzeppelin_forms(self):
        for f in (v5_error, v4_error):
            self.assertEqual(sweep.revert_role(bytes.fromhex(f(DEAD, MINTER_ROLE)[2:])), (DEAD, MINTER_ROLE))

    def test_malformed_refused(self):
        good5 = bytes.fromhex(v5_error(DEAD, MINTER_ROLE)[2:])
        good4 = bytes.fromhex(v4_error(DEAD, MINTER_ROLE)[2:])
        bad = [b"", good5[:-1], good5 + b"\0", b"\xff" + good5[1:], good5[:4] + b"\x01" + good5[5:],
               good4[:-1], good4.replace(b"missing role", b"missing rolx"),
               bytes.fromhex(v4_error(DEAD, MINTER_ROLE.upper().replace("0X", "0x"))[2:]),
               bytes.fromhex("08c379a0" + "%064x" % 32 + "%064x" % (2 ** 200)),
               bytes.fromhex(sel("Unauthorized(address,bytes32)")[2:]) + good5[4:]]
        for b in bad:
            self.assertIsNone(sweep.revert_role(b), b.hex())


class ProbesTest(unittest.TestCase):
    """AT-T2."""

    def test_probes_found(self):
        for sigs in (["pauseGuardian()"], ["isSecurityAgent(address)"], ["owner()", "executionDelay()"],
                     ["getPauser(address)"]):
            res = run(FakeChain({TOKEN: solc_code(sigs)}), g([node(TOKEN)]))
            for s in sigs:
                self.assertIn(sel(s), res["selectors"])
            self.assertFalse(res["unknown_interface"])

    def test_gated_selector_not_none_found(self):
        chain = FakeChain({TOKEN: solc_code(["mint(address,uint256)"])})
        gr = g([node(TOKEN)])
        res = run(chain, gr, outcomes=outcomes_for(chain, gr))
        self.assertEqual(res["gated_powers"], [{"power": "mint", "code": "power-not-established"}])
        self.assertFalse(res["roles_swept"])
        reads = absent_reads()
        self.assertFalse(sweep.is_absent(reads, res))
        # the contrast call is recorded as a rerunnable command
        argv = powertest.argv_call(P + TOKEN, "mint(address,uint256)", [DEAD, "1"], DEAD, BLOCK)
        rec = [r for r in res["evidence"] if r["argv"] == argv]
        self.assertEqual(len(rec), 1)
        self.assertEqual((rec[0]["outcome"], rec[0]["compare"]), ("revert", "revert"))

    def test_passing_sender_not_gated(self):
        code = solc_code(["mint(address,uint256)"])
        chain = FakeChain({TOKEN: code}, {(TOKEN, MINTER, data("mint(address,uint256)", DEAD, 1)): "0x"})
        gr = g([node(TOKEN), node(MINTER)], [edge(MINTER, TOKEN, "mint", [role_item(TOKEN, MINTER_ROLE)])])
        res = run(chain, gr, outcomes=outcomes_for(chain, gr))
        self.assertEqual(res["gated_powers"], [])

    def test_own_rule_not_gated(self):
        """R-DISC-7: a wallet's or timelock's execute is counted by its own rule, never gated."""
        code = solc_code(["execute(address,uint256,bytes)"])
        for kind, fields in (("timelock", dict(delay_seconds=60, delay_is_floor=False, proposers=[], executors=[],
                                               admins=[], cancellers=[], open_execution=False,
                                               roles_complete=False, flavour="oz")),
                             ("multisig", dict(threshold=1, members=[], members_complete=False, guard=None,
                                               guard_status="none", module_guard_status="none",
                                               rule_basis="read", flavour="safe"))):
            gr = g([node(TOKEN, kind, **fields)])
            res = run(FakeChain({TOKEN: code}), gr)
            self.assertEqual(res["gated_powers"], [], kind)
        res = run(FakeChain({TOKEN: code}), g([node(TOKEN)]))     # on a plain contract it is gated
        self.assertEqual(res["gated_powers"], [{"power": "acts-as", "code": "power-not-established"}])

    def test_unsimulable_dictionary_selector_is_gated(self):
        """A dictionary function with no argument template (Q-11) cannot be tried: doubt, never absence."""
        res = run(FakeChain({TOKEN: solc_code(["pause(address)"])}), g([node(TOKEN)]))
        self.assertEqual(res["gated_powers"], [{"power": "pause", "code": "power-not-established"}])
        self.assertFalse(res["roles_swept"])

    def test_rpc_error_is_not_a_revert(self):
        code = solc_code(["mint(address,uint256)"])
        chain = FakeChain({TOKEN: code}, errors={data("mint(address,uint256)", DEAD, 1)})
        with self.assertRaises(RpcError):
            run(chain, g([node(TOKEN)]))


class RolesTest(unittest.TestCase):
    """AT-ROLES."""

    def token(self, extra_answers=None, reverts=None, sigs=("mint(address,uint256)",)):
        answers = dict(extra_answers or {})
        return FakeChain({TOKEN: solc_code(list(sigs))}, answers, reverts)

    def admin_graph(self, *more_edges):
        return g([node(TOKEN), node(ADMIN), node(MINTER), node(OTHER)],
                 [edge(ADMIN, TOKEN, "grant-roles", [role_item(TOKEN, "DEFAULT_ADMIN_ROLE")])] + list(more_edges))

    def test_role_from_revert_data(self):
        mint = data("mint(address,uint256)", DEAD, 1)
        for fmt in (v5_error, v4_error):
            chain = self.token(reverts={(TOKEN, DEAD, mint): fmt(DEAD, MINTER_ROLE)})
            gr = self.admin_graph()
            res = run(chain, gr, outcomes=outcomes_for(chain, gr))
            entries = [r for r in res["roles"] if r["role"] == MINTER_ROLE]
            self.assertEqual(len(entries), 1)
            self.assertEqual((entries[0]["power"], entries[0]["power_basis"]), ("mint", "default"))
            self.assertEqual(res["gated_powers"], [{"power": "mint", "code": "power-not-established"}])
            self.assertTrue(res["roles_swept"])          # the only function's guard is identified
            recs = [r for r in res["evidence"] if r["compare"] == "revert-data"]
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["argv"], powertest.argv_call(P + TOKEN, "mint(address,uint256)", [DEAD, "1"],
                                                                   DEAD, BLOCK))
            self.assertEqual(recs[0]["output"], fmt(DEAD, MINTER_ROLE))
            self.assertTrue(recs[0]["supports"] and not any(s.startswith("e-") for s in recs[0]["supports"]))
            node_t = dict(node(TOKEN), roles=res["roles"], roles_swept=res["roles_swept"],
                          gated_powers=res["gated_powers"])
            graph.validate(dict(gr, nodes=[node_t] + gr["nodes"][1:]), SPEC)

    def test_revert_naming_another_account_ignored(self):
        mint = data("mint(address,uint256)", DEAD, 1)
        chain = self.token(reverts={(TOKEN, DEAD, mint): v5_error(OTHER, MINTER_ROLE)})
        res = run(chain, self.admin_graph())
        self.assertEqual(res["roles"], [])
        self.assertFalse(res["roles_swept"])

    def test_unnamed_revert_keeps_swept_false(self):
        mint = data("mint(address,uint256)", DEAD, 1)
        chain = self.token(reverts={(TOKEN, DEAD, mint): sel("Unauthorized()")})
        res = run(chain, self.admin_graph())
        self.assertEqual(res["roles"], [])
        self.assertFalse(res["roles_swept"])
        # a chain that gives no revert data at all (rpc.py today) also leaves it false
        res = run(FakeChain({TOKEN: solc_code(["mint(address,uint256)"])}), self.admin_graph())
        self.assertFalse(res["roles_swept"])

    def test_non_dictionary_revert_keeps_swept_false(self):
        mint = data("mint(address,uint256)", DEAD, 1)
        chain = self.token(reverts={(TOKEN, DEAD, mint): v5_error(DEAD, MINTER_ROLE)},
                           sigs=("mint(address,uint256)", "setFee(uint256)"))
        res = run(chain, self.admin_graph())
        self.assertFalse(res["roles_swept"])
        chain.answers[(TOKEN, DEAD, sel("setFee(uint256)"))] = "0x"    # open to anyone: fine
        self.assertTrue(run(chain, self.admin_graph())["roles_swept"])

    def single_role_credit(self, *minter_items):
        mint = data("mint(address,uint256)", DEAD, 1)
        chain = self.token({(TOKEN, MINTER, mint): "0x"})
        gr = self.admin_graph(edge(MINTER, TOKEN, "mint", list(minter_items)))
        return run(chain, gr, outcomes=outcomes_for(chain, gr))

    def test_single_role_sender_credited(self):
        res = self.single_role_credit(role_item(TOKEN, MINTER_ROLE))
        self.assertEqual([(r["role"], r["power"], r["power_basis"]) for r in res["roles"]],
                         [(MINTER_ROLE, "mint", "simulated")])
        self.assertEqual(res["roles"][0]["evidence"][0]["kind"], "simulated-call")
        self.assertEqual(res["roles"][0]["evidence"][0]["from"], P + MINTER)
        self.assertTrue(res["roles_swept"])
        # the name form of a probe role maps to its id
        res = self.single_role_credit(role_item(TOKEN, "MINTER_ROLE"))
        self.assertEqual(res["roles"][0]["role"], MINTER_ROLE)

    def test_multi_role_sender_credits_nothing(self):
        for items in ([role_item(TOKEN, MINTER_ROLE), role_item(TOKEN, PAUSER_ROLE)],
                      [role_item(TOKEN, MINTER_ROLE),
                       {"kind": "getter", "at": P + TOKEN, "signature": "owner()", "value": MINTER}]):
            res = self.single_role_credit(*items)
            self.assertEqual(res["roles"], [])
            self.assertFalse(res["roles_swept"])
        # an owner-only sender with no role: the guard is that controller's own edge (step 3)
        res = self.single_role_credit({"kind": "getter", "at": P + TOKEN, "signature": "owner()", "value": MINTER})
        self.assertEqual(res["roles"], [])
        self.assertTrue(res["roles_swept"])

    def test_multi_role_sender_with_revert_data(self):
        mint = data("mint(address,uint256)", DEAD, 1)
        chain = self.token({(TOKEN, MINTER, mint): "0x"}, {(TOKEN, DEAD, mint): v5_error(DEAD, MINTER_ROLE)})
        gr = self.admin_graph(edge(MINTER, TOKEN, "mint", [role_item(TOKEN, MINTER_ROLE), role_item(TOKEN, PAUSER_ROLE)]))
        res = run(chain, gr, outcomes=outcomes_for(chain, gr))
        self.assertEqual([(r["role"], r["power_basis"]) for r in res["roles"]], [(MINTER_ROLE, "default")])
        self.assertTrue(res["roles_swept"])

    def test_unknown_facets_keep_swept_false(self):
        mint = data("mint(address,uint256)", DEAD, 1)
        chain = self.token(reverts={(TOKEN, DEAD, mint): v5_error(DEAD, MINTER_ROLE)},
                           sigs=("mint(address,uint256)", "facets()"))
        chain.answers[(TOKEN, DEAD, sel("facets()"))] = "0x"
        self.assertTrue(run(chain, self.admin_graph())["roles_swept"])
        self.assertFalse(run(chain, self.admin_graph(), impls=None)["roles_swept"])

    def test_implementations_swept(self):
        """A proxy: its own code delegates; the implementation's selectors are swept and called on the proxy."""
        mint = data("mint(address,uint256)", DEAD, 1)
        chain = FakeChain({TOKEN: solc_code([], delegatecall=True), IMPL: solc_code(["mint(address,uint256)"])},
                          reverts={(TOKEN, DEAD, mint): v5_error(DEAD, MINTER_ROLE)})
        res = run(chain, self.admin_graph(), impls=[P + IMPL])
        self.assertIn(sel("mint(address,uint256)"), res["selectors"])
        self.assertFalse(res["unknown_interface"])
        self.assertEqual(res["code_hash"], "0x" + keccak256(bytes.fromhex(chain.codes[TOKEN][2:])).hex())
        self.assertEqual([r["role"] for r in res["roles"]], [MINTER_ROLE])
        self.assertFalse(res["roles_swept"])          # the proxy's own code may hide an admin branch
        # the same proxy with its implementation not known
        res = run(chain, self.admin_graph(), impls=None)
        self.assertNotIn(sel("mint(address,uint256)"), res["selectors"])
        self.assertFalse(res["roles_swept"])

    def test_other_chain_sender_skipped(self):
        mint = data("mint(address,uint256)", DEAD, 1)
        chain = self.token({(TOKEN, MINTER, mint): "0x"})
        out = {"edges": [], "evidence": [], "disputed": [], "passing": {"mint(address,uint256)": ["eip155:56:" + MINTER]}}
        res = run(chain, self.admin_graph(), outcomes=out)
        self.assertEqual(res["gated_powers"], [{"power": "mint", "code": "power-not-established"}])


ELEVEN = ["name()", "approve(address,uint256)", "totalSupply()", "transferFrom(address,address,uint256)",
          "withdraw(uint256)", "decimals()", "balanceOf(address)", "symbol()", "transfer(address,uint256)",
          "deposit()", "allowance(address,address)"]


def absent_reads():
    return sweep.absence_reads_template(SPEC)


def entry(**over):
    """A complete ownerless-table entry (made-up agents)."""
    e = {"analyses": [{"by": "agent-alpha", "path_or_text": "made-up analysis 1", "conclusion": "no-privileged-path",
                       "storage": "any"},
                      {"by": "agent-beta", "path_or_text": "made-up analysis 2", "conclusion": "no-privileged-path",
                       "storage": "any"}],
         "signoff": {"by": "lead", "utc": "2026-12-07T10:00:00Z"}}
    e.update(over)
    return e


def code_hash(code_hex):
    return "0x" + keccak256(bytes.fromhex(code_hex[2:])).hex()


def ownerless(code_hex, *e):
    """A fixture entry in the ownerless table for this code (ruling 6); a given entry replaces the complete one. The
    entry is tied to chain eip155:1 and this code hash unless it names its own (round 5)."""
    e = e[0] if e else entry()
    if isinstance(e, dict):
        e = dict({"chain": P[:-1], "code_hash": code_hash(code_hex)}, **e)
    return mock.patch.dict(sweep.OWNERLESS, {code_hash(code_hex): e})


def open_chain(code, sigs=ELEVEN, at=TOKEN, codes=None):
    """Every listed non-dictionary function, called with its bare selector from the contrast, passes."""
    answers = {(at, DEAD, sel(s)): "0x" + "0" * 64 for s in sigs}
    return FakeChain(dict(codes or {}, **{at: code}), answers)


class AbsenceTest(unittest.TestCase):
    def test_absence_reference(self):
        """R-DISC-9's reference case: absent only with the reference code's entry in the table (ruling 6). Without
        it `is_absent` is false, and the driver gives T `unknown-interface` (not resolved)."""
        code = solc_code(ELEVEN)
        reads = dict(absent_reads(), code=code)
        res = run(open_chain(code), g([node(TOKEN)]))     # no entry
        self.assertFalse(res["unknown_interface"])        # the dispatcher itself is read
        self.assertTrue(res["roles_swept"])
        self.assertFalse(sweep.is_absent(reads, res))
        with ownerless(code):
            res = run(open_chain(code), g([node(TOKEN)]))
            self.assertEqual(len(res["selectors"]), 11)
            self.assertFalse(res["unknown_interface"])
            self.assertTrue(res["roles_swept"])
            self.assertEqual(res["gated_powers"], [])
            self.assertTrue(sweep.is_absent(reads, res))
            self.absence_refusals(code, reads, res)
        # an entry for another code does not count
        with ownerless(solc_code(ELEVEN[:10])):
            self.assertFalse(sweep.is_absent(reads, res))

    def absence_refusals(self, code, reads, res):
        # any controller-like answer, a set slot, a missing read or a delegating code refuses absence
        for change in ({"controllers": [P + ADMIN]},):
            self.assertFalse(sweep.is_absent(dict(reads, **change), res))
        r2 = json.loads(json.dumps(reads))
        r2["getters"]["owner()"] = word(ADMIN)
        self.assertFalse(sweep.is_absent(r2, res))
        r3 = json.loads(json.dumps(reads))
        r3["slots"][next(iter(r3["slots"]))] = word(IMPL)
        self.assertFalse(sweep.is_absent(r3, res))
        r4 = json.loads(json.dumps(reads))
        del r4["getters"]["owner()"]
        self.assertFalse(sweep.is_absent(r4, res))
        r5 = json.loads(json.dumps(reads))
        r5["roles"][ZERO_ROLE] = TRUE
        self.assertFalse(sweep.is_absent(r5, res))
        self.assertFalse(sweep.is_absent(dict(reads, code=solc_code(["mint(address,uint256)"])), res))

    def test_unparseable_dispatcher(self):
        # no solc trailer (hand-written or another compiler): unknown, whatever the rule found
        for code in (solc_code(ELEVEN, trailer=False), solc_code([], trailer=True),
                     "0x5f3560e01c600260138206" + "00" * 40):
            res = run(FakeChain({TOKEN: code}), g([node(TOKEN)]))
            self.assertTrue(res["unknown_interface"], code[:30])
            self.assertFalse(res["roles_swept"])
            self.assertFalse(sweep.is_absent(dict(absent_reads(), code=code), res))

    def test_minimal_proxy_is_a_proxy_form(self):
        clone = "0x363d3d373d3d3d363d73" + IMPL[2:] + "5af43d82803e903d91602b57fd5bf3"
        res = run(FakeChain({TOKEN: clone}), g([node(TOKEN)]), impls=None)
        self.assertTrue(res["unknown_interface"])   # S03b r6: the walk ends unsure on the calldata copy (was False)
        self.assertTrue(sweep._proxy_form(bytes.fromhex(clone[2:])))
        with ownerless(clone):
            self.assertFalse(sweep.is_absent(dict(absent_reads(), code=clone), res))


class OwnerlessEntryTest(unittest.TestCase):
    """Ruling 6: an entry counts only when checked like a guard-list entry (S07a rulings 5 and 8b)."""

    def check(self, e, counts):
        code = solc_code(ELEVEN)
        reads = dict(absent_reads(), code=code)
        with ownerless(code, e):
            self.assertIs(sweep.ownerless(code_hash(code)), counts)
            res = run(open_chain(code), g([node(TOKEN)]))
            self.assertIs(sweep.is_absent(reads, res), counts)

    def test_complete_entry_counts(self):
        self.check(entry(), True)
        self.check(entry(signoff={"by": " lead ", "utc": "2026-12-07T10:00:00.5Z"}), True)
        a, b = entry()["analyses"]
        # ponytail: look-alikes ("a1ice" for "alice") count as different agents; no check here catches them
        self.check(entry(analyses=[dict(a, by="alice"), dict(b, by="a1ice")]), True)

    def test_bad_entries_do_not_count(self):
        a, b = entry()["analyses"]
        bad = [
            None, "yes", [], {},
            entry(analyses=[a]),                                         # one analysis
            entry(analyses=[a, dict(a)]),                                # the same agent twice
            entry(analyses=[a, dict(b, by="Agent-Alpha")]),              # differing only by case
            entry(analyses=[a, dict(b, by=" agent-alpha ")]),            # ... or by spaces
            entry(analyses=[a, dict(b, by="")]), entry(analyses=[a, dict(b, by="   ")]),
            entry(analyses=[a, dict(b, by=7)]), entry(analyses=[a, dict(b, by=None)]),
            entry(analyses=[a, dict(b, conclusion="no-route-blocked")]),
            entry(analyses=[a, dict(b, conclusion="No-privileged-path")]),
            entry(analyses=[a, dict(b, conclusion="no-privileged-path ")]),
            entry(analyses=[a, {k: v for k, v in b.items() if k != "conclusion"}]),
            entry(analyses=[a, dict(b, storage="current")]),             # not shown for any storage
            entry(analyses=[a, {k: v for k, v in b.items() if k != "storage"}]),
            entry(analyses=[a, "agent-beta"]), entry(analyses="ab"), entry(analyses=None),
            {k: v for k, v in entry().items() if k != "signoff"},
            entry(signoff=None), entry(signoff="lead"),
            entry(signoff={"by": "", "utc": "2026-12-07T10:00:00Z"}),
            entry(signoff={"by": "  ", "utc": "2026-12-07T10:00:00Z"}),
            entry(signoff={"by": 1, "utc": "2026-12-07T10:00:00Z"}),
            entry(signoff={"by": "lead"}),
            entry(signoff={"by": "lead", "utc": "2026-12-07"}),             # no clock part
            entry(signoff={"by": "lead", "utc": "2026-12-07 10:00:00Z"}),   # not the T form
            entry(signoff={"by": "lead", "utc": "20261207T100000Z"}),
            entry(signoff={"by": "lead", "utc": "2026-12-07T10:00:00"}),    # not a Z time
            entry(signoff={"by": "lead", "utc": "2026-12-07T10:00:00+00:00"}),
            entry(signoff={"by": "lead", "utc": "2999-01-01T00:00:00Z"}),   # later than now
            entry(signoff={"by": "lead", "utc": "2026-13-07T10:00:00Z"}),
            entry(signoff={"by": "lead", "utc": 20261207}),
            # ruling 13: printable ASCII names only; the signer is not an analyst
            entry(analyses=[a, dict(b, by="agent-alpha\u200b")]), entry(analyses=[a, dict(b, by="\uff41gent-beta")]),
            entry(analyses=[a, dict(b, by="agent\u00a0beta")]), entry(analyses=[a, dict(b, by="agent\tbeta")]),
            entry(analyses=[a, dict(b, by="agent-b\u00e9ta")]),
            entry(signoff={"by": "le\u0430d", "utc": "2026-12-07T10:00:00Z"}),
            entry(signoff={"by": "lead\n", "utc": "2026-12-07T10:00:00Z"}),
            entry(signoff={"by": "agent-alpha", "utc": "2026-12-07T10:00:00Z"}),
            entry(signoff={"by": " AGENT-BETA ", "utc": "2026-12-07T10:00:00Z"}),
            # S03b retest 2: people compared on lower-case ASCII letters and digits only
            entry(analyses=[a, dict(b, by="agent.alpha")]), entry(analyses=[a, dict(b, by="agent  alpha")]),
            entry(analyses=[a, dict(b, by="AgentAlpha")]), entry(analyses=[a, dict(b, by="...")]),
            entry(signoff={"by": "Agent_Beta", "utc": "2026-12-07T10:00:00Z"}),
        ]
        for e in bad:
            with self.subTest(e=e):
                self.check(e, False)


class WaiverTest(unittest.TestCase):
    """Ruling (r13 waiver): an entry may waive only "a path with no matched selector has effects"."""
    NAME = "0x06fdde03"
    DISPATCH = "PUSH0 CDL 0xe0 SHR DUP1 0x06fdde03 EQ @nm JUMPI "
    TAIL = " :nm PUSH0 PUSH0 RETURN"
    DEPOSIT = "0x01 0x00 SSTORE PUSH0 PUSH0 LOG0 STOP"          # a made-up fallback that books a deposit

    def waived(self, **over):
        return entry(**dict(dict(waives=["fallback-effects"], waiver_reason="made-up: the fallback only books a deposit"), **over))

    def result(self, src, answers=()):
        code = hexcode(asm(src))
        ans = {(TOKEN, DEAD, self.NAME): "0x" + "0" * 64}
        ans.update({(TOKEN, DEAD, sel(s)): "0x" + "0" * 64 for s in answers})
        return code, run(FakeChain({TOKEN: code}, ans), g([node(TOKEN)]))

    def absent(self, src, e, answers=()):
        code, res = self.result(src, answers)
        with ownerless(code, e):
            return sweep.is_absent(dict(absent_reads(), code=code), res), res

    def test_reasons(self):
        self.assertEqual(sweep.walk_reasons(asm(self.DISPATCH + self.DEPOSIT + self.TAIL)),
                         ([self.NAME], {"fallback-effects"}))
        self.assertEqual(sweep.walk_reasons(asm(self.DISPATCH + "PUSH0 PUSH0 REVERT" + self.TAIL)), ([self.NAME], set()))
        self.assertEqual(sweep.selector_walk(asm(self.DISPATCH + self.DEPOSIT + self.TAIL)), ([self.NAME], False))

    def test_reasons_path_ends(self):
        # an effect ends its path: a selector-derived value stored there is not followed further
        # round 5: an effect does not end the path; storing the selector itself is then not followed
        self.assertEqual(sweep.walk_reasons(asm(self.DISPATCH + "PUSH0 CDL 0x00 SSTORE STOP" + self.TAIL))[1],
                         {"fallback-effects", "selector-unfollowed"})
        # an effect after a range test is a ranged end even when the path then reverts
        src = self.DISPATCH + "DUP1 0x40c10f18 GT @r JUMPI 0x01 0x00 SSTORE PUSH0 PUSH0 REVERT :r PUSH0 PUSH0 REVERT"
        self.assertEqual(sweep.walk_reasons(asm(src + self.TAIL))[1], {"fallback-effects", "ranged-end"})

    GUARDED = " :m CALLER 0x00 SLOAD EQ @ok JUMPI PUSH0 PUSH0 REVERT :ok STOP"   # an owner-guarded mint body

    def test_selector_after_an_effect_is_listed(self):
        """Round 5: a selector compared after an effect on an unmatched path is still found: the effect is recorded
        and the path is walked on, so the guarded function is listed, gated, and absence is refused even with a
        waiver."""
        for effects in ("PUSH0 PUSH0 LOG0", "PUSH0 PUSH0 TSTORE", "PUSH0 PUSH0 LOG0 0x01 0x00 SSTORE"):
            with self.subTest(effects=effects):
                src = (self.DISPATCH + effects + " DUP1 %s EQ @m JUMPI PUSH0 PUSH0 REVERT" % MINT + self.GUARDED
                       + self.TAIL)
                self.assertEqual(sweep.walk_reasons(asm(src)), (sorted([self.NAME, MINT]), {"fallback-effects"}))
                ok, res = self.absent(src, self.waived())
                self.assertFalse(ok)
                self.assertIn(MINT, res["selectors"])
                self.assertTrue(res["gated_powers"])

    def test_effect_then_clean_end_stays_waivable(self):
        src = self.DISPATCH + "PUSH0 PUSH0 LOG0 PUSH0 PUSH0 REVERT" + self.TAIL
        self.assertEqual(sweep.walk_reasons(asm(src))[1], {"fallback-effects"})
        self.assertTrue(self.absent(src, self.waived())[0])
        self.assertFalse(self.absent(src, entry())[0])

    def test_entry_tied_to_one_chain_and_code_hash(self):
        """Round 5: an entry counts only for its own chain (CAIP-2) and code hash; a key outside the defined ones,
        at any level, makes it invalid."""
        clean = self.DISPATCH + "PUSH0 PUSH0 REVERT" + self.TAIL
        code, _ = self.result(clean)
        h = code_hash(code)
        self.assertTrue(self.absent(clean, entry())[0])
        self.assertFalse(self.absent(clean, entry(chain="eip155:999"))[0])           # another chain: not used
        with ownerless(code, entry(chain="eip155:999")):
            self.assertTrue(sweep.ownerless(h))
            self.assertTrue(sweep.ownerless(h, "eip155:999"))
            self.assertFalse(sweep.ownerless(h, "eip155:1"))
        analyses = entry()["analyses"]
        for e in (entry(extra="x"), self.waived(extra="x"), entry(chain=None), entry(chain="eip155"),
                  entry(chain="1"), entry(chain=1), entry(code_hash="0x" + "ab" * 32), entry(code_hash=None),
                  entry(analyses=[dict(analyses[0], note="x"), analyses[1]]),
                  entry(signoff={"by": "lead", "utc": "2026-12-07T10:00:00Z", "role": "x"})):
            with self.subTest(e=e):
                with ownerless(code, e):
                    self.assertFalse(sweep.ownerless(h))
                self.assertFalse(self.absent(clean, e)[0])
        bare = entry()                                                               # no chain, no code hash
        with mock.patch.dict(sweep.OWNERLESS, {h: bare}):
            self.assertFalse(sweep.ownerless(h))
        res = self.result(clean)[1]
        self.assertEqual(res["chain"], P[:-1])
        with ownerless(code):
            self.assertFalse(sweep.is_absent(dict(absent_reads(), code=code), dict(res, chain="eip155:999")))
            self.assertFalse(sweep.is_absent(dict(absent_reads(), code=code), dict(res, chain=None)))

    def test_reasons_gathered_over_every_implementation(self):
        code = hexcode(asm(self.DISPATCH + self.DEPOSIT + self.TAIL))
        clean = hexcode(asm(self.DISPATCH + "PUSH0 PUSH0 REVERT" + self.TAIL))
        impl = "0x" + "4d" * 20
        ans = {(TOKEN, DEAD, self.NAME): "0x" + "0" * 64}
        res = run(FakeChain({TOKEN: code, impl: clean}, ans), g([node(TOKEN)]), impls=[P + TOKEN, P + impl])
        self.assertEqual(res["walk_reasons"], ["fallback-effects"])

    def test_waiver_answers_fallback_effects_only(self):
        ok, res = self.absent(self.DISPATCH + self.DEPOSIT + self.TAIL, self.waived())
        self.assertTrue(ok)
        self.assertFalse(res["roles_swept"])                       # the roles are still not all known
        self.assertEqual(res["walk_reasons"], ["fallback-effects"])
        # the same entry and a range test that ends in STOP
        ranged = self.DISPATCH + "DUP1 0x40c10f18 GT @r JUMPI " + self.DEPOSIT + " :r STOP" + self.TAIL
        ok, res = self.absent(ranged, self.waived())
        self.assertFalse(ok)
        self.assertEqual(set(res["walk_reasons"]), {"fallback-effects", "ranged-end"})
        # the same entry and a function off the list (a jump table on the selector)
        ok, _ = self.absent(self.DISPATCH + "DUP1 0x0f AND @nm ADD JUMP " + self.DEPOSIT + self.TAIL, self.waived())
        self.assertFalse(ok)
        # the same entry and a listed function outside the dictionary that reverts unexplained (ruling 8)
        src = self.DISPATCH + "DUP1 0x41c0e1b5 EQ @k JUMPI " + self.DEPOSIT + " :k PUSH0 PUSH0 REVERT" + self.TAIL
        self.assertFalse(self.absent(src, self.waived())[0])
        self.assertTrue(self.absent(src, self.waived(), answers=["kill()"])[0])

    def test_entry_without_waiver_refuses(self):
        self.assertFalse(self.absent(self.DISPATCH + self.DEPOSIT + self.TAIL, entry())[0])
        self.assertTrue(self.absent(self.DISPATCH + "PUSH0 PUSH0 REVERT" + self.TAIL, entry())[0])

    def test_bad_waivers_make_the_entry_invalid(self):
        clean = self.DISPATCH + "PUSH0 PUSH0 REVERT" + self.TAIL
        for e in (entry(waives=["fallback-effects"]),                                   # no reason
                  entry(waives=["fallback-effects"], waiver_reason="   "),
                  entry(waives=["fallback-effects"], waiver_reason=7),
                  self.waived(waives=["fallback-effects", "ranged-end"]),               # an unknown value
                  self.waived(waives=["anything"]), self.waived(waives="fallback-effects"),
                  self.waived(waives=[]), self.waived(waives=None)):
            with self.subTest(e=e):
                code, _ = self.result(clean)
                with ownerless(code, e):
                    self.assertFalse(sweep.ownerless(code_hash(code)))
                self.assertFalse(self.absent(clean, e)[0])


class UnexplainedRevertTest(unittest.TestCase):
    """Ruling 8: a selector outside the dictionary that reverts from the contrast with no guard identified."""

    def test_owner_only_kill_refuses_absence(self):
        code = solc_code(ELEVEN + ["kill()"])
        reads = dict(absent_reads(), code=code)
        with ownerless(code):
            res = run(open_chain(code), g([node(TOKEN)]))
            self.assertIn(sel("kill()"), res["selectors"])
            self.assertFalse(res["roles_swept"])
            self.assertFalse(sweep.is_absent(reads, res))
            res = run(open_chain(code, ELEVEN + ["kill()"]), g([node(TOKEN)]))   # kill() open to anyone
            self.assertTrue(sweep.is_absent(reads, res))
            self.assertFalse(sweep.is_absent(reads, dict(res, roles_swept=False)))


class DelegatingSweptTest(unittest.TestCase):
    """Ruling 9: a delegating T is roles_swept only with complete lists everywhere and no delegating implementation."""

    def chain(self, t_code, impl_code):
        answers = {(TOKEN, DEAD, sel(s)): "0x" + "0" * 64 for s in ("admin()", "name()", "symbol()")}
        answers[(TOKEN, DEAD, "0x00000000")] = "0x"
        return FakeChain({TOKEN: t_code, IMPL: impl_code}, answers)

    def test_complete_lists(self):
        t = solc_code(["admin()"], delegatecall=True)
        self.assertTrue(run(self.chain(t, solc_code(["name()"])), g([node(TOKEN)]), impls=[P + IMPL])["roles_swept"])
        # T alone, delegating, with no implementation known apart from itself
        self.assertFalse(run(self.chain(t, solc_code(["name()"])), g([node(TOKEN)]))["roles_swept"])
        # an implementation that itself delegates
        self.assertFalse(run(self.chain(t, solc_code(["name()"], delegatecall=True)), g([node(TOKEN)]),
                             impls=[P + IMPL])["roles_swept"])

    def test_false_zero_proxy_not_swept(self):
        """The review's proxy: admin functions in a form the rule missed, one spurious x == 0 compare."""
        proxy = hexcode(HDR, b"\x60\x00\x81\x14\x61\x00\x10\x57", bytes.fromhex("5f5f5f5f5f5af400"), TRAIL)
        res = run(self.chain(proxy, solc_code(["name()", "symbol()"])), g([node(TOKEN)]), impls=[P + IMPL])
        self.assertEqual(res["selectors"], ["0x00000000", sel("name()"), sel("symbol()")])
        self.assertFalse(res["roles_swept"])
        # alone, the same code is a proxy form (selector 0 is no dispatcher): not unknown, never swept
        res = run(self.chain(proxy, solc_code(["name()"])), g([node(TOKEN)]))
        self.assertEqual((res["unknown_interface"], res["roles_swept"]), (False, False))

    def test_recorded_transparent_proxy_not_swept(self):
        path = os.path.join(FIXTURE, "calls.jsonl")
        if not os.path.exists(path):
            self.skipTest("pass 1 fixture absent: " + path)
        code = None
        with open(path) as f:
            for line in f:
                d = json.loads(line)
                if d["method"] == "eth_getCode" and isinstance(d["result"], str) and len(d["result"]) > 2 and \
                        keccak256(bytes.fromhex(d["result"][2:])).hex().startswith("4d9be648c5"):
                    code = d["result"]
                    break
        res = run(self.chain(code, solc_code(["name()"])), g([node(TOKEN)]), impls=[P + IMPL])
        self.assertIn(sel("upgradeToAndCall(address,bytes)"), res["selectors"])
        self.assertEqual(res["gated_powers"], [{"power": "upgrade", "code": "power-not-established"}])
        self.assertFalse(res["roles_swept"])
        with ownerless(code):
            self.assertFalse(sweep.is_absent(dict(absent_reads(), code=code), res))


MINT = sel("mint(address,uint256)")
DECOY = eqd(sel("name()")) + eqd(sel("symbol()")) + eqd(sel("decimals()"))
JUMP_TABLE = bytes.fromhex("5f3560e01c600f1661010001515600")


class ReviewerAttacksTest(unittest.TestCase):
    """Every contract the adversarial review brought to a wrong "absent" (made-up code, rebuilt here)."""

    def attacks(self):
        m = bytes.fromhex(MINT[2:])
        mint_int = int(MINT, 16)
        owner = b"\x73" + b"\x11" * 20
        fake_len = HDR + DECOY + END + b"\x64solc"
        yield "msg.sig PUSH4 PUSH1 e1 SHL", HDR + DECOY + b"\x5f\x35\x63" + (mint_int >> 1).to_bytes(4, "big") + \
            b"\x60\xe1\x1b\x14\x61\x00\x10\x57" + END, TRAIL
        yield "msg.sig PUSH32", HDR + DECOY + b"\x5f\x35\x7f" + m + b"\0" * 28 + b"\x14\x61\x00\x10\x57" + END, TRAIL
        yield "XOR ISZERO", HDR + DECOY + b"\x80\x63" + m + b"\x18\x15\x61\x00\x10\x57" + END, TRAIL
        yield "SUB jump-if-different", HDR + DECOY + b"\x80\x63" + m + b"\x03\x61\x00\x10\x57" + END, TRAIL
        yield "EQ ISZERO JUMPI", HDR + DECOY + b"\x80\x63" + m + b"\x14\x15\x61\x00\x10\x57" + END, TRAIL
        yield "EQ DUP1 PUSH2 JUMPI", HDR + DECOY + b"\x80\x63" + m + b"\x14\x80\x61\x00\x10\x57" + END, TRAIL
        yield "EQ PUSH2 SWAP1 JUMPI", HDR + DECOY + b"\x80\x63" + m + b"\x14\x61\x00\x10\x90\x57" + END, TRAIL
        yield "PUSH4 MLOAD EQ", HDR + DECOY + b"\x63" + m + b"\x5f\x51\x14\x61\x00\x10\x57" + END, TRAIL
        yield "two DUPs", HDR + DECOY + b"\x63" + m + b"\x81\x81\x14\x61\x00\x10\x57" + END, TRAIL
        yield "jump table with decoys", HDR + DECOY + JUMP_TABLE + END, TRAIL
        yield "owner-only SELFDESTRUCT in fallback", HDR + DECOY + END + b"\x5b\x33" + owner + \
            bytes.fromhex("14610050575f80fd5b33ff"), TRAIL
        yield "owner-only SSTORE in fallback", HDR + DECOY + END + b"\x5b\x33" + owner + \
            bytes.fromhex("14610050575f80fd5b6004355f55"), TRAIL
        yield "owner-only kill()", HDR + DECOY + eqd(sel("kill()")) + END, TRAIL
        yield "false zero and a jump table", HDR + b"\x60\x00\x81\x14\x61\x00\x10\x57" + JUMP_TABLE + END, TRAIL
        yield "CREATE2 and SELFDESTRUCT", HDR + DECOY + END + bytes.fromhex("5b5f5f5f5ff533ff"), TRAIL
        yield "trailer length covers the whole code", fake_len, len(fake_len).to_bytes(2, "big")
        yield "bzzr0 pasted on hand code", HDR + DECOY + END, \
            bytes.fromhex("a165627a7a72305820") + b"\x22" * 32 + bytes.fromhex("0029")
        yield "DELEGATECALL byte in push data only", HDR + DECOY + b"\x62\x5a\xf4\x00" + END, TRAIL

    def test_none_absent_without_entry(self):
        for name, body, trailer in self.attacks():
            with self.subTest(name):
                code = hexcode(body, trailer)
                res = run(open_chain(code, ["name()", "symbol()", "decimals()"]), g([node(TOKEN)]))
                self.assertFalse(sweep.is_absent(dict(absent_reads(), code=code), res))

    def test_ruling7_forms_gate_mint(self):
        """The two forms ruling 7 reads: mint is listed, simulated and gated, so the dictionary check refuses too."""
        m = bytes.fromhex(MINT[2:])
        for body in (HDR + DECOY + b"\x5f\x35\x7f" + m + b"\0" * 28 + b"\x14\x61\x00\x10\x57" + END,
                     HDR + DECOY + b"\x5f\x35\x63" + m + b"\x60\xe0\x1b\x14\x61\x00\x10\x57" + END):
            code = hexcode(body, TRAIL)
            with ownerless(code):
                res = run(open_chain(code, ["name()", "symbol()", "decimals()"]), g([node(TOKEN)]))
                self.assertIn(MINT, res["selectors"])
                self.assertEqual(res["gated_powers"], [{"power": "mint", "code": "power-not-established"}])
                self.assertFalse(sweep.is_absent(dict(absent_reads(), code=code), res))

    def test_table_does_not_override_other_checks(self):
        """Even with an entry, the false zero (ruling 7) and an owner-only kill() (ruling 8) refuse absence."""
        for body in (HDR + b"\x60\x00\x81\x14\x61\x00\x10\x57" + JUMP_TABLE + END, HDR + DECOY + eqd(sel("kill()")) + END):
            code = hexcode(body, TRAIL)
            with ownerless(code):
                res = run(open_chain(code, ["name()", "symbol()", "decimals()"]), g([node(TOKEN)]))
                self.assertFalse(sweep.is_absent(dict(absent_reads(), code=code), res))

    def test_open_dictionary_function_not_absent(self):
        """A dictionary mint open to anyone: not gated, but a dictionary selector refuses absence (R-DISC-9)."""
        code = solc_code(ELEVEN + ["mint(address,uint256)"])
        chain = open_chain(code)
        chain.answers[(TOKEN, DEAD, data("mint(address,uint256)", DEAD, 1))] = "0x"
        with ownerless(code):
            res = run(chain, g([node(TOKEN)]))
            self.assertEqual(res["gated_powers"], [])
            self.assertTrue(res["roles_swept"])
            self.assertFalse(sweep.is_absent(dict(absent_reads(), code=code), res))


class GuardedLinesTest(unittest.TestCase):
    """One test for each line the review found unguarded."""

    def good(self):
        code = solc_code(ELEVEN)
        return code, dict(absent_reads(), code=code), run(open_chain(code), g([node(TOKEN)]))

    def test_is_absent_sweep_checks(self):
        code, reads, _ = self.good()
        with ownerless(code):
            _, _, res = self.good()
            self.assertTrue(sweep.is_absent(reads, res))
            self.assertFalse(sweep.is_absent(reads, dict(res, gated_powers=[{"power": "pause",
                                                                              "code": "power-not-established"}])))
            self.assertFalse(sweep.is_absent(reads, dict(res, selectors=[])))
            self.assertFalse(sweep.is_absent(reads, dict(res, selectors=["0x00000000"])))
            self.assertFalse(sweep.is_absent(reads, dict(res, selectors=res["selectors"] + [MINT])))
            self.assertFalse(sweep.is_absent(reads, dict(res, unknown_interface=True)))

    def test_is_absent_delegation_marker_and_clone(self):
        _, _, res = self.good()
        for code in ("0xef0100" + "11" * 20,                                        # EIP-7702 marker
                     "0x363d3d373d3d3d363d73" + IMPL[2:] + "5af43d82803e903d91602b57fd5bf3"):   # EIP-1167
            with ownerless(code):
                r = dict(res, code_hash=code_hash(code))
                self.assertFalse(sweep.is_absent(dict(absent_reads(), code=code), r))

    def test_own_rule_is_acts_as_only(self):
        """A timelock's execute is its own rule; its mint function is still gated."""
        tl = dict(delay_seconds=60, delay_is_floor=False, proposers=[], executors=[], admins=[], cancellers=[],
                  open_execution=False, roles_complete=False, flavour="oz")
        res = run(FakeChain({TOKEN: solc_code(["mint(address,uint256)"])}), g([node(TOKEN, "timelock", **tl)]))
        self.assertEqual(res["gated_powers"], [{"power": "mint", "code": "power-not-established"}])

    def test_t_itself_passing_is_identified(self):
        out = dict(NO_OUTCOMES, passing={"mint(address,uint256)": [P + TOKEN]})
        res = run(FakeChain({TOKEN: solc_code(["mint(address,uint256)"])}), g([node(TOKEN)]), outcomes=out)
        self.assertEqual(res["gated_powers"], [])
        self.assertTrue(res["roles_swept"])

    def contrast_used(self, res):
        return {r["argv"][r["argv"].index("--from") + 1] for r in res["evidence"] if "--from" in r["argv"]}

    def test_contrast_alt(self):
        code = solc_code(["name()"])
        # 0x...dead controls T: the sweep calls from the other contrast address
        gr = g([node(TOKEN), node(DEAD)], [edge(DEAD, TOKEN, "pause", [])])
        self.assertEqual(self.contrast_used(run(FakeChain({TOKEN: code}), gr)), {powertest.CONTRAST_ALT})
        # the power test already used the other contrast: the sweep follows it
        out = dict(NO_OUTCOMES, edges=[edge(MINTER, TOKEN, "mint", [{"kind": "simulated-call", "from": P + MINTER,
                                                                      "contrast_from": powertest.CONTRAST_ALT}])])
        self.assertEqual(self.contrast_used(run(FakeChain({TOKEN: code}), g([node(TOKEN)]), outcomes=out)),
                         {powertest.CONTRAST_ALT})
        self.assertEqual(self.contrast_used(run(FakeChain({TOKEN: code}), g([node(TOKEN)]))), {DEAD})

    def test_classical_field_is_a_role(self):
        """A passing sender that is T's `classical` node holds a field: not credited, guard not identified."""
        item = {"kind": "simulated-call", "from": P + MINTER, "signature": "mint(address,uint256)"}
        out = dict(NO_OUTCOMES, passing={"mint(address,uint256)": [P + MINTER]},
                   edges=[edge(MINTER, TOKEN, "mint", [item], "simulated")])
        code = solc_code(["mint(address,uint256)"])
        res = run(FakeChain({TOKEN: code}), g([node(TOKEN, classical=P + MINTER)]), outcomes=out)
        self.assertFalse(res["roles_swept"])
        res = run(FakeChain({TOKEN: code}), g([node(TOKEN)]), outcomes=out)   # not classical: its own edge
        self.assertTrue(res["roles_swept"])

    def test_v4_offset_and_padding(self):
        good = bytearray.fromhex(v4_error(DEAD, MINTER_ROLE)[2:])
        self.assertEqual(sweep.revert_role(bytes(good)), (DEAD, MINTER_ROLE))
        off = bytearray(good)
        off[4:36] = (64).to_bytes(32, "big")
        self.assertIsNone(sweep.revert_role(bytes(off)))
        pad = bytearray(good)
        pad[-1] = 1
        self.assertIsNone(sweep.revert_role(bytes(pad)))


class UnsureWidensTest(unittest.TestCase):
    """S03b r6 (ruling on the S13a1 regression): a walk that ends unsure probes every PUSH1-4 constant as well
    and sets `unknown_interface`; a sure walk is unchanged. Expected lists stated literally."""
    STORE = b"\x80\x5f\x52"                                 # DUP1 PUSH0 MSTORE: msg.sig into memory, unfollowed
    MINT = sel("mint(address,uint256)")

    def mint_calls(self, chain):
        return [p[0] for m, p in chain.sent if m == "eth_call" and p[0]["data"].startswith(self.MINT)]

    def test_unsure_with_some_listed_probes_the_missed_push4(self):
        # name() by PUSH32 (listed by the walk, not a PUSH1-4 constant), then the walk ends before mint's arm
        name32 = b"\x5f\x35\x7f" + bytes.fromhex("06fdde03") + b"\0" * 28 + b"\x14\x61\x00\x10\x57"
        code = HDR + name32 + self.STORE + eqd(self.MINT) + END + TRAIL
        self.assertEqual(sweep.walk_reasons(code), (["0x06fdde03"], {"selector-unfollowed"}))
        self.assertTrue(sweep.walk_ended_unsure(code))
        self.assertEqual(sweep.selectors(code), ["0x00000004", "0x0000000f", "0x00000010", "0x00000040",
                                                 "0x00000080", "0x000000e0", "0x06fdde03", "0x40c10f19"])
        chain = open_chain(hexcode(code), ["name()"])
        res = run(chain, g([node(TOKEN)]))
        self.assertTrue(self.mint_calls(chain))              # the selector the walk missed is probed
        self.assertIn(self.MINT, res["selectors"])
        self.assertIn({"power": "mint", "code": "power-not-established"}, res["gated_powers"])
        self.assertTrue(res["unknown_interface"])              # the wide list does not remove the doubt
        self.assertFalse(res["roles_swept"])
        self.assertEqual(res["walk_reasons"], ["selector-unfollowed"])

    def test_unsure_with_none_listed(self):
        code = HDR + self.STORE + eqd(self.MINT) + END + TRAIL
        self.assertEqual(sweep.walk_reasons(code), ([], {"selector-unfollowed"}))
        self.assertEqual(sweep.selectors(code), ["0x00000004", "0x0000000f", "0x00000010", "0x00000040",
                                                 "0x00000080", "0x000000e0", "0x40c10f19"])
        chain = open_chain(hexcode(code), [])
        res = run(chain, g([node(TOKEN)]))
        self.assertTrue(self.mint_calls(chain))
        self.assertTrue(res["unknown_interface"])
        self.assertFalse(res["roles_swept"])

    def test_sure_walk_unchanged(self):
        code = HDR + eqd(sel("name()")) + eqd(sel("symbol()")) + END + b"\x63" + bytes.fromhex(self.MINT[2:]) + TRAIL
        self.assertEqual(sweep.walk_reasons(code), (["0x06fdde03", "0x95d89b41"], set()))
        self.assertFalse(sweep.walk_ended_unsure(code))
        self.assertEqual(sweep.selectors(code), ["0x06fdde03", "0x95d89b41"])   # no wide list
        chain = open_chain(hexcode(code), ["name()", "symbol()"])
        res = run(chain, g([node(TOKEN)]))
        self.assertEqual(self.mint_calls(chain), [])
        self.assertEqual(res["selectors"], ["0x06fdde03", "0x95d89b41"])
        self.assertFalse(res["unknown_interface"])
        self.assertTrue(res["roles_swept"])

    def test_every_ending_reason_widens(self):
        ranged = asm("PUSH0 CDL 0xe0 SHR DUP1 0x40c10f18 GT @r JUMPI STOP :r PUSH0 PUSH0 REVERT")
        self.assertEqual(sweep.walk_reasons(ranged)[1], {"ranged-end"})
        self.assertTrue(sweep.walk_ended_unsure(ranged))
        self.assertIn("0x40c10f18", sweep.selectors(ranged))
        with mock.patch.object(sweep, "STEP_BUDGET", 3):
            code = HDR + eqd(self.MINT) + END + TRAIL
            self.assertEqual(sweep.walk_reasons(code)[1], {"step-budget"})
            self.assertTrue(sweep.walk_ended_unsure(code))
            self.assertIn(self.MINT, sweep.selectors(code))

    def test_fallback_effects_alone_is_no_walk_end(self):
        code = asm("PUSH0 CDL 0xe0 SHR DUP1 0x06fdde03 EQ @a JUMPI 0x01 0x00 SSTORE STOP :a STOP")
        self.assertEqual(sweep.walk_reasons(code), (["0x06fdde03"], {"fallback-effects"}))
        self.assertFalse(sweep.walk_ended_unsure(code))
        self.assertEqual(sweep.selectors(code), ["0x06fdde03"])

    def test_wide_list_pads_short_pushes_and_skips_push_data(self):
        code = HDR + self.STORE + b"\x80\x62\xab\xcd\xef\x14\x61\x00\x10\x57" + b"\x80\x61\x12\x34\x14\x61\x00\x10\x57" \
            + b"\x7f" + b"\x63\xde\xad\xbe\xef" + b"\0" * 27 + END + b"\x63\x01"
        self.assertEqual(sweep.selectors(code), ["0x00000004", "0x0000000f", "0x00000010", "0x00000040",
                                                 "0x00000080", "0x000000e0", "0x00001234", "0x00abcdef"])


class OpcodeTableTest(unittest.TestCase):
    """S03b r7: CLZ (0x1e, live since Osaka/Fusaka) is walked; any opcode the table does not know, other than the
    designated INVALID 0xfe, ends the walk unsure ("unknown-opcode"). Made-up code."""
    CLZ = bytes.fromhex("60003560e01c8063111111111461001557610017565b005b341e5080633659cfe61461002a57600080fd5b"
                        "600160005500a164736f6c6343000814000a")      # CALLVALUE CLZ POP before upgradeTo's arm
    UPGRADE = "0x3659cfe6"

    def test_clz_is_walked(self):
        self.assertEqual(sweep.walk_reasons(self.CLZ), (["0x11111111", self.UPGRADE], set()))
        self.assertEqual(sweep.selectors(self.CLZ), ["0x11111111", self.UPGRADE])

    def test_unknown_opcode_is_doubt(self):
        code = self.CLZ.replace(b"\x34\x1e\x50", b"\x34\x0c\x50")   # 0x0c: undefined at Osaka
        self.assertEqual(sweep.walk_reasons(code), (["0x11111111"], {"unknown-opcode"}))
        self.assertTrue(sweep.walk_ended_unsure(code))
        self.assertIn(self.UPGRADE, sweep.selectors(code))       # widened: the missed selector is probed
        res = run(open_chain(hexcode(code), []), g([node(TOKEN)]))
        self.assertIn(self.UPGRADE, res["selectors"])
        self.assertTrue(res["unknown_interface"])
        self.assertFalse(res["roles_swept"])
        self.assertEqual(res["walk_reasons"], ["unknown-opcode"])

    def test_invalid_fe_stays_a_sure_end(self):
        code = HDR + eqd(sel("name()")) + b"\xfe" + TRAIL
        self.assertEqual(sweep.walk_reasons(code), (["0x06fdde03"], set()))

    def test_running_off_the_end_is_stop(self):
        """An implicit STOP: a plain path that runs off the code ends sure; after a range test it is a STOP there."""
        self.assertEqual(sweep.walk_reasons(HDR + eqd(sel("name()"))), (["0x06fdde03"], set()))
        ranged = bytes.fromhex("5f3560e01c806340c10f1811610013575f5ffd5b")   # ... GT @13 JUMPI REVERT :13 <end>
        self.assertEqual(sweep.walk_reasons(ranged), ([], {"ranged-end"}))

    def test_doubt_without_any_push1_to_push4(self):
        """M7: an unsure walk on code with no PUSH1-4 constant still sets unknown_interface (empty wide list)."""
        p5 = lambda v: b"\x64" + v.to_bytes(5, "big")
        code = b"\x5f\x35" + p5(0xe0) + b"\x1c\x80" + p5(0x06fdde03) + b"\x14" + p5(30) + b"\x57" \
            + UnsureWidensTest.STORE + END + b"\x5b\x00" + TRAIL
        self.assertEqual(sweep.walk_reasons(code), (["0x06fdde03"], {"selector-unfollowed"}))
        self.assertEqual(sweep._wide(code), set())
        res = run(open_chain(hexcode(code), ["name()"]), g([node(TOKEN)]))
        self.assertTrue(res["unknown_interface"])
        self.assertFalse(res["roles_swept"])

    def test_unsure_implementation_behind_proxy_is_widened(self):
        """M13: an implementation's unsure walk widens the probe list too, not only T's."""
        proxy = solc_code(["admin()"], delegatecall=True)
        impl = hexcode(HDR, UnsureWidensTest.STORE, eqd(MINT), END, TRAIL)
        chain = FakeChain({TOKEN: proxy, IMPL: impl}, {(TOKEN, DEAD, sel("admin()")): "0x" + "0" * 64})
        res = run(chain, g([node(TOKEN)]), impls=[P + IMPL])
        self.assertIn(MINT, res["selectors"])
        self.assertTrue([p for m, p in chain.sent if m == "eth_call" and p[0]["data"].startswith(MINT)])
        self.assertIn({"power": "mint", "code": "power-not-established"}, res["gated_powers"])
        self.assertTrue(res["unknown_interface"])
        self.assertFalse(res["roles_swept"])


if __name__ == "__main__":
    unittest.main()
