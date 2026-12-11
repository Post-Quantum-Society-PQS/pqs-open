# SPDX-License-Identifier: Apache-2.0
"""Failed and incomplete reads, attacked (packages X-02 and X-03; independent tester). Made-up names and addresses
only; stand-in chains and transports, no network.

The rule under test: a FAILED or INCOMPLETE read never becomes the favourable answer (fewer keys, `not-seen`,
"none found", a dropped node or chain). Over-doubt is allowed.
"""
import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "exposure-scanner"))
import discover  # noqa: E402
import graph  # noqa: E402
import rpc  # noqa: E402
import scan  # noqa: E402
from classify import keccak256, sel  # noqa: E402
from rpc import RpcError  # noqa: E402
import test_S06c as s6c  # noqa: E402
import test_S06d as s6d  # noqa: E402
import test_S06e as s6e  # noqa: E402
import test_S07a as s7  # noqa: E402
import test_X03 as x3  # noqa: E402

CALL = [("eth_call", [{"to": "0x" + "5a" * 20, "data": "0x12345678"}, "0x10"])]
HEXDATA = "0x08c379a0" + "%064x" % 32 + "%064x" % 3 + b"abc".ljust(32, b"\0").hex()


def transport(answers):
    def t(url, payload, timeout):
        return [dict(answers[url], id=p["id"], jsonrpc="2.0") for p in payload]
    return t


def one(error_obj, endpoints=("a",)):
    """A client whose every endpoint answers every request with `error_obj` (the error member)."""
    return rpc.Rpc(endpoints=list(endpoints), pause=0, transport=transport({u: {"error": error_obj} for u in endpoints}))


# ------------------------------------------------------------------------------------------------ rpc.py, X-02

REVERT = {"code": 3, "message": "execution reverted", "data": "0x"}     # the only shape that is a revert (fix round)
WORDS = ("revert", "execution reverted", "out of gas", "gas", "timeout", "timed out", "aborted", "call stack",
         "invalid opcode", "stack underflow", "evm error", "", "OUT OF GAS", "Execution Reverted")


class RevertRule(unittest.TestCase):
    """Fix round: an eth_call error is a revert (None) only with integer code 3 AND 0x-hex data (a string, or a
    dict's `data`). Every other error is no answer: RpcError after rotation. The message is never read, except for
    the exact (code, message) pairs of rpc.HALTS (ruling A, 9 Dec), which read as a revert with data 0x."""

    def assertNoAnswer(self, err, msg=None):
        with self.assertRaises(rpc.RpcError, msg=msg or err):
            one(err).send(CALL)

    def assertRevert(self, err):
        self.assertEqual(one(err).send(CALL), [None], err)

    def test_message_never_decides(self):
        """Replaces the word-list pin: no message text turns an error into a revert or keeps a revert from being one."""
        self.assertFalse(hasattr(rpc, "LIMIT_WORDS") or hasattr(rpc, "REVERT_WORDS"))
        for m in WORDS:
            self.assertRevert({"code": 3, "message": m, "data": HEXDATA})
            self.assertRevert({"code": 3, "message": m, "data": "0x"})
            self.assertNoAnswer({"code": 3, "message": m})
            self.assertNoAnswer({"code": -32000, "message": m, "data": "0x"})
            self.assertNoAnswer({"code": -32015, "message": m, "data": HEXDATA})

    def test_ruling_a_only_the_exact_pairs(self):
        """Ruling A: one seen pair per client; invalid opcode and invalid jump destination may enter, nothing else."""
        self.assertEqual(rpc.HALTS, {(-32003, "EVM error: InvalidFEOpcode"), (-32000, "invalid opcode: INVALID")})
        self.assertRevert({"code": -32003, "message": "EVM error: InvalidFEOpcode"})
        for m in WORDS + ("EVM error: InvalidFEOpcode.", "EVM error: invalidfeopcode", "EVM error: OutOfGas"):
            self.assertNoAnswer({"code": -32003, "message": m})
        self.assertNoAnswer({"code": -32000, "message": "EVM error: InvalidFEOpcode"})

    def test_code_must_be_the_integer_3(self):
        for code in ("3", 3.0, True, None, "0x3", [3], -3, 30, 3.5):
            self.assertNoAnswer({"code": code, "message": "execution reverted", "data": "0x"}, code)

    def test_data_must_be_0x_hex(self):
        for data in ("0X08c379a0", "0xzz", "08c379a0", "", None, "0x 1", " 0x", "out of gas", 0, ["0x"],
                     {"data": None}, {"data": {"data": "0x"}}, {"reason": "0x"}):
            self.assertNoAnswer({"code": 3, "message": "execution reverted", "data": data}, data)
        for data in ("0x", "0xab", "0xABCD", HEXDATA, {"data": "0xab"}):
            self.assertRevert({"code": 3, "message": "x", "data": data})

    def test_odd_length_hex_is_not_revert_data(self):
        """FINDING if this fails: rpc.py:101 accepts any 0x + hex digits, so "0x123" (not whole bytes) is taken as
        positively parsed revert data; a function then reads as absent from a malformed answer."""
        for data in ("0x1", "0x123", {"data": "0xabc"}):
            self.assertNoAnswer({"code": 3, "message": "execution reverted", "data": data}, data)

    def test_revert_data_is_returned_lower_case(self):
        self.assertEqual(one({"code": 3, "data": "0xABCD"}).revert_data(CALL[0][1][0], "0x10"), "0xabcd")
        self.assertEqual(one({"code": 3, "data": HEXDATA}).revert_data(CALL[0][1][0], "0x10"), HEXDATA)
        with self.assertRaises(rpc.RpcError):
            one({"code": 3, "message": "execution reverted"}).revert_data(CALL[0][1][0], "0x10")

    def test_error_that_is_not_an_object_is_no_answer(self):
        for e in ("out of gas", "execution reverted", 3, ["out of gas"], True):
            self.assertNoAnswer(e)

    def test_batch_with_one_limit_is_no_partial_answer(self):
        calls = [("eth_call", [{"to": "0x" + "5a" * 20, "data": "0x0000000%d" % i}, "0x10"]) for i in (1, 2)]

        def t(url, payload, timeout):
            return [dict({"result": "0x01"} if p["params"][0]["data"].endswith("1")
                         else {"error": {"code": 3, "message": "out of gas"}}, id=p["id"]) for p in payload]
        with self.assertRaises(rpc.RpcError):
            rpc.Rpc(endpoints=["a"], pause=0, transport=t).send(calls)

    def test_revert_and_limit_on_two_endpoints_both_orders(self):
        limit = {"error": {"code": 3, "message": "out of gas"}}
        for first, second in (({"error": REVERT}, limit), (limit, {"error": REVERT})):
            r = rpc.Rpc(endpoints=["a", "b"], pause=0, transport=transport({"a": first, "b": second}))
            self.assertEqual(r.send(CALL), [None])                # one node's parsed revert is an answer
        r = rpc.Rpc(endpoints=["a", "b"], pause=0, transport=transport({"a": limit, "b": limit}))
        with self.assertRaises(rpc.RpcError):
            r.send(CALL)

    def test_numeric_codes_without_data(self):
        for e in ({"code": 3, "message": ""}, {"code": 3}, {"code": -32000, "message": ""}, {"code": -32603},
                  {"code": None, "message": None}, {"code": -32015, "message": "VM execution error.", "data": "Reverted 0x"}):
            self.assertNoAnswer(e)

    def test_revert_shape_on_a_non_call_read_is_no_answer(self):
        for m in ("eth_getCode", "eth_getTransactionCount", "eth_getStorageAt"):
            with self.assertRaises(rpc.RpcError):
                one(REVERT).send([(m, ["0x" + "5a" * 20, "0x10"])])

    def test_unusable_quantities_and_blocks_are_no_answer(self):
        cases = [("eth_chainId", [], v) for v in (None, "0x", "", "1", "0xzz", 1)] + \
                [("eth_blockNumber", [], v) for v in (None, "0x", "")] + \
                [("eth_getTransactionCount", ["0x" + "5a" * 20, "0x10"], v) for v in (None, "0x", "", 4)] + \
                [("eth_getBlockByNumber", ["0x10", False], None)] + \
                [("eth_call", CALL[0][1], v) for v in (None, "0x1", "0x123", "", 1)]   # X-NULL F1: whole bytes only
        for m, params, v in cases:
            r = rpc.Rpc(endpoints=["a"], pause=0, transport=transport({"a": {"result": v}}))
            with self.assertRaises(rpc.RpcError, msg=(m, v)):
                r.send([(m, params)])
            good = "0x01" if m == "eth_call" else "0x1"          # a whole-byte call answer; a quantity
            r = rpc.Rpc(endpoints=["a", "b"], pause=0, transport=transport({"a": {"result": v}, "b": {"result": good}}))
            if m != "eth_getBlockByNumber":
                self.assertEqual(r.send([(m, params)]), [good], (m, v))   # rotation reaches the good node


class Via:
    """A stand-in chain read through a real rpc.Rpc: `fake.send` answers; any eth_call whose (to, selector) is in
    `limited` gets a node-limit error (code 3, no data) instead; a null eth_call is sent as a parsed revert."""

    def __init__(self, fake, limited=(), message="execution aborted (timeout = 5s)"):
        def t(url, payload, timeout):
            out = []
            for p in payload:
                m, params = p["method"], p["params"]
                if m == "eth_call" and (params[0]["to"], params[0]["data"][:10]) in limited:
                    out.append({"id": p["id"], "error": {"code": 3, "message": message}})
                    continue
                r = fake.send([(m, params)])[0]
                out.append({"id": p["id"], "error": dict(REVERT)}
                           if r is None and m == "eth_call" else {"id": p["id"], "result": r})
            return out
        self.rpc = rpc.Rpc(endpoints=["https://made-up.test"], pause=0, transport=t)

    def send(self, items):
        return self.rpc.send(items)


class LimitThroughThePacks(unittest.TestCase):
    """Before X-02 each of these limit errors read as a revert: dailyLimit 0 (k-of-n stands), nonce not answered."""

    def legacy(self):
        return {(s7.SAFE, sel("required()")): s7.enc_uint(2),
                (s7.SAFE, sel("getOwners()")): s7.enc_addrs([s7.O1, s7.O2, s7.O3]),
                (s7.SAFE, sel("transactionCount()")): s7.enc_uint(0),
                (s7.SAFE, sel("dailyLimit()")): s7.enc_uint(10 ** 18)}

    def test_legacy_daily_limit_hits_a_limit(self):
        ok = s7.the_safe(s7.PATTERNS[15](s7.ctx(Via(s7.FakeChain(self.legacy())))))
        self.assertIn({"code": "rule-not-established"}, ok["reasons"])
        self.assertIs(ok["members_complete"], False)              # legacy: no code identity check, never complete
        with self.assertRaises(RpcError):
            s7.PATTERNS[15](s7.ctx(Via(s7.FakeChain(self.legacy()), {(s7.SAFE, sel("dailyLimit()"))})))

    def test_safe_threshold_hits_a_limit(self):
        with self.assertRaises(RpcError):
            s7.PATTERNS[10](s7.ctx(Via(s7.chain_for(), {(s7.SAFE, sel("getThreshold()"))})))

    def test_council_member_hits_a_limit(self):
        t = s6d.PackD("test_p24_quorum_rule")
        an = t._council_answers({"EIP1271_THRESHOLD()": 2})
        c = s6d.ctx(Via(s6d.FakeChain(an), {(s6d.COUNCIL, sel("members(uint256)"))}), s6d.COUNCIL, [s6d.node(s6d.COUNCIL)])
        with self.assertRaises(RpcError):                         # never "reverts past the end", so never complete
            s6d.PATTERNS[24](c)


# ------------------------------------------------------------------------------------------------ member lists

class CouncilNeedsACompleteList(unittest.TestCase):
    """pack_d.pattern_24 with a SOURCE_RULES entry: `members_complete` only when the list was read to its end."""
    CODE = "0x6005600555"

    def setUp(self):
        self.t = s6d.PackD("test_p24_quorum_rule")
        h = "0x" + keccak256(bytes.fromhex(self.CODE[2:])).hex()
        s6d.pack_d.SOURCE_RULES[h] = {"threshold": 2, "url": "https://example.org/made-up/Council.sol"}
        self.addCleanup(s6d.pack_d.SOURCE_RULES.pop, h)

    def run24(self, an, members=(s6d.M1, s6d.M2, s6d.M3)):
        return self.t._run24(an, members, code=self.CODE)[2]

    def test_complete_list_with_identity(self):                 # the control: the survivor must not hide here
        q = self.run24(self.t._council_answers({}))
        self.assertEqual((q["members_complete"], q["rule_basis"], q["status"]), (True, "source", "resolved"))

    def test_malformed_member_with_identity(self):
        """Kills the survivor `complete and src is not None` -> `src is not None`."""
        an = self.t._council_answers({})
        an[(s6d.COUNCIL, None, s6d.data("members(uint256)", 2))] = "0x" + "01" * 32
        q = self.run24(an)
        self.assertEqual((q["members"], q["members_complete"]), ([s6d.P + s6d.M1, s6d.P + s6d.M2], False))

    def test_zero_member_with_identity(self):
        an = self.t._council_answers({}, (s6d.M1, "0x" + "0" * 40, s6d.M3))
        self.assertIs(self.run24(an)["members_complete"], False)

    def test_list_that_pages_past_the_bound(self):
        ms = ["0x%040x" % (0x11000 + i) for i in range(s6d.pack_d.MAX_MEMBERS + 3)]
        q = self.run24(self.t._council_answers({}, ms), ms)
        self.assertEqual((len(q["members"]), q["members_complete"]), (s6d.pack_d.MAX_MEMBERS, False))

    def test_zero_members(self):
        q = self.run24(self.t._council_answers({"EIP1271_THRESHOLD()": 2}, ()), ())
        self.assertEqual((q["members"], q["members_complete"]), ([], True))
        self.assertNotEqual(q["status"], "resolved")             # threshold 2 over an empty list: a bad read

    def test_duplicates_leave_fewer_keys_than_the_rule(self):
        q = self.run24(self.t._council_answers({}, (s6d.M1, s6d.M1)), (s6d.M1,))
        self.assertEqual(q["members"], [s6d.P + s6d.M1])
        self.assertNotEqual(q["status"], "resolved")

    def test_member_read_fails(self):
        an = self.t._council_answers({})
        an[(s6d.COUNCIL, None, s6d.data("members(uint256)", 1))] = RpcError("made-up outage")
        with self.assertRaises(RpcError):
            self.run24(an)


class RegistryListNeverComplete(unittest.TestCase):
    """pack_c pattern 31: member count, then getMemberAt(i)."""

    def q(self, chain):
        em = s6c.pack_c.PATTERNS[31](s6c.ctx_for(s6c.REG, chain, s6c.p31_graph()))
        return next(n for n in em["nodes"] if n["id"] == s6c.P + s6c.ODAO)

    def test_fewer_than_declared(self):
        n = self.q(s6c.p31_chain(count=3, members=(s6c.M1, s6c.M2)))
        self.assertEqual((n["members_complete"], n["status"]), (False, "not-resolved"))

    def test_count_read_fails_or_reverts(self):
        c = s6c.p31_chain()
        del c.answers[(s6c.ODAO, None, s6c.data("getMemberCount()"))]
        n = self.q(c)
        self.assertEqual((n["members_complete"], n["status"]), (False, "not-resolved"))
        c.answers[(s6c.ODAO, None, s6c.data("getMemberCount()"))] = RpcError("made-up outage")
        with self.assertRaises(RpcError):
            self.q(c)

    def test_zero_members(self):
        n = self.q(s6c.p31_chain(count=0, members=()))
        self.assertEqual((n["members"], n["members_complete"], n["status"]), ([], False, "not-resolved"))

    def test_duplicates(self):
        n = self.q(s6c.p31_chain(count=3, members=(s6c.M1, s6c.M1, s6c.M2)))
        self.assertEqual((n["members_complete"], n["status"]), (False, "not-resolved"))

    def test_count_past_the_bound(self):
        ms = tuple("0x%040x" % (0x12000 + i) for i in range(s6c.pack_c.MAX_MEMBERS + 1))
        n = self.q(s6c.p31_chain(count=len(ms), members=ms))
        self.assertIs(n["members_complete"], False)


class SafeAndWalletLists(unittest.TestCase):
    def test_safe_duplicate_zero_or_empty_owners(self):
        for owners in ((s7.O1, s7.O1), (s7.O1, "0x" + "0" * 40), ()):
            n = s7.the_safe(s7.PATTERNS[10](s7.ctx(s7.chain_for(owners=owners, threshold=1))))
            self.assertNotEqual(n["status"], "resolved", owners)
            self.assertFalse(n.get("members_complete"), owners)

    def test_safe_never_complete_and_gated(self):
        for v in ("1.0.0", "1.3.0", "1.5.0"):
            n = s7.the_safe(s7.PATTERNS[10](s7.ctx(s7.chain_for(version=v))))
            self.assertEqual((n["members_complete"], n["gated_powers"]),
                             (False, [{"power": "acts-as", "code": "members-not-enumerable"}]), v)

    def test_bitgo_duplicate_signer_with_identity(self):
        t = s6e.PackE("test_p16_no_source_match")
        with s6e.with_rule(s6e.CODE_HASH, {"threshold": 2, "url": s6e.URL}):
            m = s6e.PATTERNS[16](t.wallet(signers=(t.S1, t.S1, t.S2)))["nodes"][0]
            self.assertEqual(len(m["members"]), 2)
            with self.assertRaises(RpcError):
                c = t.wallet()
                c["chain"].answers[(t.WALLET, None, s6e.data("signers(uint256)", 1))] = RpcError("made-up outage")
                s6e.PATTERNS[16](c)

    def test_bitgo_without_identity_never_complete(self):
        t = s6e.PackE("test_p16_no_source_match")
        for signers in ((t.S1, t.S2, t.S3), (t.S1, t.S1, t.S2), (t.S1, "0x" + "0" * 40, t.S2)):
            m = s6e.PATTERNS[16](t.wallet(signers=signers))["nodes"][0]
            self.assertEqual((m["members_complete"], m["status"]), (False, "not-resolved"), signers)

    def test_bitgo_threshold_above_distinct_signers(self):
        t = s6e.PackE("test_p16_no_source_match")
        with s6e.with_rule(s6e.CODE_HASH, {"threshold": 3, "url": s6e.URL}):
            m = s6e.PATTERNS[16](t.wallet(signers=(t.S1, t.S1, t.S2)))["nodes"][0]
        self.assertNotEqual(m["status"], "resolved")


# ------------------------------------------------------------------------------------------------ X-03

class ExecutedCount(unittest.TestCase):
    M1, M2 = x3.P + "0x" + "b1" * 20, x3.P + "0x" + "b2" * 20

    def node(self, ann):
        r = discover._Run(discover._Once(x3.Chain(), x3.BLOCK), x3.BLOCK, x3.BLOCK_HASH, graph.load_spec(),
                          [], [], {}, None, 8)
        r.annotations = dict(ann)
        n = r.account_node(x3.P + x3.K1, list(ann))
        return n["class"], r.reasons.get(x3.P + x3.K1, [])

    def test_one_unread_one_zero(self):
        self.assertEqual(self.node({self.M1: {"executed": None}, self.M2: {"executed": 0}}),
                         ("not-seen", [{"code": "read-failed"}]))

    def test_one_unread_one_counted(self):
        cls, why = self.node({self.M1: {"executed": None}, self.M2: {"executed": 3}})
        self.assertEqual(cls, "probably-visible")                 # the count that was read already shows the key

    def test_all_read_zero(self):
        self.assertEqual(self.node({self.M1: {"executed": 0}}), ("not-seen", []))

    def test_count_too_large_is_unread(self):
        big = "0x" + "%064x" % (2 ** 53)
        with mock.patch.dict(x3.CALLS, {sel("nonce()"): big}):
            _, _, g = x3.run()
        k1 = next(n for n in g["nodes"] if n["id"] == x3.P + x3.K1)
        self.assertIn({"code": "read-failed"}, k1["reasons"])

    def test_count_malformed_is_unread(self):
        for bad in ("0x" + "00" * 31, "0x" + "00" * 33, "0x" + "%064x" % 1 + "00"):
            with mock.patch.dict(x3.CALLS, {sel("nonce()"): bad}):
                _, _, g = x3.run()
            k1 = next(n for n in g["nodes"] if n["id"] == x3.P + x3.K1)
            self.assertIn({"code": "read-failed"}, k1["reasons"], bad)

    def test_nonce_hits_a_limit_through_rpc(self):
        acc, res, _ = run_via(limited={(x3.SAFE, sel("nonce()"))})
        base_acc, base_res, _ = run_via()
        assert_not_more_favourable(self, (base_acc, base_res), (acc, res), "nonce limit")


# ------------------------------------------------------------------------------------------------ general property

class ViaChain(x3.Chain):
    """test_X03's made-up chain, but each read passes through a real rpc.Rpc; `mode` (key, how) answers that one
    read with: "none" (null result), "empty" ("0x"), "limit" (eth_call: a code-3 node-limit error)."""

    def __init__(self, *a, mode=None, limited=(), **k):
        super().__init__(*a, **k)
        self.mode, self.limited = mode, set(limited)

    def send(self, items):
        def t(url, payload, timeout):
            out = []
            for p in payload:
                m, params = p["method"], list(p["params"])
                bare = params[:-1] if m in ("eth_call", "eth_getCode", "eth_getTransactionCount",
                                            "eth_getStorageAt") and params else params
                key = (self.chain_id, json.dumps([m, bare], sort_keys=True))
                self.seen.add(key)
                how = self.mode[1] if self.mode and self.mode[0] == key else None
                if m == "eth_call" and (how == "limit" or (params[0]["to"], params[0]["data"][:10]) in self.limited):
                    out.append({"id": p["id"], "error": {"code": 3, "message": "out of gas"}})
                elif how in ("none", "empty"):
                    out.append({"id": p["id"], "result": None if how == "none" else "0x"})
                else:
                    try:
                        r = x3.Chain.send(self, [(m, p["params"])])[0]
                    except RpcError:
                        out.append({"id": p["id"], "error": {"code": -32000, "message": "made-up outage"}})
                        continue
                    out.append({"id": p["id"], "error": dict(REVERT)}
                               if r is None and m == "eth_call" else {"id": p["id"], "result": r})
            return out
        return rpc.Rpc(endpoints=["https://made-up.test"], pause=0, transport=t).send(items)


EV = {x3.K1: "0x1"}


def run_via(mode=None, limited=(), seen=None, ev_nonces=EV):
    main = ViaChain(nonces={x3.K2: "0x4"}, mode=mode, limited=limited, seen=seen)
    ev = ViaChain(chain_id=10, latest=True, nonces=ev_nonces, mode=mode, limited=limited, seen=seen)
    out = discover.discover_rows(main, x3.ROWS, block=x3.BLOCK, block_hash=x3.BLOCK_HASH, others={"eip155:10": ev})
    g = out["rows"]["r1"]["graph"]
    accts = {n["id"]: x3.account_favour(n) for n in g["nodes"] if n["kind"] == "account"}
    res = x3.routes.results(g, x3.P + x3.SAFE, count_default=False)["powers"]
    return accts, {p: x3.result_favour(r) for p, r in res.items()}, g


def assert_not_more_favourable(t, base, got, what):
    for nid, f in got[0].items():
        t.assertLessEqual(f, base[0].get(nid, f), (what, nid))
    for nid in base[0]:
        if nid not in got[0]:                                    # a dropped account must leave doubt on the route
            t.assertTrue(all(got[1][p][0][0] == 0 for p in got[1]), (what, "dropped", nid))
    t.assertEqual(set(got[1]), set(base[1]), what)
    for p, f in got[1].items():
        t.assertFalse(x3.more_favourable(f, base[1][p]), (what, p, f, base[1][p]))


class EveryReadFailingEveryWay(unittest.TestCase):
    """Each distinct read, in turn: null, "0x", or (eth_call) a node-limit error, through a real rpc.Rpc. A run
    that raises writes no row (scan.py: "discovery failed, no row written"), which says nothing favourable."""

    def test_each_read_each_way(self):
        """Twice: K1's key shown by the evidence chain, and (as test_X03's baseline) only by the Safe's count."""
        for ev in (EV, {}):
            with self.subTest(evidence_nonces=ev):
                self.each(ev)

    def each(self, ev):
        seen = set()
        base = run_via(seen=seen, ev_nonces=ev)
        self.assertGreater(len(seen), 10)
        checked = 0
        for key in sorted(seen):
            for how in ("none", "empty", "limit"):
                if how == "limit" and '"eth_call"' not in key[1]:
                    continue
                if how == "empty" and key[0] == 1 and '"eth_getCode"' in key[1]:
                    continue    # "0x" code at the pinned block is the true answer for an account: not a failed read
                try:
                    got = run_via(mode=(key, how), ev_nonces=ev)
                except Exception:                                   # no row: nothing favourable said
                    continue
                checked += 1
                assert_not_more_favourable(self, base, got, (key, how))
        self.assertGreater(checked, 10)


# ------------------------------------------------------------------------------------------------ reverts and absence

PLAIN = "0x" + "c7" * 20          # a made-up contract with code, whose every eth_call reverts (code 3, 0x data)


class AllReverting:
    """A made-up chain read through a real rpc.Rpc. `limit`: one eth_call key answered with a limit error instead
    of a revert; `slot`: one storage key answered with a non-zero word; `seen` collects every read key."""

    def __init__(self, limit=None, slot=None, seen=None):
        self.chain_id, self.latest, self.limit, self.slot = 1, False, limit, slot
        self.seen = seen if seen is not None else set()

    def pin_block(self):
        return x3.BLOCK, x3.TS

    def batch(self, calls):
        return self.send([(m, list(p) + [hex(x3.BLOCK)]) for m, p in calls])

    def revert_data(self, call, tag):
        return self.rpc().revert_data(call, tag)

    def send(self, items):
        return self.rpc().send(items)

    def rpc(self):
        def t(url, payload, timeout):
            out = []
            for p in payload:
                m, pr = p["method"], p["params"]
                bare = pr[:-1] if m in ("eth_call", "eth_getCode", "eth_getStorageAt", "eth_getTransactionCount") else pr
                key = json.dumps([m, bare], sort_keys=True)
                self.seen.add(key)
                if m == "eth_chainId":
                    r = {"result": "0x1"}
                elif m == "eth_getBlockByNumber":
                    r = {"result": {"hash": x3.BLOCK_HASH, "number": hex(x3.BLOCK), "timestamp": hex(x3.TS)}}
                elif m == "eth_getCode":
                    r = {"result": "0x6080604052" if pr[0].lower() == PLAIN else "0x"}
                elif m == "eth_getTransactionCount":
                    r = {"result": "0x0"}
                elif m == "eth_getStorageAt":
                    r = {"result": "0x" + ("%064x" % 0xabc if key == self.slot else "0" * 64)}
                elif m == "eth_call":
                    r = {"error": {"code": 3, "message": "out of gas"} if key == self.limit else dict(REVERT)}
                else:
                    raise AssertionError(m)
                out.append(dict(r, id=p["id"]))
            return out
        return rpc.Rpc(endpoints=["https://made-up.test"], pause=0, transport=t)


class RevertNeverAloneAbsent(unittest.TestCase):
    """A parsed revert says "no such function". Reverts alone (all getters reverting, every slot zero) must not give
    `none-found`; nor may one limit error among them, nor one non-zero slot."""

    def results(self, chain):
        out = discover.discover_rows(chain, [{"row_id": "r1", "target": x3.P + PLAIN}], block=x3.BLOCK,
                                     block_hash=x3.BLOCK_HASH, others={})
        g = out["rows"]["r1"]["graph"]
        return {p: r["status"] for p, r in x3.routes.results(g, x3.P + PLAIN, count_default=False)["powers"].items()}

    def test_no_variant_says_none_found(self):
        seen = set()
        base = self.results(AllReverting(seen=seen))
        self.assertNotIn("none-found", base.values())
        calls = [k for k in sorted(seen) if k.startswith('["eth_call"')]
        slots = [k for k in sorted(seen) if k.startswith('["eth_getStorageAt"')]
        self.assertGreater(len(calls), 5)
        for k in calls + slots:
            try:
                got = self.results(AllReverting(limit=k) if k in calls else AllReverting(slot=k))
            except RpcError:
                continue                                          # no row: nothing favourable said
            self.assertNotIn("none-found", got.values(), k)


# ------------------------------------------------------------------------------------------------ old fixture set

PASS1 = os.path.join(os.path.dirname(HERE), "index", "internal", "fixtures", "26570444", "pass1")


class OldFixtureReverts(unittest.TestCase):
    """pass1/calls.jsonl was recorded under the word-list rule, without error codes: no `revert` line can be trusted."""

    @unittest.skipUnless(os.path.isdir(PASS1), "needs a recorded fixture that is not in this release")
    def test_every_revert_line_is_no_answer(self):
        with open(os.path.join(PASS1, "calls.jsonl"), encoding="utf-8") as f:
            raw = [json.loads(t) for t in f if t.strip()]
        reverts = [x for x in raw if x["outcome"] == "revert"]
        self.assertEqual(len(reverts), 7400)
        self.assertFalse(any("code" in json.dumps(x.get("result")) for x in reverts))
        self.assertFalse(scan.stamped(PASS1))
        table, _ = scan.load_fixtures([PASS1])
        self.assertNotIn("revert", {x["outcome"] for x in table.values()})
        tape = scan.Tape("eip155:1", 26570444, None, table)
        for x in reverts[:200] + reverts[-200:]:
            with self.assertRaises(RpcError, msg=x["params"]):
                tape.send([(x["method"], list(x["params"]) + [hex(x["block"])])])


# ------------------------------------------------------------------------------------------------ _NoEndpoint

class NoEndpoint(unittest.TestCase):
    def test_every_read_method_raises(self):
        stub = scan._NoEndpoint("eip155:10: none (made up)")
        for m in sorted(rpc.ALLOWED):
            with self.assertRaises(RpcError, msg=m):
                stub.send([(m, [])])
            with self.assertRaises(RpcError, msg=m):
                stub.batch([(m, [])])
        with self.assertRaises(RpcError):
            stub.send([])
        self.assertIs(stub.latest, True)                            # never asked for pin_block()

    def test_named_with_doubt_through_the_tape(self):
        """As scan.py wraps it (Tape, latest): every account is read-failed and the log names the chain."""
        stub = scan._NoEndpoint("eip155:10: no endpoint answered with its chain id")
        tape = scan.Tape("eip155:10", "latest", stub, {}, latest=True)
        tape.not_before = 1765000000      # F2b review F7: scan.py passes the main block's time; without it, doubt
        main = x3.Chain(nonces={x3.K2: "0x4"})   # before any read and nothing recorded
        out = discover.discover_rows(main, x3.ROWS, block=x3.BLOCK, block_hash=x3.BLOCK_HASH, others={"eip155:10": tape})
        g = out["rows"]["r1"]["graph"]
        accts = [n for n in g["nodes"] if n["kind"] == "account"]
        self.assertEqual(len(accts), 2)
        for n in accts:
            self.assertEqual(n["status"], "not-resolved", n["id"])
            self.assertIn({"code": "read-failed"}, n["reasons"])
        text = json.dumps(out["log"]) + json.dumps(out["rows"]["r1"].get("log", []))
        self.assertIn("eip155:10", text)
        self.assertTrue(any(v["outcome"] == "error" for v in tape.recorded.values()))

    def test_others_live_keeps_every_chain(self):
        def serves(url, cid):
            return cid == 10                                       # only one evidence chain served
        with mock.patch.object(scan, "serves", serves):
            others = scan._others_live(1, lambda m: None)
        self.assertEqual(set(others), set(scan._other_chains(1)))
        self.assertIsInstance(others["eip155:10"], rpc.Rpc)
        for ref, (latest, _) in scan._other_chains(1).items():
            if latest and ref != "eip155:10":
                self.assertIsInstance(others[ref], scan._NoEndpoint, ref)
                self.assertIn(ref, others[ref].why)


if __name__ == "__main__":
    unittest.main()
