# SPDX-License-Identifier: Apache-2.0
"""Member lists that are never complete, and what counts as an eth_call revert (package X-02). Made-up addresses
only; fake chains, no network.

1. A member list is complete only where spec/control/node-reads.json says so: a Safe never (A1: members_complete
   false and the one gated entry {acts-as, members-not-enumerable}); a member registry never (A3); a legacy, BitGo
   or council list only when the code's identity passed (A6, A8), which the scanner has only through a SOURCE_RULES
   entry for the code hash (pack_d, pack_e) and not at all for the legacy wallet.
2. rpc.py: an eth_call error is a revert only with code 3 and 0x-hex revert data; any other (a gas, time or memory
   limit included) is no answer, never a revert.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "exposure-scanner"))
import graph  # noqa: E402
import routes  # noqa: E402
import rpc  # noqa: E402
import test_S06c as s6c  # noqa: E402
import test_S06d as s6d  # noqa: E402
import test_S06e as s6e  # noqa: E402
import test_S07a as s7  # noqa: E402

GATED = [{"power": "acts-as", "code": "members-not-enumerable"}]
CALL = [("eth_call", [{"to": "0x" + "5a" * 20, "data": "0x12345678"}, "0x10"])]


def transport(answers):
    def t(url, payload, timeout):
        return [dict(answers[url], id=p["id"], jsonrpc="2.0") for p in payload]
    return t


def err(message, code=-32000):
    return {"error": {"code": code, "message": message}}


class SafeOwnersNeverComplete(s7.Base):
    """A1 (node-reads.json, multisig/safe members_complete and gated_powers; CS 2.2, 4.3)."""

    def node(self, c):
        res = s7.run(s7.ctx(c))
        return res, s7.the_safe(res[10])

    def test_real_version_answer_is_not_complete(self):
        res, n = self.node(s7.chain_for())
        self.assertIs(n["members_complete"], False)
        self.assertEqual(n["gated_powers"], GATED)
        doc = self.check_valid(res)
        r = routes.result(doc, s7.P + s7.SAFE, "move-funds", count_default=False)
        self.assertNotEqual(r["display"], "2 keys")
        self.assertIn("members-not-enumerable", repr(r))

    def test_look_alike_is_not_complete(self):
        res, n = self.node(s7.chain_for(version="9.9.9"))
        self.assertEqual((n["members_complete"], n["gated_powers"]), (False, GATED))

    def test_member_safe_is_not_complete(self):
        c = s7.chain_for(owners=(s7.INNER, s7.O3), threshold=1)
        c.calls.update(s7.safe_calls(s7.INNER, [s7.O1, s7.O2], 2, "1.3.0"))
        inner = s7.the_safe(s7.PATTERNS[14](s7.ctx(c)), s7.P + s7.INNER)
        self.assertEqual((inner["members_complete"], inner["gated_powers"]), (False, GATED))

    def test_legacy_without_identity_is_not_complete(self):
        calls = {(s7.SAFE, s7.sel("required()")): s7.enc_uint(2),
                 (s7.SAFE, s7.sel("getOwners()")): s7.enc_addrs([s7.O1, s7.O2, s7.O3])}
        n = s7.the_safe(s7.PATTERNS[15](s7.ctx(s7.FakeChain(calls))))
        self.assertIs(n["members_complete"], False)
        self.assertEqual(n["gated_powers"], [])        # A1's entry is the Safe's module way; a legacy wallet has none


class OtherListsNeedIdentity(unittest.TestCase):
    def test_member_registry_never_complete(self):          # A3
        em = s6c.pack_c.PATTERNS[31](s6c.ctx_for(s6c.REG, s6c.p31_chain(), s6c.p31_graph()))
        q = next(n for n in em["nodes"] if n["id"] == s6c.P + s6c.ODAO)
        self.assertEqual((q["members"], q["members_complete"]), ([s6c.P + m for m in (s6c.M1, s6c.M2, s6c.M3)], False))

    def test_council_needs_identity(self):                  # A8, A6
        t = s6d.PackD("test_p24_quorum_rule")
        _, _, q, _ = t._run24(t._council_answers({"EIP1271_THRESHOLD()": 2}))
        self.assertEqual((q["rule_basis"], q["members_complete"]), ("read", False))
        code = "0x6003600355"
        h = "0x" + s6d.keccak256(bytes.fromhex(code[2:])).hex()
        s6d.pack_d.SOURCE_RULES[h] = {"threshold": 2, "url": "https://example.org/made-up/Board.sol"}
        try:
            _, _, q, _ = t._run24(t._council_answers({"EIP1271_THRESHOLD()": 2}), code=code)
        finally:
            s6d.pack_d.SOURCE_RULES.pop(h)
        self.assertEqual((q["rule_basis"], q["members_complete"]), ("source", True))

    def test_bitgo_needs_identity(self):                    # A6
        t = s6e.PackE("test_p16_no_source_match")
        self.assertIs(s6e.PATTERNS[16](t.wallet())["nodes"][0]["members_complete"], False)
        with s6e.with_rule(s6e.CODE_HASH, {"threshold": 2, "url": s6e.URL}):
            self.assertIs(s6e.PATTERNS[16](t.wallet())["nodes"][0]["members_complete"], True)


class ResourceLimitIsNoAnswer(unittest.TestCase):
    """Fix round: a revert only when the error parses as one, code 3 and 0x-hex data; else no answer."""

    def send(self, e):
        return rpc.Rpc(endpoints=["a"], pause=0, transport=transport({"a": {"error": e}})).send(CALL)

    def test_revert_needs_code_3_and_hex_data(self):
        for e in ({"code": 3, "message": "execution reverted", "data": "0x"},
                  {"code": 3, "message": "", "data": "0x08C379A0"},
                  {"code": 3, "message": "EVM error: MemoryLimitOOG", "data": "0x08c379a0"},   # the message is not read
                  {"code": 3, "data": {"data": "0xab"}}):
            self.assertEqual(self.send(e), [None], e)
        for e in ({"code": 3, "message": "execution reverted"}, {"code": 3, "data": "out of gas"},
                  {"code": 3, "data": "0xzz"}, {"code": 3, "data": {"reason": "0x"}}, {"code": "3", "data": "0x"},
                  {"code": 3.0, "data": "0x"}, {"code": True, "data": "0x"},
                  {"code": -32000, "message": "execution reverted", "data": "0x"}):
            with self.assertRaises(rpc.RpcError, msg=e):
                self.send(e)

    MESSAGES = ("out of gas", "evm error: OutOfGas", "gas required exceeds allowance (50000000)",
                "INSUFFICIENT_GAS", "execution aborted (timeout = 5s)", "Maximum call stack size exceeded",
                "EVM error: MemoryLimitOOG", "EVM error: CallTooDeep max depth", "max call depth exceeded",
                "context deadline exceeded", "request exceeds defined limit", "stack limit reached 1024 (1023)",
                "execution reverted: GasPriceTooHigh", "invalid opcode: INVALID (0xfe)", "something odd")

    def test_any_message_without_revert_data_is_no_answer(self):
        for m in self.MESSAGES:
            for code in (-32000, 3):
                with self.assertRaises(rpc.RpcError, msg=(m, code)):
                    self.send({"code": code, "message": m})

    def test_ruling_a_halt_table_only(self):
        """Ruling A (9 Dec): the message is read for the HALTS table only. The exact seen pair is a revert with data
        0x (counted); its near misses, other codes, out of gas and stack errors stay no answer."""
        self.assertEqual(rpc.HALTS, {(-32003, "EVM error: InvalidFEOpcode"), (-32000, "invalid opcode: INVALID")})
        before = rpc.halts_read
        self.assertEqual(self.send({"code": -32003, "message": "EVM error: InvalidFEOpcode"}), [None])
        self.assertEqual(rpc.halts_read, before + 1)
        r = rpc.Rpc(endpoints=["a"], pause=0, transport=transport(
            {"a": {"error": {"code": -32003, "message": "EVM error: InvalidFEOpcode"}}}))
        self.assertEqual(r.revert_data({"to": "0x" + "5a" * 20, "data": "0x12345678"}, "0x10"), "0x")
        self.assertEqual(rpc.halts_read, before + 2)
        for e in ({"code": -32000, "message": "EVM error: InvalidFEOpcode"}, {"code": 3, "message": "EVM error: InvalidFEOpcode"},
                  {"code": -32003, "message": "evm error: InvalidFEOpcode"}, {"code": -32003, "message": "EVM error: InvalidFEOpcode "},
                  {"code": -32003, "message": "EVM error: OutOfGas"}, {"code": -32003, "message": "EVM error: StackOverflow"},
                  {"code": -32003, "message": "EVM error: InvalidJump"}, {"code": "-32003", "message": "EVM error: InvalidFEOpcode"}):
            with self.assertRaises(rpc.RpcError, msg=e):
                self.send(e)
        self.assertEqual(rpc.halts_read, before + 2)

    def test_ruling_a_second_client(self):
        """Ruling A, second pair: another node client's exact text for the same halt. Alone and as a batch item it is
        a revert with data 0x (counted), at the first host asked; no limit or unserved rule reads it; its near misses
        stay no answer."""
        halt, before = {"code": -32000, "message": "invalid opcode: INVALID"}, rpc.halts_read
        self.assertIsNone(rpc._rate_limited(halt) or rpc._unserved(halt))
        self.assertEqual(self.send(halt), [None])
        asked = []

        def t(url, payload, timeout):
            asked.append(url)
            return [dict({"error": halt} if p["method"] == "eth_call" else {"result": "0x1"}, id=p["id"], jsonrpc="2.0")
                    for p in payload]
        r = rpc.Rpc(endpoints=["a", "b"], pause=0, transport=t)
        self.assertEqual(r.send([("eth_getBalance", ["0x" + "5a" * 20, "0x10"])] + CALL + CALL), ["0x1", None, None])
        self.assertEqual(asked, ["a"])
        self.assertEqual(r.revert_data(CALL[0][1][0], "0x10"), "0x")
        self.assertEqual(rpc.halts_read, before + 4)
        for e in ({"code": -32000, "message": "invalid opcode: INVALID "}, {"code": -32000, "message": "Invalid opcode: INVALID"},
                  {"code": -32000, "message": "invalid opcode: invalid"}, {"code": -32003, "message": "invalid opcode: INVALID"},
                  {"code": 3, "message": "invalid opcode: INVALID"}, {"code": "-32000", "message": "invalid opcode: INVALID"},
                  {"code": -32000, "message": "invalid opcode: INVALID (0xfe)"},
                  {"code": -32000, "message": "invalid opcode: opcode 0xfe not defined"},
                  {"code": -32000, "message": "invalid jump destination"}, {"code": -32000, "message": "out of gas"},
                  {"code": -32000, "message": "stack underflow (0 <=> 1)"}, {"code": -32000, "message": "stack limit reached 1024 (1023)"}):
            with self.assertRaises(rpc.RpcError, msg=e):
                self.send(e)
        self.assertEqual(rpc.halts_read, before + 4)

    def test_stack_limit_with_code_3_is_no_answer(self):          # tester: "stack" must never read as a revert
        with self.assertRaises(rpc.RpcError):
            self.send({"code": 3, "message": "stack limit reached"})

    def test_one_limit_item_fails_the_whole_batch(self):              # review 8: the batch-wide failure
        def t(url, payload, timeout):
            return [dict(err("out of gas") if p["params"][0]["data"] == "0xdead0000" else {"result": "0x01"},
                         id=p["id"], jsonrpc="2.0") for p in payload]
        r = rpc.Rpc(endpoints=["a"], pause=0, transport=t)
        calls = [("eth_call", [{"to": "0x" + "5a" * 20, "data": d}, "0x10"]) for d in ("0x12345678", "0xdead0000")]
        with self.assertRaises(rpc.RpcError):
            r.send(calls)

    def test_next_endpoint_answers(self):
        r = rpc.Rpc(endpoints=["a", "b"], pause=0, transport=transport({"a": err("out of gas"), "b": {"result": "0x01"}}))
        self.assertEqual(r.send(CALL), ["0x01"])

    def test_revert_data(self):
        r = rpc.Rpc(endpoints=["a"], pause=0, transport=transport({"a": err("out of gas")}))
        with self.assertRaises(rpc.RpcError):
            r.revert_data(CALL[0][1][0], "0x10")
        r = rpc.Rpc(endpoints=["a"], pause=0, transport=transport({"a": {"error": {"code": 3, "data": "0xAB"}}}))
        self.assertEqual(r.revert_data(CALL[0][1][0], "0x10"), "0xab")

    def test_other_reads_unchanged(self):
        r = rpc.Rpc(endpoints=["a"], pause=0, transport=transport({"a": err("out of gas")}))
        with self.assertRaises(rpc.RpcError):
            r.send([("eth_getCode", ["0x" + "5a" * 20, "0x10"])])


class RecordedRevertsNotTrusted(unittest.TestCase):
    """Fix round, point 1: answers recorded before the limit fix may hold a node limit as a revert."""
    LINE = {"chain": "eip155:1", "block": 16, "method": "eth_call",
            "params": [{"to": "0x" + "5a" * 20, "data": "0x12345678"}]}

    def line(self, outcome, result=None):
        return dict(self.LINE, outcome=outcome, result=result)

    def test_error_beats_revert(self):                                 # 1a, both orders
        import scan
        rv, er = self.line("revert"), self.line("error")
        self.assertEqual(scan._merge_line(rv, er)["outcome"], "error")
        self.assertEqual(scan._merge_line(er, rv)["outcome"], "error")
        self.assertEqual(scan._merge_line(er, self.line("value", "0x01"))["outcome"], "value")

    def write_set(self, stamp):
        import json
        import tempfile
        import scan
        d = tempfile.mkdtemp(prefix="x02-fx-")
        with open(os.path.join(d, "calls.jsonl"), "w") as f:
            f.write(json.dumps(self.line("revert")) + "\n" + json.dumps(self.line("value", "0x01") | {"block": 17}) + "\n")
        if stamp:
            with open(os.path.join(d, scan.FORMAT_FILE), "w") as f:
                json.dump(rpc.FIXTURE_FORMAT, f)
        return d

    def test_sets_under_an_older_halts_table_keep_their_lines(self):
        """Ruling A, second pair: sets are stamped halts-2. A set stamped halts-1 or code-3 is read as it was: each of
        its reverts is one now too, and an error line (a halt of the new pair, as reading B recorded it) stays an
        error."""
        import json
        import scan
        self.assertEqual(rpc.FIXTURE_FORMAT, {"reverts": "rpc.code-3-hex-data+halts-2", "version": 3})
        for older in ("rpc.code-3-hex-data+halts-1", "rpc.code-3-hex-data"):
            d = self.write_set(stamp=False)
            with open(os.path.join(d, "calls.jsonl"), "a") as f:
                f.write(json.dumps(self.line("error") | {"block": 18}) + "\n")
            with open(os.path.join(d, scan.FORMAT_FILE), "w") as f:
                json.dump({"reverts": older, "version": 3}, f)
            got, _ = scan.load_fixtures([d])
            self.assertEqual(sorted((x["block"], x["outcome"]) for x in got.values()),
                             [(16, "revert"), (17, "value"), (18, "error")], older)

    def test_unstamped_set_reads_reverts_as_no_answer(self):          # 1b
        import scan
        old, _ = scan.load_fixtures([self.write_set(stamp=False)])
        self.assertEqual(sorted((x["block"], x["outcome"]) for x in old.values()), [(16, "error"), (17, "value")])
        new, _ = scan.load_fixtures([self.write_set(stamp=True)])
        self.assertEqual(sorted((x["block"], x["outcome"]) for x in new.values()), [(16, "revert"), (17, "value")])
        self.assertFalse(scan.stamped(os.path.dirname(HERE)))       # no format.json: not stamped

    def test_old_cache_drops_its_reverts_only(self):                  # 1b, the Rpc disk cache
        import json
        import tempfile
        call = {"to": "0x" + "5a" * 20, "data": "0x12345678"}
        k_rev = json.dumps(["eth_call", [call]], sort_keys=True)
        k_val = json.dumps(["eth_call", [dict(call, data="0x87654321")]], sort_keys=True)
        k_code = json.dumps(["eth_getCode", ["0x" + "5a" * 20]], sort_keys=True)
        path = os.path.join(tempfile.mkdtemp(prefix="x02-cache-"), "cache.json")
        with open(path, "w") as f:
            json.dump({"block": 16, "timestamp": 1, "calls": {k_rev: None, k_val: "0x01", k_code: "0x60"},
                       "revert_data": {"a": "0x08c379a0", "b": None}}, f)
        r = rpc.Rpc(cache_path=path, endpoints=["a"], pause=0, transport=transport({"a": err("out of gas")}))
        self.assertEqual(sorted(r.cache["calls"]), sorted([k_val, k_code]))
        self.assertEqual(r.cache["revert_data"], {"b": None})
        with self.assertRaises(rpc.RpcError):                         # asked again, and judged by the code-3 rule
            r.batch([("eth_call", [call])])
        r.cache["calls"][k_rev] = None                                # a revert recorded under the new rule
        r.save()
        self.assertIn(k_rev, rpc.Rpc(cache_path=path).cache["calls"])          # stamped: kept


if __name__ == "__main__":
    unittest.main()
