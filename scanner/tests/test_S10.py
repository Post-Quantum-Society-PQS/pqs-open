# SPDX-License-Identifier: Apache-2.0
"""The log source with coverage records (exposure-scanner/logsource.py; package S10). No network: fake chain, fake
http_get."""
import os
import sys
import unittest
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import classify  # noqa: E402
import logsource  # noqa: E402
import rpc  # noqa: E402

AT = "0x00000000000000000000000000000000000a11ce"
ALICE = "0x000000000000000000000000000000000000a001"
BOB = "0x000000000000000000000000000000000000b002"
CAROL = "0x000000000000000000000000000000000000c003"
ROLE = "0x" + classify.keccak256(b"MAKER_ROLE").hex()
CREATE_TX = "0x" + "cc" * 32


def word(addr):
    return "0x" + "0" * 24 + addr[2:]


def raw_log(block, member, index=0, role=ROLE):
    return {"address": AT, "blockNumber": hex(block), "transactionHash": "0x%064x" % (block * 100 + index),
            "logIndex": hex(index), "topics": [logsource.ROLE_GRANTED, role, word(member), word(CAROL)],
            "data": "0x"}


def matches(log, topics):
    return all(t is None or (i < len(log["topics"]) and log["topics"][i] == t) for i, t in enumerate(topics))


class FakeRpc:
    """Only send(): no batch(), so a backend that used batch() would fail. Refuses ranges wider than max_width."""

    def __init__(self, logs, holders=(), max_width=None, dead=()):
        self.logs, self.holders, self.max_width, self.dead = logs, set(holders), max_width, dead
        self.widths, self.call_blocks = [], []

    def send(self, items):
        out = []
        for method, params in items:
            if method == "eth_getLogs":
                f = params[0]
                lo, hi = int(f["fromBlock"], 16), int(f["toBlock"], 16)
                self.widths.append(hi - lo + 1)
                if self.max_width and hi - lo + 1 > self.max_width:
                    raise rpc.RpcError("query range too wide")
                if any(lo <= d <= hi for d in self.dead):
                    raise rpc.RpcError("missing data")
                out.append([dict(x) for x in self.logs if lo <= int(x["blockNumber"], 16) <= hi
                            and x["address"] == f["address"] and matches(x, f["topics"])])
            elif method == "eth_call":
                call, block = params
                self.call_blocks.append(block)
                assert call["to"] == AT and call["data"][:10] == "0x91d14854"
                assert call["data"][10:74] == ROLE[2:]
                member = "0x" + call["data"][-40:]
                out.append("0x" + "0" * 63 + ("1" if member in self.holders else "0"))
            else:
                raise AssertionError("unexpected method " + method)
        return out


class FakeBlockscout:
    """http_get(url) -> parsed JSON, shaped like Blockscout's keyless etherscan-style API."""

    def __init__(self, logs, created=None, cap=1000, fail_from=None, newest_first=False):
        self.logs, self.created, self.cap, self.fail_from = logs, created, cap, fail_from
        self.newest_first = newest_first
        self.urls = []

    def __call__(self, url):
        self.urls.append(url)
        assert url.startswith(logsource.BLOCKSCOUT + "?")
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        if q["module"] == "contract":
            if not self.created:
                return {"status": "0", "message": "No contract found", "result": []}
            return {"status": "1", "message": "OK", "result": [{"contractAddress": AT, "txHash": CREATE_TX}]}
        if q["module"] == "transaction":
            assert q["txhash"] == CREATE_TX
            return {"status": "1", "message": "OK", "result": {"blockNumber": str(self.created)}}
        lo = int(q["fromBlock"])
        hi = 10 ** 12 if q["toBlock"] == "latest" else int(q["toBlock"])
        if self.fail_from is not None and lo >= self.fail_from:
            raise OSError("connection reset")
        topics = [q.get("topic%d" % i) for i in range(4)]
        found = [x for x in self.logs if lo <= int(x["blockNumber"], 16) <= hi and x["address"] == q["address"]
                 and matches(x, topics)]
        if not found:
            return {"status": "0", "message": "No records found", "result": []}
        if self.newest_first:
            found = found[::-1]
        return {"status": "1", "message": "OK", "result": found[:self.cap]}   # silent cap: no range record


class TestS10(unittest.TestCase):
    def test_role_granted_topic(self):
        self.assertEqual(logsource.ROLE_GRANTED,
                         "0x" + classify.keccak256(b"RoleGranted(bytes32,address,address)").hex())

    def test_gapped_coverage_incomplete(self):
        self.assertFalse(logsource.complete([[100, 199], [201, 500]], 100, 500))
        self.assertFalse(logsource.complete([[101, 500]], 100, 500))
        self.assertFalse(logsource.complete([[100, 499]], 100, 500))
        self.assertFalse(logsource.complete([], 100, 500))
        # a source with a hole: block 30 holds half a page or more, so it is never trusted; coverage stops before it
        logs = [raw_log(b, ALICE, i) for i, b in enumerate((10, 20, 30, 30, 30, 40))]
        src = logsource.LogSource("blockscout", http_get=FakeBlockscout(logs, created=1))
        src.page = 6
        entries, coverage = src.get(AT, [logsource.ROLE_GRANTED], 0, 100)
        self.assertEqual(coverage, [[0, 29]])
        self.assertEqual([e["block"] for e in entries], [10, 20])
        self.assertFalse(logsource.complete(coverage, 0, 100))

    def test_full_coverage_complete(self):
        self.assertTrue(logsource.complete([[150, 300], [100, 149], [301, 500]], 100, 500))
        self.assertTrue(logsource.complete([[50, 300], [200, 600]], 100, 500))
        http = FakeBlockscout([raw_log(110, ALICE), raw_log(400, BOB, 2)], created=100)
        src = logsource.LogSource("blockscout", http_get=http)
        self.assertEqual(logsource.deployment_block(src, AT), (100, "recorded"))
        chain = FakeRpc([], holders={ALICE, BOB})
        out = logsource.enumerate_role(chain, src, AT, ROLE, 500)
        self.assertEqual(out["members"], [ALICE, BOB])
        self.assertTrue(out["complete"])
        self.assertEqual(out["coverage"]["deployment"], [100, "recorded"])
        self.assertEqual(out["coverage"]["ranges"], [[100, 500]])
        self.assertEqual(chain.call_blocks, [hex(500), hex(500)])

    def test_deployment_assumed_from_first_log(self):
        http = FakeBlockscout([raw_log(110, BOB), raw_log(130, ALICE)], created=None)
        src = logsource.LogSource("blockscout", http_get=http)
        self.assertEqual(logsource.deployment_block(src, AT), (110, "assumed"))

    def test_revoked_member_dropped(self):
        http = FakeBlockscout([raw_log(110, ALICE), raw_log(120, BOB)], created=100)
        src = logsource.LogSource("blockscout", http_get=http)
        out = logsource.enumerate_role(FakeRpc([], holders={ALICE}), src, AT, ROLE, 500)
        self.assertEqual(out["members"], [ALICE])
        self.assertTrue(out["complete"])

    def test_halving(self):
        logs = [raw_log(b, ALICE, 0) for b in (5, 7777, 33333, 99999)]
        chain = FakeRpc(logs, max_width=40)
        src = logsource.LogSource("rpc", chain=chain)
        entries, coverage = src.get(AT, [logsource.ROLE_GRANTED], 0, 99999)
        self.assertEqual(src.width, 40)
        self.assertEqual([e["block"] for e in entries], [5, 7777, 33333, 99999])
        self.assertEqual(coverage, [[0, 99999]])
        # halving from 10,000 to the first accepted width, then the largest accepted width between it and the
        # smallest refused one; after that every request is 40 blocks (the last may be shorter)
        self.assertEqual(chain.widths[:16],
                         [10000, 5000, 2500, 1250, 625, 312, 156, 78, 39, 58, 48, 43, 41, 40, 40, 40])
        self.assertTrue(all(w <= 40 for w in chain.widths[13:]))
        # an endpoint that refuses even 10 blocks: the error stays an RpcError (ruling 8)
        src = logsource.LogSource("rpc", chain=FakeRpc(logs, max_width=9))
        with self.assertRaises(rpc.RpcError):
            src.get(AT, [logsource.ROLE_GRANTED], 0, 999)

    def test_rpc_backend_range_cap(self):
        src = logsource.LogSource("rpc", chain=FakeRpc([]))
        with self.assertRaises(ValueError):
            src.get(AT, [], 0, 199999)          # 200,000 blocks
        self.assertEqual(src.get(AT, [], 0, 199998), ([], [[0, 199998]]))
        # without a creation record the rpc backend cannot claim completeness
        chain = FakeRpc([raw_log(26000000, ALICE)], holders={ALICE})
        out = logsource.enumerate_role(chain, logsource.LogSource("rpc", chain=chain), AT, ROLE, 26000100)
        self.assertEqual(out["members"], [ALICE])
        self.assertFalse(out["complete"])
        self.assertIsNone(out["coverage"]["deployment"])

    def test_silent_cap_detected_as_gap(self):
        # ruling 7: a cut below the cap (999 of 1,000) or newest-first order is not trusted; halving reads all
        logs = [raw_log(b, ALICE) for b in range(1, 1101)]
        for http in (FakeBlockscout(logs, created=1, cap=999), FakeBlockscout(logs, created=1, newest_first=True)):
            entries, coverage = logsource.LogSource("blockscout", http_get=http).get(AT, [], 0, 2000)
            self.assertEqual([e["block"] for e in entries], list(range(1, 1101)))
            self.assertEqual(coverage, [[0, 2000]])
        # a backend that answers the whole range with entries from elsewhere: nothing is covered
        src = logsource.LogSource("blockscout", http_get=lambda u: {"status": "1", "result": [raw_log(50, ALICE)]})
        self.assertEqual(src.get(AT, [], 0, 10), ([], []))
        other = dict(raw_log(5, ALICE), address=BOB)
        src = logsource.LogSource("blockscout", http_get=lambda u: {"status": "1", "result": [other]})
        self.assertEqual(src.get(AT, [], 0, 10), ([], []))
        # a network error is not "no logs"
        src = logsource.LogSource("blockscout", http_get=FakeBlockscout(logs, fail_from=0))
        with self.assertRaises(OSError):
            src.get(AT, [], 0, 10)

    def test_reply_not_a_list_raises(self):
        for reply in ({}, "", None, "x"):
            chain = FakeRpc([])
            chain.send = lambda items, r=reply: [r for _ in items]
            with self.assertRaises(logsource.LogError):
                logsource.LogSource("rpc", chain=chain).get(AT, [], 0, 10)
        for reply in ({"status": "1", "result": {}}, {"status": "1", "result": ""}, {"status": "1", "result": None},
                      {"status": "0", "message": "NOTOK", "result": []}, {"result": []}, "<html>", None):
            src = logsource.LogSource("blockscout", http_get=lambda u, r=reply: r)
            with self.assertRaises(logsource.LogError):
                src.get(AT, [], 0, 10)

    def test_bad_numbers_raise(self):
        for field, value in (("blockNumber", ""), ("blockNumber", "0x"), ("blockNumber", "five"),
                             ("blockNumber", None), ("blockNumber", True), ("logIndex", ""), ("logIndex", "0x"),
                             ("transactionHash", ""), ("transactionHash", "0x12"), ("topics", None)):
            bad = dict(raw_log(5, ALICE), **{field: value})
            src = logsource.LogSource("blockscout", http_get=lambda u, b=bad: {"status": "1", "result": [b]})
            with self.assertRaises(logsource.LogError, msg="%s=%r" % (field, value)):
                src.get(AT, [], 0, 10)
        good = dict(raw_log(5, ALICE), blockNumber="5", logIndex="0")    # decimal strings are numbers
        src = logsource.LogSource("blockscout", http_get=lambda u: {"status": "1", "result": [good]})
        self.assertEqual([e["block"] for e in src.get(AT, [], 0, 10)[0]], [5])

    def test_role_check_answer_strict(self):
        http = FakeBlockscout([raw_log(110, ALICE)], created=100)
        for answer in (None, "0x01", "0x", "0x" + "0" * 63 + "2", {}, "0x" + "0" * 64 + "1"):
            chain = FakeRpc([])
            chain.send = lambda items, a=answer: [a for _ in items]
            with self.assertRaises(logsource.LogError, msg=repr(answer)):
                logsource.enumerate_role(chain, logsource.LogSource("blockscout", http_get=http), AT, ROLE, 500)

    def test_deployment_of_another_address(self):
        class OtherRecord(FakeBlockscout):
            def __call__(self, url):
                if "getcontractcreation" in url:
                    return {"status": "1", "result": [{"contractAddress": BOB, "txHash": CREATE_TX}]}
                return super().__call__(url)

        class OtherFirstLog(FakeBlockscout):
            def __call__(self, url):
                if "toBlock=latest" in url:
                    return {"status": "1", "result": [dict(raw_log(300, ALICE), address=BOB)]}
                return super().__call__(url)

        for http in (OtherRecord([], created=200), OtherFirstLog([], created=None)):
            with self.assertRaises(LookupError):
                logsource.deployment_block(logsource.LogSource("blockscout", http_get=http), AT)
        src = logsource.LogSource("blockscout", http_get=OtherRecord([raw_log(110, ALICE)], created=200))
        out = logsource.enumerate_role(FakeRpc([], holders={ALICE}), src, AT, ROLE, 500)
        self.assertFalse(out["complete"])
        self.assertIsNone(out["coverage"]["deployment"])

    def test_assumed_first_log_from_a_cut_reply(self):
        # ruling 14: a newest-first or near-cap reply may hide earlier logs; no assumed block is taken from it
        logs = [raw_log(b, ALICE) for b in range(100, 1400)]
        for http in (FakeBlockscout(logs, newest_first=True), FakeBlockscout(logs, cap=999)):
            with self.assertRaises(LookupError):
                logsource.deployment_block(logsource.LogSource("blockscout", http_get=http), AT)
        src = logsource.LogSource("blockscout", http_get=FakeBlockscout(logs, newest_first=True))
        out = logsource.enumerate_role(FakeRpc([], holders={ALICE}), src, AT, ROLE, 2000)
        self.assertFalse(out["complete"])
        small = [raw_log(b, ALICE) for b in (100, 200, 300)]
        src = logsource.LogSource("blockscout", http_get=FakeBlockscout(small[::-1]))   # three, not ascending
        with self.assertRaises(LookupError):
            logsource.deployment_block(src, AT)

    def test_complete_rejects_bad_ranges(self):
        nan = float("nan")
        for coverage in ([[0, 10.5], [11.5, 20]], [[nan, 20]], [[0, 5], [nan, 20]], [["0", "20"]], [[0, 10, 99]],
                         [[False, 20]], [[20, 0]], [[0, 5], [20, 6]], [None], [[0]]):
            with self.assertRaises(ValueError, msg=repr(coverage)):
                logsource.complete(coverage, 0, 20)
        with self.assertRaises(ValueError):
            logsource.complete([[0, 20]], 0.0, 20)

    def test_rpc_range_cap_per_address(self):
        src = logsource.LogSource("rpc", chain=FakeRpc([]))
        self.assertEqual(src.get(AT, [], 0, 199998)[1], [[0, 199998]])
        with self.assertRaises(ValueError):
            src.get(AT, [], 199999, 399997)          # 199,999 more blocks for the same address
        with self.assertRaises(ValueError):
            src.get(AT.upper().replace("0X", "0x"), [], 199999, 199999)
        self.assertEqual(src.get(BOB, [], 0, 10)[1], [[0, 10]])

    def test_get_refuses_bad_blocks(self):
        for backend in ("rpc", "blockscout", "none"):
            src = logsource.LogSource(backend, chain=FakeRpc([]), http_get=FakeBlockscout([]))
            for lo, hi in ((10 ** 9, 0), (-1, 5), (0, -1), (True, 5), (0, False), (0.0, 5), (0, "5"), (None, 5)):
                with self.assertRaises(ValueError, msg="%s %r %r" % (backend, lo, hi)):
                    src.get(AT, [], lo, hi)
        src = logsource.LogSource("rpc", chain=FakeRpc([]))
        with self.assertRaises(ValueError):
            src.get(AT, [], 10 ** 9, 0)
        self.assertEqual(src.get(AT, [], 0, 199998)[1], [[0, 199998]])   # the total is unchanged
        with self.assertRaises(ValueError):
            src.get(AT, [], 199999, 199999)

    def test_rpc_cap_counts_union_and_only_success(self):
        # ruling 15: four roles over one 150,000-block range all work; a fifth range taking the union to 200,000 does not
        src = logsource.LogSource("rpc", chain=FakeRpc([]))
        for i in range(4):
            role = "0x" + classify.keccak256(b"ROLE_%d" % i).hex()
            self.assertEqual(src.get(AT, [logsource.ROLE_GRANTED, role], 1000000, 1149999)[1], [[1000000, 1149999]])
        self.assertEqual(src.get(AT, [], 1100000, 1149999)[1], [[1100000, 1149999]])   # inside the union
        with self.assertRaises(ValueError):
            src.get(AT, [], 1150000, 1199999)            # union would be 200,000 blocks
        self.assertEqual(src.get(AT, [], 1150000, 1199998)[1], [[1150000, 1199998]])   # 199,999 in all
        # a scan that fails charges nothing and can be tried again
        broken = FakeRpc([], max_width=1)
        src = logsource.LogSource("rpc", chain=broken)
        for _ in range(3):
            with self.assertRaises(rpc.RpcError):
                src.get(AT, [], 0, 150000)
        broken.max_width = None
        self.assertEqual(src.get(AT, [], 0, 150000)[1], [[0, 150000]])
        # enumerate_role twice on one contract with the rpc backend (two roles, same window)
        chain = FakeRpc([raw_log(25999000, ALICE)], holders={ALICE})
        src = logsource.LogSource("rpc", chain=chain)
        for _ in range(2):
            self.assertEqual(logsource.enumerate_role(chain, src, AT, ROLE, 26000000)["members"], [ALICE])

    def test_none_backend(self):
        self.assertEqual(logsource.LogSource("none").get(AT, [], 0, 10), ([], []))
        with self.assertRaises(ValueError):
            logsource.LogSource("other")


if __name__ == "__main__":
    unittest.main()
