# SPDX-License-Identifier: Apache-2.0
"""A failed read never becomes the favourable answer (package X-03). Made-up addresses; fake chains; no network.

The cross-module test runs discovery (every real pack) over a tiny made-up graph, once with every read answered and
once per distinct read with that read failing (RpcError every time it is asked; an eth_call also once not
answering), and checks that no row's account
class and no row's result is more favourable than in the run where every read succeeds.
"""
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import discover  # noqa: E402
import routes  # noqa: E402
import scan  # noqa: E402
from classify import sel  # noqa: E402
from rpc import RpcError  # noqa: E402

BLOCK, BLOCK_HASH, TS = 1000, "0x" + "ab" * 32, 1765000000
P = "eip155:1:"
SAFE, K1, K2 = "0x" + "5a" * 20, "0x" + "a1" * 20, "0x" + "a2" * 20
SAFE2 = "0x" + "5b" * 20          # a second made-up Safe, owner K1 alone (fix round, point 8 and 9)
SENTINEL = "0x" + "0" * 39 + "1"


def w(x):
    return "%064x" % x


def safe_code():
    """Bytes that only need to be some contract code; the Safe answers come from CALLS."""
    return "0x" + "60806040" + "00" * 8


CALLS = {
    sel("getThreshold()"): "0x" + w(2),
    sel("getOwners()"): "0x" + w(32) + w(2) + w(int(K1, 16)) + w(int(K2, 16)),
    sel("nonce()"): "0x" + w(3),
    sel("VERSION()"): "0x" + w(32) + w(5) + b"1.3.0".ljust(32, b"\0").hex(),
    sel("getModulesPaginated(address,uint256)"): "0x" + w(64) + w(int(SENTINEL, 16)) + w(0),
}
SAFES = {SAFE: CALLS, SAFE2: dict(CALLS, **{sel("getThreshold()"): "0x" + w(1),
                                           sel("getOwners()"): "0x" + w(32) + w(1) + w(int(K1, 16))})}


class Chain:
    """The made-up chain. `fail`: (read key (chain id, method and params without block tag), "error" | "no-answer"):
    that read raises RpcError every time, or (an eth_call) reverts every time;
    `revert`: eth_call selectors, or (address, selector), that do not answer; `error`: the same that raise
    RpcError. `seen` collects every distinct read key."""

    def __init__(self, chain_id=1, latest=False, nonces=None, fail=None, revert=(), seen=None, error=()):
        self.chain_id, self.latest, self.nonces = chain_id, latest, nonces or {}
        self.fail, self.revert, self.seen = fail, set(revert), seen if seen is not None else set()
        self.error = set(error)

    def pin_block(self):
        return BLOCK, TS

    def batch(self, calls):
        return self.send([(m, list(p) + ["latest" if self.latest else hex(BLOCK)]) for m, p in calls])

    def revert_data(self, call, tag):
        return None if self.send([("eth_call", [call, tag])])[0] is not None else "0x"

    def send(self, items):
        out = []
        for method, params in items:
            p = list(params)
            if method in ("eth_call", "eth_getCode", "eth_getTransactionCount", "eth_getStorageAt") and p:
                p = p[:-1]
            key = (self.chain_id, json.dumps([method, p], sort_keys=True))
            self.seen.add(key)
            if self.fail == ("chain", self.chain_id):
                raise RpcError("every endpoint of chain %d failed (made up)" % self.chain_id)
            if self.fail and key == self.fail[0]:
                if self.fail[1] == "error" or method != "eth_call":
                    raise RpcError("all endpoints failed (made up)")
                out.append(None)                 # "no-answer": the call reverts
                continue
            if method == "eth_chainId":
                out.append(hex(self.chain_id))
            elif method == "eth_getBlockByNumber":
                out.append({"hash": BLOCK_HASH, "number": hex(BLOCK), "timestamp": hex(TS)})
            elif method == "eth_call":
                c = p[0]
                s, to = c["data"][:10], c["to"].lower()
                if {s, (to, s)} & self.error:
                    raise RpcError("all endpoints failed (made up)")
                ok = to in SAFES and not {s, (to, s)} & self.revert
                out.append(SAFES[to].get(s) if ok else None)
            elif method == "eth_getCode":
                out.append(safe_code() if p[0].lower() in SAFES and self.chain_id == 1 else "0x")
            elif method == "eth_getTransactionCount":
                out.append(self.nonces.get(p[0].lower(), "0x0"))
            elif method == "eth_getStorageAt":
                out.append("0x" + "0" * 64)
            else:
                raise AssertionError(method)
        return out


ROWS = [{"row_id": "r1", "target": P + SAFE}]

# "More favourable", once, from the control spec. Classes (CS 1.5, 4.5): visible < probably-visible < not-seen; an
# account that is not resolved carries its doubt way (CS 4.3 first row), so its class is not a favourable answer.
# Results (CS 4.6): a result with doubt (at-most, not-resolved) is less favourable than a certain one, and
# none-found ("no route found") is the most favourable; with equal certainty, more keys, then a longer delay, then
# fewer visible and fewer probably-visible keys (CS 4.5's order, read from the attacker's side) is more favourable,
# unless the result also names a doubt code the other lacks (the reasons of 4.6): more doubt is always allowed.
CLASS_RANK = {"visible": 0, "probably-visible": 1, "not-seen": 2}
CERTAINTY = {"not-resolved": 0, "at-most": 0, "count": 1, "token-vote": 1, "hash-based": 1, "none-found": 2}


def account_favour(n):
    return CLASS_RANK[n["class"]] if n["status"] == "resolved" else -1


def result_favour(r):
    keys = -1 if r["keys"] is None else r["keys"]
    return (CERTAINTY[r["status"]], keys, r["delay_seconds"] or 0, -r["visible"], -r["probably_visible"]), \
        set(r["reasons"]) | set(r["also_unresolved"])


def more_favourable(a, b):
    """Is result `a` more favourable than result `b` (both from result_favour)?"""
    (fa, ra), (fb, rb) = a, b
    if fa[0] != fb[0]:
        return fa[0] > fb[0]
    return ra <= rb and fa > fb


def run(fail=None, revert=(), seen=None, evidence=True, ev_nonces=None, error=()):
    """evidence: True (a made-up evidence chain), False (none), or a client to use as the evidence chain."""
    main = Chain(nonces={K2: "0x4"}, fail=fail, revert=revert, seen=seen, error=error)
    if evidence is True:
        evidence = Chain(chain_id=10, latest=True, fail=fail, seen=seen, nonces=ev_nonces)
    others = {"eip155:10": evidence} if evidence else {}
    out = discover.discover_rows(main, ROWS, block=BLOCK, block_hash=BLOCK_HASH, others=others)
    g = out["rows"]["r1"]["graph"]
    accounts = {n["id"]: account_favour(n) for n in g["nodes"] if n["kind"] == "account"}
    res = routes.results(g, P + SAFE, count_default=False)["powers"]
    return accounts, {p: result_favour(r) for p, r in res.items()}, g


class NoFailureIsFavourable(unittest.TestCase):
    def test_baseline(self):
        accounts, _, g = run()
        cls = {n["id"]: n["class"] for n in g["nodes"] if n["kind"] == "account"}
        self.assertEqual(cls, {P + K1: "probably-visible", P + K2: "visible"})

    def test_each_read_failing_in_turn(self):
        seen = set()
        base_acc, base_res, _ = run(seen=seen)
        self.assertGreater(len(seen), 10)
        cases = [(k, "error") for k in sorted(seen)] + [(k, "no-answer") for k in sorted(seen) if "eth_call" in k[1]]
        for key in cases:
            acc, res, _ = run(fail=key)
            for nid, f in acc.items():
                self.assertLessEqual(f, base_acc.get(nid, f), (key, nid))
            for p, f in res.items():
                self.assertFalse(more_favourable(f, base_res[p]), (key, p, f, base_res[p]))

    def test_nonce_not_answering_is_read_failed(self):
        acc, _, g = run(revert=[sel("nonce()")])
        k1 = next(n for n in g["nodes"] if n["id"] == P + K1)
        self.assertEqual((k1["class"], k1["status"], k1["reasons"]), ("not-seen", "not-resolved", [{"code": "read-failed"}]))
        k2 = next(n for n in g["nodes"] if n["id"] == P + K2)
        self.assertEqual((k2["class"], k2["status"]), ("visible", "resolved"))     # its own nonce shows the key


class WholeChainOrEndpoint(unittest.TestCase):
    """Review round 3: a whole chain or a whole endpoint failing is never more favourable either. K1's key
    shows on the evidence chain (nonce 1), so losing that chain is exactly what could hide it."""
    EV = {K1: "0x1"}

    def compare(self, base, got, what):
        for nid, f in got[0].items():
            self.assertLessEqual(f, base[0].get(nid, f), (what, nid))
        for p, f in got[1].items():
            self.assertFalse(more_favourable(f, base[1][p]), (what, p, f, base[1][p]))

    def test_whole_chain_fails(self):
        base = run(ev_nonces=self.EV)
        self.compare(base, run(fail=("chain", 10), ev_nonces=self.EV), "evidence chain")
        got = run(fail=("chain", 1), ev_nonces=self.EV)          # fix round, point 8: compared, never skipped
        self.assertTrue(got[1])
        self.compare(base, got, "main chain")
        self.assertEqual({f[0][0] for f in got[1].values()}, {0}, "every result carries doubt")

    def test_whole_endpoint_fails(self):
        import rpc

        def down(url, payload, timeout):
            raise OSError("connection refused (made up)")
        ev = rpc.Rpc(endpoints=["https://ev.example.test"], transport=down, pause=0, latest=True)
        self.compare(run(ev_nonces=self.EV), run(evidence=ev), "evidence endpoint")

    def test_scan_516_unserved_chain(self):
        """scan._others_live with no endpoint serving: the reader is stubbed (serves -> False), no scan runs."""
        from unittest import mock
        with mock.patch.object(scan, "serves", lambda url, cid: False):
            others = scan._others_live(1, lambda m: None)
        base = run(ev_nonces=self.EV)
        self.compare(base, run(evidence=others["eip155:10"]), "scan.py:516 as now")
        # The behaviour before X-03 (the chain printed and dropped) is a finding: K1 reads probably-visible,
        # resolved, which is more favourable than visible. Kept here so the finding stays shown.
        dropped = run(evidence=False)
        self.assertGreater(dropped[0][P + K1], base[0][P + K1])


class EvidenceChainWithoutEndpoint(unittest.TestCase):
    def test_kept_as_failing_reads(self):
        stub = scan._NoEndpoint("eip155:10: none")
        self.assertTrue(stub.latest)
        with self.assertRaises(RpcError):
            stub.send([("eth_chainId", [])])
        with self.assertRaises(RpcError):
            stub.batch([("eth_getCode", ["0x" + "a1" * 20])])
        main = Chain(nonces={K2: "0x4"})
        out = discover.discover_rows(main, ROWS, block=BLOCK, block_hash=BLOCK_HASH, others={"eip155:10": stub})
        k1 = next(n for n in out["rows"]["r1"]["graph"]["nodes"] if n["id"] == P + K1)
        self.assertEqual((k1["status"], k1["reasons"]), ("not-resolved", [{"code": "read-failed"}]))

    def test_others_live_keeps_the_chain(self):
        from unittest import mock
        with mock.patch.object(scan, "serves", lambda url, cid: False):
            others = scan._others_live(1, print)
        self.assertTrue(all(isinstance(others[r], scan._NoEndpoint) for r in ("eip155:10", "eip155:8453")))


def rows_run(rows, **kw):
    main = Chain(nonces={K2: "0x4"}, revert=kw.pop("revert", ()), error=kw.pop("error", ()))
    out = discover.discover_rows(main, rows, block=BLOCK, block_hash=BLOCK_HASH,
                                 others={"eip155:10": Chain(chain_id=10, latest=True)})
    return out, {rid: {n["id"]: n for n in r["graph"]["nodes"]} for rid, r in out["rows"].items()}


class FixRound(unittest.TestCase):
    TWO = [{"row_id": "r1", "target": P + SAFE}, {"row_id": "r2", "target": P + SAFE2}]

    def test_x03_negative_other_multisig_shows_the_key(self):
        """K1 owns both Safes; SAFE's count is unread, SAFE2's is 3. ROW-INDEP R1: row r1 is what a run of r1 alone
        gives (SAFE2 is not in it), so K1 there is not-seen with read-failed doubt; in r2 it is probably-visible."""
        _, ns = rows_run(self.TWO, revert=[(SAFE, sel("nonce()"))])
        k1 = ns["r1"][P + K1]
        self.assertEqual((k1["class"], k1["status"], k1["reasons"]), ("not-seen", "not-resolved", [{"code": "read-failed"}]))
        k1 = ns["r2"][P + K1]
        self.assertEqual((k1["class"], k1["status"], k1["reasons"]), ("probably-visible", "resolved", []))

    def test_point9_member_of_a_failed_wallet_carries_doubt(self):
        """SAFE's pattern raises (nonce() read fails), so its owners are never listed. K1 reached by its own row
        could be SAFE's owner, whose count would make it probably-visible. Point 9's doubt now holds within one row
        (discover's `unlisted` is per row); see ROW-INDEP below."""
        # ROW-INDEP R1: a row is what a run of it alone gives, so the doubt holds inside the wallet's own row only;
        # row r2 (K1 alone) knows nothing of SAFE, failed or not.
        rows = [{"row_id": "r1", "target": P + SAFE}, {"row_id": "r2", "target": P + K1}]
        _, base = rows_run(rows)
        self.assertEqual(base["r1"][P + K1]["class"], "probably-visible")
        self.assertEqual(base["r2"][P + K1]["class"], "not-seen")
        out, ns = rows_run(rows, error=[(SAFE, sel("nonce()"))])
        self.assertNotIn(P + K1, ns["r1"])                       # the wallet's emission was dropped
        self.assertEqual(ns["r2"], base["r2"])
        self.assertTrue(any("pattern" in line and "read failed at " + P + SAFE in line for line in out["log"]))

    def test_validate_guard_on_scanner_graph(self):            # point 5
        import graph
        _, _, g = run()
        safe = next(n for n in g["nodes"] if n["id"] == P + SAFE)
        safe["members_complete"] = True
        graph.validate(g)
        with self.assertRaisesRegex(ValueError, "rule_basis source"):
            graph.validate(g, scanner=True)

    def test_tape_over_unserved_chain(self):                   # review 8: through Tape, as main_control1 wraps it
        tape = scan.Tape("eip155:10", "latest", scan._NoEndpoint("eip155:10: none"), {}, latest=True)
        tape.not_before = TS      # main_control1 passes the main block's time (F2b review F7: else doubt, nothing read)
        out = discover.discover_rows(Chain(nonces={K2: "0x4"}), ROWS, block=BLOCK, block_hash=BLOCK_HASH,
                                     others={"eip155:10": tape})
        k1 = next(n for n in out["rows"]["r1"]["graph"]["nodes"] if n["id"] == P + K1)
        self.assertEqual((k1["status"], k1["reasons"]), ("not-resolved", [{"code": "read-failed"}]))
        self.assertTrue(tape.recorded)
        self.assertEqual({x["outcome"] for x in tape.recorded.values()}, {"error"})

    def test_control0_keeps_the_unserved_chain(self):         # point 4, scan.py main_control0
        import argparse
        import tempfile
        from unittest import mock
        seen = {}

        class FakeRpc:
            def __init__(self, *a, **k):
                self.cache = {"block": 1}
                self.latest = k.get("latest", False)

            def pin_block(self):
                return 1, TS

        def capture(entries, chain, labels, depth, others=None):
            seen.update(others)
            raise StopIteration

        d = tempfile.mkdtemp(prefix="x03-c0-")
        args = argparse.Namespace(cache=os.path.join(d, "c.json"), value_cache=os.path.join(d, "v.json"),
                                  refresh=False, address_list="unused", depth=6, values=False)
        with mock.patch.object(scan, "serves", lambda url, cid: False), mock.patch.object(scan, "Rpc", FakeRpc), \
                mock.patch.object(scan, "load_list", lambda p: ([], {})), mock.patch.object(scan, "scan", capture):
            with self.assertRaises(StopIteration):
                scan.main_control0(args)
        ev = [n for n in scan.EVIDENCE if n in seen]
        self.assertTrue(ev)
        self.assertTrue(all(isinstance(seen[n], scan._NoEndpoint) for n in ev))

    def test_control0_null_count_is_not_0(self):               # point 4, classify.py
        import classify
        with self.assertRaisesRegex(RpcError, "executed count"):
            classify.Scanner(Chain(revert=[sel("nonce()")])).resolve(SAFE)
        node = classify.Scanner(Chain()).resolve(SAFE)
        self.assertEqual((node["kind"], node["executed"]), ("safe", 3))


class UndecodableAnswers(unittest.TestCase):
    """Coordinator point 2: a string error, or a null or "0x" quantity, is no answer: the next endpoint, then RpcError."""

    @staticmethod
    def rpc_of(answers):
        import rpc
        asked = []

        def t(url, payload, timeout):
            asked.append(url)
            return [dict(answers[url], id=p["id"], jsonrpc="2.0") for p in payload]
        return rpc.Rpc(endpoints=list(answers), pause=0, transport=t), asked

    def test_string_error_rotates_then_raises(self):
        r, asked = self.rpc_of({"a": {"error": "execution reverted"}, "b": {"result": "0x01"}})
        self.assertEqual(r.send([("eth_call", [{"to": SAFE, "data": "0x12345678"}, "0x10"])]), ["0x01"])
        self.assertEqual(asked, ["a", "b"])
        r, _ = self.rpc_of({"a": {"error": "out of gas"}})
        with self.assertRaises(RpcError):
            r.send([("eth_call", [{"to": SAFE, "data": "0x12345678"}, "0x10"])])

    def test_null_or_empty_quantity_raises(self):
        for method, params in (("eth_getTransactionCount", [K1, "0x10"]), ("eth_chainId", []), ("eth_blockNumber", [])):
            for bad in (None, "0x", "", "0xzz"):
                r, _ = self.rpc_of({"a": {"result": bad}})
                with self.assertRaises(RpcError, msg=(method, bad)):
                    r.send([(method, params)])
        r, _ = self.rpc_of({"a": {"result": None}})
        with self.assertRaises(RpcError):
            r.pin_block()


if __name__ == "__main__":
    unittest.main()
