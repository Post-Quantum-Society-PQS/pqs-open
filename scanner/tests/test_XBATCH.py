# SPDX-License-Identifier: Apache-2.0
"""The prefetch groups reads and changes nothing else (package X-BATCH). The same rows run with and without it on a
faithful made-up node (a revert is JSON-RPC error code 3, as a real node gives it) with the project's own packs; the
result files must be byte-identical and the set of reads the same. Hosts under .example only (test_XNET3's no-socket
handler), run under tools/nonet. Prints the measured requests per main host."""
import collections
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import discover  # noqa: E402
import net  # noqa: E402
import scan  # noqa: E402
import test_S12b as s12b  # noqa: E402
import test_XNET3 as x3  # noqa: E402
from classify import sel  # noqa: E402
import rpc  # noqa: E402
from rpc import Rpc  # noqa: E402

REVERT = {"code": 3, "message": "execution reverted", "data": "0x"}
HOSTS = ("main-a.example", "main-b.example", "main-c.example")


def word(v):
    return "0x%064x" % (int(v, 16) if isinstance(v, str) else v)


def addr(n):
    return "0x%040x" % n


# R2-FLOOR (b): above 0x10000, where keyless.py counts no address as burnt (its holders would be dropped)
T, K, SAFE = addr(0x100A1), addr(0x100E1), addr(0x15AFE)
KEYS3 = [addr(0x100E1), addr(0x100E2), addr(0x100E3)]


class Contract:
    """`views` answer anyone; `gated` pass ("0x") for their senders only; every other selector reverts."""

    def __init__(self, views=None, gated=None):
        self.views, self.gated = dict(views or {}), dict(gated or {})
        self.code = s12b.solc_code(sorted(set(self.views) | set(self.gated)))

    def call(self, frm, data):
        for sig, v in self.views.items():
            if sel(sig) == data[:10]:
                return v
        for sig, who in self.gated.items():
            if sel(sig) == data[:10]:
                return "0x" if frm.lower() in who else REVERT
        return REVERT


def two_step(owner, extra=None):
    return Contract(views={"owner()": word(owner), "pendingOwner()": word(0)},
                    gated=dict({"execute(address,uint256,bytes)": {owner}}, **(extra or {})))


def safe_2_of_3():
    owners = "0x" + "%064x" % 32 + "%064x" % 3 + "".join("%064x" % int(a, 16) for a in KEYS3)
    version = "0x" + "%064x" % 32 + "%064x" % 5 + b"1.3.0".hex().ljust(64, "0")
    return Contract(views={"getThreshold()": word(2), "getOwners()": owners, "nonce()": word(0),
                           "VERSION()": version, "getModulesPaginated(address,uint256)":
                               "0x" + "%064x" % 64 + "%064x" % 1 + "%064x" % 0})


CASES = {
    "a": {T: two_step(K)},
    "safe": {T: two_step(SAFE), SAFE: safe_2_of_3()},
    "150": {T: two_step(K, {"made_up_%d(uint256)" % i: set() for i in range(150)})},   # 150 selectors unknown
}


class Node:
    def __init__(self, contracts):
        self.contracts = {a.lower(): c for a, c in contracts.items()}
        self.reads = set()

    def answer(self, m, p):
        if p[:1] == [rpc.DEPOSIT]:                                 # the canary's contract
            return x3.DEPOSIT_READS[m]
        if m == "eth_chainId":
            return "0x1"
        if m == "eth_getBlockByNumber":
            return {"hash": s12b.BLOCK_HASH, "number": hex(s12b.BLOCK), "timestamp": hex(s12b.BLOCK_TS)}
        c = self.contracts.get(p[0]["to"].lower() if m == "eth_call" else str(p[0]).lower()) if p else None
        if m == "eth_getCode":
            return c.code if c else "0x"
        if m == "eth_getTransactionCount":
            return "0x0"
        if m == "eth_getStorageAt":
            return word(0)
        if m == "eth_call":
            return c.call(p[0].get("from") or addr(0), p[0]["data"]) if c else "0x"
        if m == "eth_getLogs":
            return []
        raise AssertionError(m)

    def serve(self, payload):
        out = []
        for x in payload:
            if x["params"][:1] != [rpc.DEPOSIT]:                   # the canary is not a read of the scan
                self.reads.add(json.dumps([x["method"], x["params"]], sort_keys=True))
            r = self.answer(x["method"], x["params"])
            out.append({"jsonrpc": "2.0", "id": x["id"], "error": r} if r is REVERT else
                       {"jsonrpc": "2.0", "id": x["id"], "result": r})
        return "json", out


class Batch(x3.Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(net, "_dropped", {})
        p.start()
        self.addCleanup(p.stop)
        d = tempfile.mkdtemp(prefix="xbatch-")
        self.addCleanup(shutil.rmtree, d)
        self.d = d
        net.set_ceilings(5000, 5000)                               # one contract today passes the default 100

    def fresh(self):
        for name, v in (("_sent", collections.Counter()), ("_stopped", None), ("_limited", set()), ("_dropped", {})):
            setattr(net, name, v)
        open(self.log, "w").close()

    def run_rows(self, case, out, prefetch=True, extra=(), main_a=None):
        """-> (exit code, summary, {relative path: text} of the result documents, the node's read set)."""
        node = Node(CASES[case])
        for h in HOSTS:
            x3.SERVE[h] = node.serve
        if main_a:
            x3.SERVE[HOSTS[0]] = main_a(node.serve)               # the first host, changed by the test
        rows = os.path.join(self.d, "rows.json")
        with open(rows, "w") as f:
            json.dump([{"row_id": "r1", "name": "toy", "category": "token", "target": "eip155:1:" + T,
                        "address_source": "https://example.org/1", "doc_urls": [], "web_domains": []}], f)
        for sub in ("records-" + out, "none"):
            os.makedirs(os.path.join(self.d, sub), exist_ok=True)
        argv = [rows, "--rules", "control-1", "--out", os.path.join(self.d, out), "--block", str(s12b.BLOCK),
                "--records", os.path.join(self.d, "records-" + out), "--overrides", os.path.join(self.d, "none"),
                "--version", "v-test.1", *extra]
        chain = None if "--replay" in extra and "--record" not in extra else \
            Rpc(endpoints=["https://" + h for h in HOSTS], pause=0, main=True)
        off = mock.patch.object(discover._Once, "prefetch", lambda self, items: None)
        with contextlib.ExitStack() as st:
            if not prefetch:
                st.enter_context(off)
            st.enter_context(contextlib.redirect_stdout(io.StringIO()))
            st.enter_context(contextlib.redirect_stderr(io.StringIO()))
            code = scan.main(argv, chain=chain, others={}, packs_dir=None)
        base = os.path.join(self.d, out)
        with open(os.path.join(base, "summary.json")) as f:
            summary = json.load(f)
        docs = {}
        with open(os.path.join(base, "results.md")) as f:
            docs["results.md"] = f.read().replace(out, "RUN")
        for sub in ("results", "graphs", "evidence", "annotations"):
            for name in sorted(os.listdir(os.path.join(base, sub))) if os.path.isdir(os.path.join(base, sub)) else ():
                with open(os.path.join(base, sub, name)) as f:
                    docs[sub + "/" + name] = f.read().replace(out, "RUN")    # the run id only
        return code, summary, docs, node.reads

    def test_same_results_same_reads_fewer_requests(self):
        for case in CASES:
            with self.subTest(case=case):
                self.fresh()
                code0, s0, docs0, reads0 = self.run_rows(case, "off-" + case, prefetch=False)
                self.fresh()
                code1, s1, docs1, reads1 = self.run_rows(case, "on-" + case)
                self.assertEqual(code1, code0)
                self.assertTrue(docs0)
                self.assertEqual(docs1, docs0)                     # byte-identical but for the run id
                self.assertEqual(reads1, reads0)                   # the same reads, only grouped
                for k in ("stopped", "limited_hosts", "dropped_hosts", "failed", "error"):
                    self.assertEqual(s1[k], s0[k], k)
                print("\n%s: http %d -> %d (%s -> %s), reads %d" % (case, s0["http_total"], s1["http_total"],
                                                                   s0["http_requests"], s1["http_requests"],
                                                                   len(reads0)), file=sys.stderr)
                self.assertLessEqual(s1["http_total"], s0["http_total"])

    def test_recording_with_prefetch_replays_with_nothing_sent(self):
        code1, s1, docs1, _ = self.run_rows("safe", "rec", extra=("--record", os.path.join(self.d, "fx")))
        self.fresh()
        code2, s2, docs2, _ = self.run_rows("safe", "rep", extra=("--replay", os.path.join(self.d, "fx")))
        self.assertEqual(self.sends(), collections.Counter())
        self.assertEqual(code2, code1)
        self.assertEqual({k.replace("rep", "rec"): v for k, v in docs2.items()},
                         {k: v.replace("RUN", "RUN") for k, v in docs1.items()})

    def test_old_recording_replays(self):
        """Recorded without prefetch, replayed with it (offline: the replay prefetches nothing)."""
        code1, _, docs1, _ = self.run_rows("a", "rec", prefetch=False, extra=("--record", os.path.join(self.d, "fx")))
        self.fresh()
        code2, _, docs2, _ = self.run_rows("a", "rep", extra=("--replay", os.path.join(self.d, "fx")))
        self.assertEqual(self.sends(), collections.Counter())
        self.assertEqual((code2, docs2), (code1, docs1))

    def test_failed_prefetch_falls_back(self):
        """Every prefetch request fails at every host: the one-by-one path gives the same documents."""
        self.fresh()
        _, _, docs0, reads0 = self.run_rows("a", "run-0", prefetch=False)
        self.fresh()
        real = scan.Tape.prefetch

        def broken(tape, items):
            if len(items) > 1:
                raise discover.RpcError("made-up batch failure")
            return real(tape, items)
        with mock.patch.object(scan.Tape, "prefetch", broken):
            _, s1, docs1, reads1 = self.run_rows("a", "run-1")
        self.assertEqual((docs1, reads1), (docs0, reads0))
        self.assertIsNone(s1["stopped"])

    def test_host_failing_inside_a_group(self):
        """main-a gives an error for every item after the fifth of a request: the documents equal those of a
        one-by-one run against the same hosts."""
        def half(serve):
            def f(payload):
                kind, body = serve(payload)
                return kind, [x if i < 5 else {"jsonrpc": "2.0", "id": x["id"],
                                               "error": {"code": -32000, "message": "made-up failure"}}
                              for i, x in enumerate(body)]
            return f
        runs = []
        for prefetch in (False, True):
            self.fresh()
            code, s, docs, reads = self.run_rows("a", "half-%d" % prefetch, prefetch=prefetch, main_a=half)
            runs.append((code, docs, reads))
        self.assertEqual(runs[1], runs[0])
        self.assertTrue(runs[1][1])

    def test_unsound_answer_inside_a_group(self):
        """Fix round 2: main-a answers each slot "0x0" inside a group (rpc takes it, discover's check does not) and
        right alone: the documents and reads equal those of a one-by-one run against the same hosts."""
        def unsound(serve):
            def f(payload):
                kind, body = serve(payload)
                return kind, body if len(payload) < 8 else [
                    dict(x, result="0x0") if q["method"] == "eth_getStorageAt" and q["params"][:1] != [rpc.DEPOSIT]
                    else x for q, x in zip(payload, body)]
            return f
        runs = []
        for prefetch in (False, True):
            self.fresh()
            code, s, docs, reads = self.run_rows("safe", "unsound-%d" % prefetch, prefetch=prefetch, main_a=unsound)
            runs.append((code, docs, reads))
        self.assertEqual(runs[1], runs[0])
        self.assertIn("results/r1.json", runs[1][1])

    def test_replay_record_whose_first_missing_read_is_a_prefetch(self):
        """Review X-1: the fixtures hold the header and the single reads, the first read they lack is grouped. The
        first host serves defaults for old state (no code at the deposit contract, zero slots, empty calls): the canary
        is picked before that group goes out, and the run is refused with no scan read recorded from it."""
        code0, _, _, _ = self.run_rows("a", "rec", prefetch=False, extra=("--record", os.path.join(self.d, "fx")))
        path = os.path.join(self.d, "fx", "calls.jsonl")
        with open(path) as f:
            lines = [x for x in f if '"eth_call"' not in x and '"eth_getStorageAt"' not in x]
        with open(path, "w") as f:
            f.writelines(lines)
        self.fresh()
        first = []

        def stale(payload):
            first.append([x["method"] for x in payload if x["params"][:1] == [rpc.DEPOSIT]])
            node = Node(CASES["a"])
            out = []
            for x in payload:
                m = x["method"]
                r = node.answer(m, x["params"])
                if m in ("eth_getCode", "eth_call"):
                    r = "0x"
                elif m in ("eth_getStorageAt", "eth_getBalance"):
                    r = word(0)
                out.append({"jsonrpc": "2.0", "id": x["id"], "result": r})
            return "json", out
        code, s, docs, _ = self.run_rows("a", "rep", main_a=lambda serve: stale,
                                         extra=("--replay", os.path.join(self.d, "fx"),
                                                "--record", os.path.join(self.d, "fx2")))
        self.assertTrue(first)
        self.assertEqual(first[0], ["eth_getCode", "eth_getBalance", "eth_getStorageAt"])   # the canary's setup
        self.assertEqual(code, 1)
        self.assertNotIn("results/r1.json", docs)
        p2 = os.path.join(self.d, "fx2", "calls.jsonl")
        if os.path.exists(p2):
            with open(p2) as f:
                got = [x for x in f if '"eth_call"' in x or '"eth_getStorageAt"' in x]
            self.assertEqual(got, [])                              # no default recorded

    def test_stop_inside_a_prefetch_stops_the_run(self):
        self.fresh()
        _, s0, _, _ = self.run_rows("safe", "run-0")
        n = s0["http_total"] // 2                                  # a ceiling reached in the middle of the run
        self.fresh()
        net.set_ceilings(n, 1000)
        code, s, docs, _ = self.run_rows("safe", "run-1")
        self.assertEqual(code, 1)
        self.assertTrue(s["stopped"].startswith("request ceiling reached"))
        self.assertNotIn("results/r1.json", docs)
        self.assertLessEqual(s["http_total"], n)


if __name__ == "__main__":
    unittest.main()
