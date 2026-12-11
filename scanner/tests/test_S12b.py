# SPDX-License-Identifier: Apache-2.0
"""Output documents and `scan.py --rules control-1` (package S12b; index design 5.3, 5.6, 5.7, 5.10). Made-up rows,
made-up addresses, tiny made-up pack files in a temp folder and a fake chain only; no network, no real scan. The driver
(discover.py) is used only through `discover_rows`."""
import collections
import contextlib
import hashlib
import importlib.util
import inspect
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import graph  # noqa: E402
import net  # noqa: E402
import rpc  # noqa: E402
import routes  # noqa: E402
import scan  # noqa: E402
from classify import sel  # noqa: E402
from rpc import RpcError  # noqa: E402

BLOCK, BLOCK_HASH, BLOCK_TS = 1000, "0x" + "ab" * 32, 1765000000
P = "eip155:1:"
A, B, C, K, K2 = ("0x" + c * 40 for c in "12345")
TRUE = "0x" + "0" * 63 + "1"


def solc_code(sigs):
    body = bytes.fromhex("608060405260043610600f575f80fd5b5f3560e01c")
    for s in sigs:
        body += b"\x80\x63" + bytes.fromhex(sel(s)[2:]) + b"\x14\x61\x00\x10\x57"
    body += bytes.fromhex("5f80fd")
    meta = b"\xa1\x64solc\x43\x00\x08\x14"
    return "0x" + (body + meta + len(meta).to_bytes(2, "big")).hex()


CONTRACT = solc_code(["name()"])


def _f2():
    """test_F2HEAD (its signed transaction and sender), imported by name from this folder when first needed."""
    if os.path.dirname(os.path.abspath(__file__)) not in sys.path:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import test_F2HEAD
    return test_F2HEAD


class FakeChain:
    """As in test_S12a: code per bare address, accounts are the rest. Every eth_call reverts except a pack's trigger
    call (data `0x0000nnnn`), which answers true. `revert_data` gives "0x" for a revert. `header` False: the block
    is not served. F2: a block read with its transactions holds one transaction signed by test_F2HEAD's made-up
    key, whose sender's nonce (0x7) meets the evidence canary's floor; `canary` is set by scan.Tape and not
    checked here (a fake host, review F3: a client without it leaves an evidence chain in doubt)."""
    canary = None

    def __init__(self, code=None, nonces=None, header=True, chain_id=1, latest=False, number=None, fail_code=()):
        self.code, self.nonces, self.header = code or {}, nonces or {}, header
        self.served = []
        self.latest, self.chain_id, self.number, self.fail_code = latest, chain_id, number, set(fail_code)

    def pin_block(self):
        return BLOCK, BLOCK_TS

    def batch(self, calls):
        return self.send([(m, list(p) + [hex(BLOCK)]) for m, p in calls])

    def revert_data(self, call, tag):
        return None if self.send([("eth_call", [call, tag])])[0] is not None else "0x"

    def send(self, items):
        out = []
        for method, params in items:
            self.served.append((method, json.loads(json.dumps(params))))
            if method == "eth_chainId":
                out.append(hex(self.chain_id))
            elif method == "eth_getBlockByNumber":
                if not self.header:
                    raise RpcError("all endpoints failed: unknown block")
                # F2b review F1: an evidence chain reads blocks below its head (the floor's look-back starts ROW_LAG
                # below it, a row reads its head less ROW_LAG): each served as the block asked for
                asked = params[0] if params[0] != "latest" else hex(BLOCK)
                blk = {"hash": BLOCK_HASH, "number": self.number or asked, "timestamp": hex(BLOCK_TS)}
                if params[1:] == [True]:
                    f2 = _f2()
                    blk["transactions"] = [f2.signed_tx(2, 6, self.chain_id)]
                out.append(blk)
            elif method == "eth_call":
                out.append(TRUE if re.fullmatch(r"0x0000[0-9a-f]{4}", params[0]["data"]) else None)
            elif method == "eth_getCode":
                if params[0] in self.fail_code:
                    raise RpcError("all endpoints failed")
                out.append(self.code.get(params[0], "0x"))
            elif method == "eth_getTransactionCount":
                f2 = _f2()
                out.append(self.nonces.get(params[0], "0x7" if params[0] == f2.SENDER else "0x0"))
            elif method == "eth_getStorageAt":
                out.append("0x" + "0" * 64)
            else:
                raise AssertionError(method)
        return out


SCRIPT_PACK = '''
import json, os
HERE = os.path.dirname(os.path.abspath(__file__))

def _make(n):
    def pattern(ctx):
        with open(os.path.join(HERE, "emit_%d.json" % n)) as f:
            table = json.load(f)
        if ctx["address"] not in table:
            return None
        r = ctx["chain"].send([("eth_call", [{"to": ctx["address"], "data": "0x%08x" % n}, hex(ctx["block"])])])[0]
        return None if r is None else table[ctx["address"]]
    return pattern

PATTERNS = {@N@: _make(@N@)}
'''


def em(edges=()):
    return {"nodes": [], "edges": list(edges), "annotations": {}, "gated_powers": {}, "evidence": [], "requests": []}


def getter_edge(frm, to, power="acts-as", delay=0):
    f, t = P + frm, P + to
    return {"id": graph.edge_id(f, t, power), "from": f, "to": t, "power": power, "via": ["owner()"],
            "delay_seconds": delay, "delay_is_floor": False, "condition": None, "bound": None,
            "power_basis": "default", "evidence": [{"kind": "getter", "at": t, "signature": "owner()", "value": f}],
            "status": "established"}


def slot_edge(frm, to, delay):
    """An EIP-1967 admin slot naming `frm`: a `standard` upgrade edge, so the route counts it (CS 2.3)."""
    f, t = P + frm, P + to
    e = getter_edge(frm, to, "upgrade", delay)
    e.update(id=graph.edge_id(f, t, "upgrade"), via=[], power_basis="standard",
             evidence=[{"kind": "slot", "at": t, "value": f,
                        "slot": "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"}])
    return e


# r1: A owned by C, C owned by key K; A's admin slot names K, with a made-up wait of 1.5 h. r2: B owned by key K2.
TABLES = {1: {A: em([getter_edge(C, A), slot_edge(K, A, 5400)]), C: em([getter_edge(K, C)]),
              B: em([getter_edge(K2, B)])}}
ROWS = [{"row_id": "r1", "name": "Made-up Token One", "category": "stablecoin", "target": P + A,
         "address_source": "https://example.org/one", "doc_urls": [], "web_domains": []},
        {"row_id": "r2", "name": "Made-up Bridge Two", "category": "bridge", "target": P + B,
         "address_source": "https://example.org/two", "doc_urls": [], "web_domains": []}]


def chain():
    return FakeChain(code={A: CONTRACT, B: CONTRACT, C: CONTRACT}, nonces={K: "0x5"})


class Refused(urllib.request.HTTPSHandler):
    """A no-socket https handler (net.EXTRA_HANDLERS) under which every host refuses the connection."""
    no_socket = True

    def https_open(self, req):
        raise urllib.error.URLError(ConnectionRefusedError("made-up refusal"))


class Env:
    """A temp folder with the made-up packs, rows.json, an empty overrides folder and a records folder."""

    def __enter__(self):
        self.dir = tempfile.mkdtemp(prefix="s12b-")
        self.packs = os.path.join(self.dir, "packs")
        os.mkdir(self.packs)
        for n, table in TABLES.items():
            with open(os.path.join(self.packs, "pack_%d.py" % n), "w") as f:
                f.write(SCRIPT_PACK.replace("@N@", str(n)))
            with open(os.path.join(self.packs, "emit_%d.json" % n), "w") as f:
                json.dump(table, f)
        self.rows = os.path.join(self.dir, "rows.json")
        with open(self.rows, "w") as f:
            json.dump(ROWS, f)
        for d in ("overrides", "records"):
            os.mkdir(os.path.join(self.dir, d))
        return self

    def __exit__(self, *exc):
        shutil.rmtree(self.dir)

    def path(self, *p):
        return os.path.join(self.dir, *p)

    def run(self, out, *extra, chain_=None, others=...):   # None: the chain set a live run reads
        argv = [self.rows, "--rules", "control-1", "--out", self.path(out), "--block", str(BLOCK),
                "--records", self.path("records"), "--overrides", self.path("overrides"), "--version", "v-test.1",
                *extra]
        return scan.main(argv, chain=chain_, others={} if others is ... else others, packs_dir=self.packs)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def tree(d):
    return {f: read(os.path.join(d, f)) for f in sorted(os.listdir(d))}


NUM = re.compile(r"(?<![\w.])\d+(?:\.\d+)?(?![\w.])")


class S12bTest(unittest.TestCase):
    # ------------------------------------------------------------- outputs, 5.3 and 5.7
    def test_outputs_written_and_valid(self):
        with Env() as env:
            self.assertEqual(env.run("run-a", chain_=chain()), 0)
            out = env.path("run-a")
            for row in ROWS:
                rid = row["row_id"]
                g = graph.loads(read(os.path.join(out, "graphs", rid + ".json")))
                ann = json.loads(read(os.path.join(out, "annotations", rid + ".json")))
                graph.validate_annotations(ann, g)
                res = json.loads(read(os.path.join(out, "results", rid + ".json")))
                want = routes.results(g, row["target"], False)          # written exactly as routes gives it
                self.assertEqual({k: res[k] for k in want}, want)
                self.assertIs(res["count_default"], False)
                ev = json.loads(read(os.path.join(out, "evidence", rid + ".json")))
                self.assertTrue(ev["evidence"])
                for item in ev["evidence"]:
                    self.assertEqual(item["argv"][0], "cast")
                    self.assertIn(item["outcome"], ("value", "revert", "absent"))
                rec = json.loads(read(env.path("records", rid + ".json")))
                self.assertEqual(rec["row_id"], rid)
                self.assertEqual([(v["version"], v["state"], v["block"], v["scan_run"]) for v in rec["versions"]],
                                 [("v-test.1", "scanned", BLOCK, "run-a")])
            self.assertEqual([f for f in os.listdir(env.path("records")) if f.endswith(".lock")], [])
            summary = json.loads(read(os.path.join(out, "summary.json")))
            self.assertEqual((summary["block"], summary["block_hash"], summary["rules"]), (BLOCK, BLOCK_HASH, "control-1"))
            self.assertEqual([r["row_id"] for r in summary["rows"]], ["r1", "r2"])
            self.assertEqual(summary["failed"], [])

    def test_locked_record_fails_that_row_only(self):
        with Env() as env:
            open(env.path("records", "r2.lock"), "w").close()
            self.assertEqual(env.run("run-b", chain_=chain()), 1)
            self.assertTrue(os.path.exists(env.path("run-b", "graphs", "r1.json")))
            self.assertFalse(os.path.exists(env.path("run-b", "graphs", "r2.json")))
            self.assertFalse(os.path.exists(env.path("records", "r2.json")))
            summary = json.loads(read(env.path("run-b", "summary.json")))
            self.assertEqual([f["row_id"] for f in summary["failed"]], ["r2"])
            self.assertIn("r2.lock", summary["failed"][0]["error"])

    def test_bad_row_id_refused_before_reading(self):
        with Env() as env:
            with open(env.rows, "w") as f:
                json.dump([dict(ROWS[0], row_id="../x")], f)
            c = chain()
            self.assertEqual(env.run("run-c", chain_=c), 1)
            self.assertEqual(c.served, [])
            self.assertFalse(os.path.exists(env.path("run-c", "graphs")))

    # ------------------------------------------------------------- AT-T14 table part
    def test_table_two_lines(self):
        with Env() as env:
            self.assertEqual(env.run("run-d", chain_=chain()), 0)
            md = read(env.path("run-d", "results.md")).splitlines()
            for row in ROWS:
                res = json.loads(read(env.path("run-d", "results", row["row_id"] + ".json")))
                full, lim = res["headline_full"], res["headline_limited"]
                lf = [i for i, line in enumerate(md) if line.startswith("- full power, %s: " % full)
                      and res["powers"][full]["display"] in line and row["row_id"] in md[i - 1]]
                ll = [i for i, line in enumerate(md) if line.startswith("- limited power, %s: " % lim)
                      and res["powers"][lim]["display"] in line]
                self.assertEqual(len(lf), 1, row["row_id"])
                self.assertIn(lf[0] + 1, ll, "the limited headline is the next line")
                self.assertNotIn(row["name"], "\n".join(md))       # row ids only, no names

    def test_numbers_from_data(self):
        with Env() as env:
            self.assertEqual(env.run("run-e", chain_=chain()), 0)
            md = read(env.path("run-e", "results.md"))
            data = "".join(read(env.path("run-e", "results", f)) for f in os.listdir(env.path("run-e", "results")))
            allowed = set(NUM.findall(data))
            self.assertIn("1.5", NUM.findall(md))                  # the made-up owner wait, from the result
            for n in NUM.findall(md):
                self.assertIn(n, allowed, "a number in results.md that no results/ file holds")

    # ------------------------------------------------------------- --record, --replay
    def test_record_then_replay_identical(self):
        with Env() as env:
            self.assertEqual(env.run("a/run", "--record", env.path("fx"), chain_=chain()), 0)
            lines = [json.loads(x) for x in read(env.path("fx", "calls.jsonl")).splitlines()]
            self.assertTrue(lines)
            for x in lines:
                self.assertEqual(sorted(x), ["block", "chain", "method", "outcome", "params", "result"])
                self.assertEqual((x["chain"], x["block"]), ("eip155:1", BLOCK))
            shutil.rmtree(env.path("records"))
            os.mkdir(env.path("records"))
            with mock.patch.object(scan, "Rpc", side_effect=AssertionError("no network in a replay")):
                self.assertEqual(env.run("b/run", "--replay", env.path("fx")), 0)
            for sub in ("graphs", "annotations", "results", "evidence"):
                self.assertEqual(tree(env.path("a", "run", sub)), tree(env.path("b", "run", sub)), sub)

    def test_replay_missing_read_fails_loudly(self):
        with Env() as env:
            self.assertEqual(env.run("live", "--record", env.path("fx"), chain_=chain()), 0)
            lines = read(env.path("fx", "calls.jsonl")).splitlines()
            drop = next(i for i, x in enumerate(lines) if json.loads(x)["method"] == "eth_getTransactionCount")
            with open(env.path("fx", "calls.jsonl"), "w") as f:
                f.write("\n".join(lines[:drop] + lines[drop + 1:]) + "\n")
            shutil.rmtree(env.path("records"))
            os.mkdir(env.path("records"))
            self.assertEqual(env.run("replayed", "--replay", env.path("fx")), 1)
            self.assertFalse(os.path.exists(env.path("replayed", "graphs")), "nothing written, no default filled")
            self.assertEqual(os.listdir(env.path("records")), [])

    # ------------------------------------------------------------- exit 3
    def test_exit_3_when_block_not_served(self):
        with Env() as env:
            c = FakeChain(code={A: CONTRACT}, header=False)
            self.assertEqual(env.run("run-f", chain_=c), 3)
            self.assertFalse(os.path.exists(env.path("run-f", "graphs")))
            self.assertEqual(os.listdir(env.path("records")), [])
            os.makedirs(env.path("empty"))
            open(env.path("empty", "calls.jsonl"), "w").close()
            self.assertEqual(env.run("run-g", "--replay", env.path("empty")), 3)

    def no_head(self, env, live, *extra, stopped=None):
        """scan.py on the chain set a live run reads, no fake chain, while no host answers (live reads off, or on with
        every host refusing through a no-socket handler, or a run already stopped) -> (exit, stdout, stderr). Fresh
        sticky net state."""
        state = {"EXTRA_HANDLERS": [Refused] if live else [], "LOG": env.path("requests.log") if live else None,
                 "_live": live, "_sent": collections.Counter(), "_stopped": stopped, "_limited": set(), "_dropped": {},
                 "_down": collections.Counter()}
        out, err = io.StringIO(), io.StringIO()
        with contextlib.ExitStack() as st:
            for k, v in state.items():
                st.enter_context(mock.patch.object(net, k, v))
            st.enter_context(mock.patch.object(rpc.time, "sleep", lambda s: None))
            st.enter_context(contextlib.redirect_stdout(out))
            st.enter_context(contextlib.redirect_stderr(err))
            code = scan.main([env.rows, "--rules", "control-1", "--out", env.path("run"), *extra, "--records",
                              env.path("records"), "--overrides", env.path("overrides"), "--version", "v-test.1"],
                             packs_dir=env.packs)
        return code, out.getvalue(), err.getvalue()

    def test_exit_3_when_live_reads_are_off(self):
        """Without --live LOG no host is asked: the newest block (of the main chain, or with --block of the other chains
        read at one block) is never given. The only line on stderr says so and how to turn them on (no line per host:
        none was asked); exit 3; nothing written."""
        for extra in ([], ["--block", str(BLOCK)]):
            with self.subTest(extra=extra), Env() as env:
                code, out, err = self.no_head(env, False, *extra)
                self.assertEqual(code, 3)
                self.assertNotIn("Traceback", out + err)
                [last] = err.strip().splitlines()
                self.assertIn("live reads are off", last)
                self.assertIn("--live LOG", last)
                self.assertFalse(os.path.exists(env.path("run")))
                self.assertEqual(os.listdir(env.path("records")), [])

    def test_exit_3_when_every_host_fails(self):
        """Live reads on, every host refuses: no newest block. One line on stderr says no host answered; exit 3; no run
        folder and no record."""
        for extra in ([], ["--block", str(BLOCK)]):
            with self.subTest(extra=extra), Env() as env:
                code, out, err = self.no_head(env, True, *extra)
                self.assertEqual(code, 3)
                self.assertNotIn("Traceback", out + err)
                self.assertIn("no host answered", err.strip().splitlines()[-1])
                self.assertFalse(os.path.exists(env.path("run")))
                self.assertEqual(os.listdir(env.path("records")), [])

    def test_exit_1_when_the_run_is_stopped(self):
        """Live reads on, the run already stopped (a ceiling): no host is asked. The only line on stderr gives the
        stop; exit 1; no run folder and no record."""
        for extra in ([], ["--block", str(BLOCK)]):
            with self.subTest(extra=extra), Env() as env:
                code, out, err = self.no_head(env, True, *extra, stopped="request ceiling reached")
                self.assertEqual(code, 1)
                self.assertNotIn("Traceback", out + err)
                self.assertEqual(err.strip().splitlines(), ["run stopped: request ceiling reached"])
                self.assertFalse(os.path.exists(env.path("run")))
                self.assertEqual(os.listdir(env.path("records")), [])

    # ------------------------------------------------------------- control-0
    def test_control0_unchanged(self):
        want = {"load_list": "0a37b8078642a5771ccb39303661901c7352487d200203a061b7b3c6f3925b15",
                "scan": "4dadf8f5a6d75a63557e823cacd5b1d7caf760e70e0463dd2e6061b451440cde",
                "sort_key": "a5ecd934b2ddc90dd863076332c214c5938c7d9f681134adf48170b9145b90b4",
                "public_share": "eb7fda40279696697551647b4c5e63af06b44407c5325f6b0d204a930d6989ad",
                "cell": "45b360814be7e3325fc22172f3bf134a2472e64d87983e00c07d4c4ef2c3d3e5",
                "ranked": "0c3d398fb37ba120f2e043a9eea74b32ce48edce703f5da1d5327918864dc1fb",
                "markdown": "06321375fdb286ab8f8a406d3ad7de9e3483cd35a8409059d1fe5e559e9e67fc"}
        # hashes of the functions before S12b; markdown's since it says "fewest keys" and "fewer keys" where it said cheapest and cheaper
        for name, h in want.items():
            self.assertEqual(hashlib.sha256(inspect.getsource(getattr(scan, name)).encode()).hexdigest(), h, name)
        for argv in (["list.json", "--rules", "control-0"], ["list.json", "--rules", "control-0", "--depth", "6"]):
            with mock.patch.object(scan, "main_control0") as old:
                scan.main(argv)
            args = old.call_args[0][0]
            self.assertEqual((args.address_list, args.depth, args.out, args.cache), ("list.json", 6, "out", "cache.json"))
        with mock.patch.object(scan, "main_control1") as new, mock.patch.object(scan, "main_control0") as old:
            scan.main(["list.json", "--out", tempfile.mkdtemp()])     # X-02 fix round, point 4: control-1 by default
        self.assertTrue(new.called)
        self.assertFalse(old.called)
        for extra in (["--block", "5"], ["--replay", "x"], ["--record", "x"], ["--logs", "rpc"]):
            with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
                scan.main(["list.json", "--rules", "control-0"] + extra)

EVM = "eip155:8453"      # a made-up evidence chain (read at the newest block)


def line(method, params, result, outcome="value", chain_="eip155:1", block=BLOCK):
    return {"chain": chain_, "block": block, "method": method, "params": params, "result": result, "outcome": outcome}


def write_fx(d, lines_, stamp=True):
    """A fixture set as scan.py --record now writes it: with the X-02 fix round's format stamp (stamp=False: an
    older set, whose `revert` lines replay as no answer)."""
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "calls.jsonl"), "w") as f:
        f.write("".join(json.dumps(x, sort_keys=True) + "\n" for x in lines_))
    path = os.path.join(d, scan.FORMAT_FILE)
    if stamp:
        with open(path, "w") as f:
            json.dump(scan.FIXTURE_FORMAT, f)
    elif os.path.exists(path):
        os.remove(path)


def exit_code(fn):
    with mock.patch("sys.stderr"):
        try:
            fn()
        except SystemExit as e:
            return e.code
    return None


def load_rerun():
    spec = importlib.util.spec_from_file_location("pqs_index_rerun_s12b", os.path.join(ROOT, "index", "rerun.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Inner:
    """A live chain for Tape unit tests: `answers` {(method, json params): result}; `fail` params that raise;
    `batch_fails`: a send of more than one item raises."""

    def __init__(self, answers=None, fail=(), batch_fails=False, data=None):
        self.answers, self.fail, self.batch_fails, self.data, self.sent = answers or {}, fail, batch_fails, data, []

    def send(self, items):
        self.sent.append(items)
        if self.batch_fails and len(items) > 1:
            raise RpcError("batch refused")
        out = []
        for m, p in items:
            if json.dumps(p) in self.fail:
                raise RpcError("all endpoints failed")
            out.append(self.answers.get((m, json.dumps(p))))
        return out

    def revert_data(self, call, tag):
        return self.data


CALL = {"to": A, "data": "0x12345678"}


class S12bReviewTest(unittest.TestCase):
    """The S12b review's findings, one test each (review of 7 December)."""

    def rows(self, env, rows):
        with open(env.rows, "w") as f:
            json.dump(rows, f)

    # ------------------------------------------------------------- 1: a replay never skips a chain
    def test_replay_needs_every_chain(self):
        def ev():
            return FakeChain(chain_id=0x2105, latest=True, nonces={K2: "0x3"})
        with Env() as env:
            self.assertEqual(env.run("a/run", "--record", env.path("fx"), chain_=chain(), others={EVM: ev()}), 0)
            g = graph.loads(read(env.path("a", "run", "graphs", "r2.json")))
            self.assertEqual({n["id"]: n for n in g["nodes"]}[P + K2]["class"], "visible")
            lines_ = read(env.path("fx", "calls.jsonl")).splitlines()
            self.assertTrue(any(json.loads(x)["chain"] == EVM for x in lines_))
            write_fx(env.path("cut"), [json.loads(x) for x in lines_ if json.loads(x)["chain"] != EVM])
            shutil.rmtree(env.path("records"))
            os.mkdir(env.path("records"))
            self.assertEqual(env.run("b/run", "--replay", env.path("cut"), others={EVM: ev()}), 1)
            self.assertFalse(os.path.exists(env.path("b", "run", "graphs")))
            self.assertIn(EVM, json.dumps(json.loads(read(env.path("b", "run", "summary.json")))["missing_reads"]))
            # default chain set (no injected chains): every chain a live run reads is asked for
            self.assertEqual(env.run("c/run", "--replay", env.path("fx"), others=None), 1)
            self.assertEqual(os.listdir(env.path("records")), [])

    # ------------------------------------------------------------- 2: --record never overwrites fixtures
    def test_record_refuses_existing_fixtures(self):
        with Env() as env:
            self.assertEqual(env.run("a/run", "--record", env.path("fx"), chain_=chain()), 0)
            before = read(env.path("fx", "calls.jsonl"))
            for extra in (["--replay", env.path("fx"), "--record", env.path("fx")], ["--record", env.path("fx")],
                          ["--replay", env.path("fx"), "--record", env.path("fx") + "/"]):
                self.assertEqual(exit_code(lambda: env.run("b/run", *extra, chain_=chain())), 2, extra)
                self.assertEqual(read(env.path("fx", "calls.jsonl")), before)
                self.assertFalse(os.path.exists(env.path("b")))
            os.makedirs(env.path("empty"))           # same folder as a replay, without calls.jsonl yet
            write_fx(env.path("fx2"), [json.loads(x) for x in before.splitlines()])
            self.assertEqual(exit_code(lambda: env.run("b/run", "--replay", env.path("fx2"), "--record",
                                                       env.path("fx2"), chain_=chain())), 2)

    # ------------------------------------------------------------- 3: --out must be new
    def test_out_must_be_empty(self):
        with Env() as env:
            for stale in (("summary.json",), ("graphs", "r9.json")):
                os.makedirs(env.path("run", *stale[:-1]), exist_ok=True)
                open(env.path("run", *stale), "w").close()
                self.assertEqual(exit_code(lambda: env.run("run", chain_=chain())), 2, stale)
                shutil.rmtree(env.path("run"))
            self.assertEqual(os.listdir(env.path("records")), [])

    # ------------------------------------------------------------- 4 and recording errors
    def test_live_batch_failure_records_each_answer(self):
        good, bad = ("eth_getCode", [A, hex(BLOCK)]), ("eth_getCode", [B, hex(BLOCK)])
        t = scan.Tape("eip155:1", BLOCK, Inner({(good[0], json.dumps(good[1])): "0x60"}, fail={json.dumps(bad[1])},
                                               batch_fails=True))
        with self.assertRaises(RpcError):
            t.send([good, bad])
        got = {json.dumps(x["params"]): (x["outcome"], x["result"]) for x in t.recorded.values()}
        self.assertEqual(got, {json.dumps([A]): ("value", "0x60"), json.dumps([B]): ("error", None)})
        t = scan.Tape("eip155:1", BLOCK, Inner(fail={json.dumps([B, hex(BLOCK)])}))
        with self.assertRaises(RpcError):
            t.send([bad])
        self.assertEqual([x["outcome"] for x in t.recorded.values()], ["error"])
        t = scan.Tape("eip155:1", BLOCK, Inner())
        t.send([("eth_call", [CALL, hex(BLOCK)])])
        self.assertEqual([(x["outcome"], x["result"]) for x in t.recorded.values()], [("revert", None)])

    def test_error_line_keeps_node_text(self):
        """A failed read keeps the node's text in an optional `error` field, every URL in it cut to
        its host; a replay raises with it; a line without it still loads; the field is refused elsewhere."""
        class Says(Inner):
            def send(self, items):
                raise RpcError("all endpoints failed: https://h.example/SECRETTOKEN/?key=SECRETTOKEN 1 unanswered "
                               "['EVM error: InvalidFEOpcode']")
        bad = ("eth_getCode", [B, hex(BLOCK)])
        t = scan.Tape("eip155:1", BLOCK, Says())
        with self.assertRaises(RpcError):
            t.send([bad])
        line = list(t.recorded.values())[0]
        self.assertEqual(line["error"], "all endpoints failed: h.example 1 unanswered ['EVM error: InvalidFEOpcode']")
        with tempfile.TemporaryDirectory() as d:
            old = dict(line, params=[A])
            del old["error"]
            with open(os.path.join(d, "calls.jsonl"), "w") as f:
                f.write(json.dumps(line) + "\n" + json.dumps(old) + "\n")
            fx = scan.load_fixtures([d])[0]
            with self.assertRaisesRegex(RpcError, "InvalidFEOpcode"):
                scan.Tape("eip155:1", BLOCK, None, fx).send([bad])
            with self.assertRaisesRegex(RpcError, "every endpoint$"):
                scan.Tape("eip155:1", BLOCK, None, fx).send([("eth_getCode", [A, hex(BLOCK)])])
        for wrong in (dict(line, error=7), dict(line, outcome="value", result="0x60")):
            self.assertFalse(scan._check_line(wrong))

    def test_keyed_url_in_error_text_never_written(self):
        """A node that echoes a keyed URL (with or without its scheme) leaves only the host in
        calls.jsonl and in every file a recording run and its replay write."""
        key = "SECRETTOKEN"

        class Echo(FakeChain):
            def send(self, items):
                if any(m == "eth_getCode" and p[0] == A for m, p in items):
                    raise RpcError("all endpoints failed: some-name.quiknode.pro: 403 for https://some-name.quiknode"
                                   ".pro/%s/?apikey=%s; node said some-name.quiknode.pro/%s/" % (key, key, key))
                return super().send(items)
        with Env() as env:
            env.run("live", "--record", env.path("fx"), chain_=Echo(code={A: CONTRACT, B: CONTRACT, C: CONTRACT},
                                                                   nonces={K: "0x5"}))
            lines = [json.loads(x) for x in read(env.path("fx", "calls.jsonl")).splitlines()]
            said = [x["error"] for x in lines if x.get("error") and "403" in x["error"]]
            self.assertTrue(said)
            self.assertTrue(all("some-name.quiknode.pro" in x for x in said))
            env.run("replayed", "--replay", env.path("fx"))
            written = [os.path.join(r, f) for top in ("live", "replayed", "fx", "records")
                       for r, _, fs in os.walk(env.path(top)) for f in fs]
            self.assertTrue(written)
            for f in written:
                with open(f, "rb") as fh:
                    text = fh.read()
                self.assertNotIn(key.encode(), text, f)
                self.assertNotIn(b"some-name.quiknode.pro/", text, f)

    def test_private_key_redacted_in_any_shape(self):
        """add_private keeps each private URL's key parts (rpc.SECRETS); a node echoing the key bare,
        with a scheme, without one, or in a query string leaves "[key]" or the host only, in no file and on neither
        stdout nor stderr. Also the limit reason rpc gives net's request log."""
        key = "Zq7KEYpart9x"
        lists = [us for _, _, us in rpc.CHAINS.values()] + [us for _, us in rpc.EVIDENCE.values()]
        saved = [list(us) for us in lists]
        echo = ("all endpoints failed: some-name.quiknode.pro: bare %s; https://some-name.quiknode.pro/%s/; "
                "some-name.quiknode.pro/%s; https://h.example/x?token=%s&n=1" % (key, key, key, key))

        class Echo(FakeChain):
            def send(self, items):
                if any(m == "eth_getCode" and p[0] == A for m, p in items):
                    raise RpcError(echo)
                return super().send(items)
        out, err = io.StringIO(), io.StringIO()
        try:
            with Env() as env, mock.patch.object(rpc, "SECRETS", set()):
                with open(env.path("endpoints"), "w") as f:
                    f.write("ethereum https://some-name.quiknode.pro/%s/\n" % key)
                rpc.add_private(env.path("endpoints"))
                self.assertEqual(rpc.SECRETS, {key})
                self.assertNotIn(key, rpc._rate_limited({"code": -1, "message": "rate limit: " + echo}))
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    env.run("live", "--record", env.path("fx"),
                            chain_=Echo(code={A: CONTRACT, B: CONTRACT, C: CONTRACT}, nonces={K: "0x5"}))
                    env.run("replayed", "--replay", env.path("fx"))
                lines = [json.loads(x) for x in read(env.path("fx", "calls.jsonl")).splitlines()]
                said = [x["error"] for x in lines if x.get("error") and "bare" in x["error"]]
                self.assertTrue(said)
                self.assertTrue(all("bare [key]" in x and "some-name.quiknode.pro" in x for x in said), said)
                written = [os.path.join(r, f) for top in ("live", "replayed", "fx", "records")
                           for r, _, fs in os.walk(env.path(top)) for f in fs]
                self.assertTrue(written)
                for f in written:
                    with open(f, "rb") as fh:
                        self.assertNotIn(key.encode(), fh.read(), f)
        finally:
            for us, was in zip(lists, saved):
                us[:] = was
        self.assertNotIn(key, out.getvalue() + err.getvalue())

    # ------------------------------------------------------------- 5: interrupts and --values
    def test_interrupt_leaves_summary(self):
        with Env() as env:
            real = routes.results
            calls = []

            def results(*a):
                calls.append(a)
                if len(calls) == 2:
                    raise KeyboardInterrupt()
                return real(*a)
            with mock.patch.object(routes, "results", results), self.assertRaises(KeyboardInterrupt):
                env.run("run", chain_=chain())
            summary = json.loads(read(env.path("run", "summary.json")))
            self.assertIn("KeyboardInterrupt", summary["error"])
            self.assertEqual([r["state"] for r in summary["rows"]], ["scanned", "not-reached"])
            self.assertFalse(os.path.exists(env.path("records", "r2.json")))

    def test_values_read_before_any_record(self):
        with Env() as env:
            with mock.patch.object(scan, "Rpc", side_effect=RpcError("all endpoints failed")):
                self.assertEqual(env.run("run", "--values", chain_=chain()), 1)
            self.assertEqual(os.listdir(env.path("records")), [])
            self.assertFalse(os.path.exists(env.path("run", "graphs")))
            self.assertIn("values", json.loads(read(env.path("run", "summary.json")))["error"])

    # ------------------------------------------------------------- 6: no host path; replays are byte-identical
    def test_replays_identical_and_no_host_path(self):
        with Env() as env:
            self.assertEqual(env.run("live", "--record", env.path("x", "fx-one"), chain_=chain()), 0)
            shutil.copytree(env.path("x", "fx-one"), env.path("y", "fx-two"))       # any folder name, same bytes
            for side, fx in (("x", "fx-one"), ("y", "fx-two")):
                shutil.rmtree(env.path("records"))
                os.mkdir(env.path("records"))
                self.assertEqual(env.run(side + "/run", "--replay", env.path(side, fx)), 0)
            self.assertIs(json.loads(read(env.path("x", "run", "summary.json")))["replay"], True)
            a, b = env.path("x", "run"), env.path("y", "run")
            for sub in ("", "graphs", "annotations", "results", "evidence"):
                ta = {f: read(os.path.join(a, sub, f)) for f in os.listdir(os.path.join(a, sub))
                      if os.path.isfile(os.path.join(a, sub, f))}
                tb = {f: read(os.path.join(b, sub, f)) for f in os.listdir(os.path.join(b, sub))
                      if os.path.isfile(os.path.join(b, sub, f))}
                self.assertEqual(ta, tb, sub or "top")
            self.assertNotIn(env.dir, read(os.path.join(a, "summary.json")))
            shutil.rmtree(env.path("records"))
            os.mkdir(env.path("records"))
            open(env.path("records", "r2.lock"), "w").close()
            env.run("z/run", "--replay", env.path("x", "fx-one"))
            for f in ("summary.json", "results.md"):
                text = read(env.path("z", "run", f))
                self.assertIn("r2.lock", text)
                self.assertNotIn(env.dir, text)
                self.assertNotIn(os.path.realpath(env.dir), text)

    # ------------------------------------------------------------- 7: the review lane reads the evidence file
    def evidence_docs(self, env):
        self.assertEqual(env.run("run", chain_=chain()), 0)
        return [json.loads(read(env.path("run", "evidence", r["row_id"] + ".json"))) for r in ROWS]

    @unittest.skipUnless(os.path.exists(os.path.join(ROOT, "index", "rerun.py")), "needs index/rerun.py")
    def test_evidence_passes_rerun_checks(self):
        """Zero items refused by index/rerun.py's own checks, over the evidence file scan.py writes."""
        rerun = load_rerun()
        with Env() as env:
            for doc in self.evidence_docs(env):
                self.assertEqual(rerun._precheck(doc, "cast 1.8.7", set()), [])

    REVERT = re.compile(r'Error: server returned an error response: error code 3: execution reverted'
                        r'(, data: "0x[0-9a-f]*")?')

    @unittest.skipUnless(os.path.exists(os.path.join(ROOT, "index", "rerun.py")), "needs index/rerun.py")
    def test_evidence_differs_only_in_known_ways(self):
        """scan.py writes discover.py's records as they are; rerun.py recomputes them. Where the two could part,
        the shape they must share is written here, each with its reason (S12a records, cmd-1)."""
        rerun = load_rerun()
        with Env() as env:
            for doc in self.evidence_docs(env):
                for x in doc["evidence"]:
                    # cmd.outcome reads the exit: 1 for a revert (cast's node error), 0 for every answer
                    self.assertEqual(x["exit"], 1 if x["outcome"] == "revert" else 0, x["argv"])
                    if x["outcome"] == "revert":   # cast's own line, with the revert data where the record held it
                        self.assertRegex(x["output"], "^%s$" % self.REVERT.pattern)
                    if x["argv"][1] in ("code", "nonce"):   # cmd-1 pins the block with -B; -b is refused there
                        self.assertIn("-B", x["argv"])
                        self.assertNotIn("-b", x["argv"])
                self.assertEqual(rerun._precheck(doc, "cast 1.8.7", set()), [])

    # ------------------------------------------------------------- 8 and the fixture line check
    def test_fixture_lines_checked(self):
        good = line("eth_getCode", [A], "0x")
        bad = [dict(good, outcome="value", result=None), dict(good, outcome="maybe"), dict(good, method="eth_sendRawTransaction"),
               dict(good, extra=1), dict(good, block="0x3e8"), dict(good, outcome="revert", result=None),
               dict(good, method="eth_call", outcome="error", result="0x")]
        with tempfile.TemporaryDirectory() as d:
            for x in bad:
                write_fx(d, [x])
                with self.assertRaises(ValueError, msg=x):
                    scan.load_fixtures([d])
            write_fx(d, [good])
            scan.load_fixtures([d])
        with Env() as env:
            write_fx(env.path("fx"), [bad[0]])
            self.assertEqual(env.run("run", "--replay", env.path("fx")), 1)

    def test_fixture_merging(self):
        rv, data = line("eth_call", [CALL], None, "revert"), line("eth_call", [CALL], "0xdead", "revert")
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            for first, second in ((rv, data), (data, rv)):           # the revert data is kept either way
                write_fx(d1, [first])
                write_fx(d2, [second])
                fx, _ = scan.load_fixtures([d1, d2])
                self.assertEqual(list(fx.values())[0]["result"], "0xdead")
            write_fx(d1, [line("eth_getCode", [A], "0x60")])
            write_fx(d2, [line("eth_getCode", [A], "0x61")])
            with self.assertRaises(ValueError):
                scan.load_fixtures([d1, d2])
            write_fx(d2, [line("eth_call", [CALL], "0x01")])
            write_fx(d1, [rv])
            with self.assertRaises(ValueError):
                scan.load_fixtures([d1, d2])

    def test_tape_replay_rules(self):
        fx = {}
        for x in (line("eth_getCode", [A], None, "error"), line("eth_getCode", [B], "0x60"),
                  line("eth_call", [CALL], None, "revert")):
            fx[scan._fkey(x["chain"], x["block"], x["method"], x["params"])] = x
        t = scan.Tape("eip155:1", BLOCK, None, fx)
        with self.assertRaises(RpcError):                             # a recorded failure replays as one
            t.send([("eth_getCode", [A, hex(BLOCK)])])
        self.assertEqual(t.send([("eth_getCode", [B, hex(BLOCK)])]), ["0x60"])
        for item in (("eth_getCode", [B, hex(BLOCK + 1)]),):           # the block is in the key
            with self.assertRaises(scan.MissingRead):
                t.send([item])
        with self.assertRaises(scan.MissingRead):                     # so is the chain
            scan.Tape("eip155:5", BLOCK, None, fx).send([("eth_getCode", [B, hex(BLOCK)])])
        with self.assertRaises(scan.MissingRead):                     # a revert recorded without its data
            t.revert_data(CALL, hex(BLOCK))
        live = scan.Tape("eip155:1", BLOCK, Inner(data="0xabcd"), fx)  # ... is asked live when a chain is there
        self.assertEqual(live.revert_data(CALL, hex(BLOCK)), "0xabcd")
        self.assertEqual([(x["outcome"], x["result"]) for x in live.recorded.values()], [("revert", "0xabcd")])
        plain = scan.Tape("eip155:1", BLOCK, Inner({("eth_call", json.dumps([CALL, hex(BLOCK)])): "0x01"}), fx)
        self.assertIsNone(plain.revert_data(CALL, hex(BLOCK)))      # no revert: the answer itself is recorded
        self.assertEqual([(x["outcome"], x["result"]) for x in plain.recorded.values()], [("value", "0x01")])
        self.assertEqual(len(t.missing), 2)       # the newer block and the revert data

    # ------------------------------------------------------------- rows
    def test_rows_refused_before_reading(self):
        for bad in ([ROWS[0], dict(ROWS[1], row_id="r1")], [dict(ROWS[0], target=P + "0x" + "AB" * 20)],
                    [dict(ROWS[0], target="eip155:1:" + A[:-2])], [ROWS[0], dict(ROWS[1], target="eip155:5:" + B)]):
            with Env() as env:
                self.rows(env, bad)
                c = chain()
                self.assertEqual(env.run("run", chain_=c), 1)
                self.assertEqual(c.served, [])
                self.assertFalse(os.path.exists(env.path("run")))

    # ------------------------------------------------------------- exit 3 parts
    def test_header_number_and_target_code(self):
        for c in (FakeChain(code={A: CONTRACT}, number=hex(BLOCK + 1)), FakeChain(code={A: CONTRACT}, fail_code={A})):
            with Env() as env:
                self.assertEqual(env.run("run", chain_=c), 3)
                self.assertFalse(os.path.exists(env.path("run", "graphs")))

    def test_other_chain_at_two_blocks_refused(self):
        with Env() as env:
            self.assertEqual(env.run("a/run", "--record", env.path("fx"), chain_=chain()), 0)
            lines_ = [json.loads(x) for x in read(env.path("fx", "calls.jsonl")).splitlines()]
            lines_ += [line("eth_getCode", [K], "0x", chain_="eip155:56", block=7),
                       line("eth_getCode", [K], "0x", chain_="eip155:56", block=8)]
            write_fx(env.path("fx2"), lines_)
            shutil.rmtree(env.path("records"))
            os.mkdir(env.path("records"))
            self.assertEqual(env.run("b/run", "--replay", env.path("fx2"),
                                     others={"eip155:56": FakeChain(chain_id=56)}), 1)
            self.assertFalse(os.path.exists(env.path("b", "run")))      # refused before anything is read
            self.assertEqual(os.listdir(env.path("records")), [])

    # ------------------------------------------------------------- overrides
    @unittest.skipUnless(os.path.exists(os.path.join(ROOT, "index", "cmd.py")), "needs index/cmd.py")
    def test_override_checks(self):
        for doc in ({"row_id": "r1", "add_reasons": [], "add_edges": [], "remove_edges": []},
                    {"row_id": "r2", "add_reasons": [], "add_edges": []}):
            with Env() as env:
                with open(env.path("overrides", "r1.json"), "w") as f:
                    json.dump(doc, f)
                self.assertEqual(env.run("run", chain_=chain()), 1)
                summary = json.loads(read(env.path("run", "summary.json")))
                self.assertEqual([f["row_id"] for f in summary["failed"]], ["r1"])
                self.assertIn("override refused", summary["failed"][0]["error"])
                self.assertFalse(os.path.exists(env.path("run", "graphs", "r1.json")))
                self.assertTrue(os.path.exists(env.path("run", "graphs", "r2.json")))

    def test_override_without_index_cmd(self):
        """A folder without index/cmd.py: a row with an override file fails with an error that says so, every
        time (no half-loaded module is left behind), and the other row still runs."""
        doc = {"row_id": "r1", "add_reasons": [], "add_edges": []}
        empty = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, empty)
        saved = sys.modules.pop("pqs_index_cmd", None)
        self.addCleanup(lambda: sys.modules.__setitem__("pqs_index_cmd", saved) if saved
                        else sys.modules.pop("pqs_index_cmd", None))
        with mock.patch.object(scan, "ROOT", empty):
            for _ in range(2):
                with Env() as env:
                    with open(env.path("overrides", "r1.json"), "w") as f:
                        json.dump(doc, f)
                    self.assertEqual(env.run("run", chain_=chain()), 1)
                    summary = json.loads(read(env.path("run", "summary.json")))
                    self.assertEqual(summary["failed"], [{"row_id": "r1", "error": "override refused: index/cmd.py "
                                                          "is not in this folder, so overrides cannot be used"}])
                    self.assertTrue(os.path.exists(env.path("run", "graphs", "r2.json")))

    # ------------------------------------------------------------- flags
    def test_flag_refusals(self):
        with Env() as env:
            write_fx(env.path("fx"), [])
            for extra in (["--replay", env.path("fx"), "--values"], ["--replay", env.path("fx"), "--bundles"],
                          ["--replay", env.path("fx"), "--logs", "blockscout"], ["--refresh"], ["--cache", "c.json"]):
                self.assertEqual(exit_code(lambda: env.run("run", *extra)), 2, extra)
            argv = [env.rows, "--rules", "control-1", "--out", env.path("run"), "--replay", env.path("fx")]
            self.assertEqual(exit_code(lambda: scan.main(argv)), 2)          # --replay needs --block
            self.assertFalse(os.path.exists(env.path("run")))

    # ------------------------------------------------------------- the two failure exits
    def test_discovery_error_exit(self):
        import discover
        with Env() as env:
            with mock.patch.object(discover, "discover_rows", side_effect=ValueError("made-up failure")):
                self.assertEqual(env.run("run", chain_=chain()), 1)
            self.assertFalse(os.path.exists(env.path("run", "graphs")))
            self.assertEqual(os.listdir(env.path("records")), [])
            self.assertIn("made-up failure", json.loads(read(env.path("run", "summary.json")))["error"])

    def test_missing_read_exit(self):
        with Env() as env:
            write_fx(env.path("fx"), [line("eth_getBlockByNumber", [hex(BLOCK), False],
                                           {"hash": BLOCK_HASH, "number": hex(BLOCK), "timestamp": hex(BLOCK_TS)}),
                                      line("eth_getCode", [A], CONTRACT)])
            self.assertEqual(env.run("run", "--replay", env.path("fx")), 1)
            summary = json.loads(read(env.path("run", "summary.json")))
            self.assertTrue(summary["missing_reads"])
            self.assertFalse(os.path.exists(env.path("run", "graphs")))
            self.assertEqual(os.listdir(env.path("records")), [])



class S12bRetestTest(unittest.TestCase):
    """The S12b retest's notes (one cleaner, interrupts, folder names) and the guards its mutants found bare."""

    SECRET = "https://made-up-user:pw@rpc.example.test:8545/v2/MADEUPKEY?key=MADEUPKEY"
    HOME = "/Users/made-up-person/work/r2.lock"

    def assertClean(self, text):
        for bad in ("MADEUPKEY", "made-up-user", "made-up-person", "/v2", "8545"):
            self.assertNotIn(bad, text)

    def test_clean(self):
        self.assertEqual(scan._clean("x %s y" % self.SECRET), "x https://rpc.example.test y")
        self.assertEqual(scan._clean("at %s." % self.HOME[:-1]), "at r2.loc.")
        self.assertEqual(scan._clean("open C:\\Made\\up\\calls.jsonl"), "open calls.jsonl")
        self.assertEqual(scan._clean("x \\\\madehost\\share\\f.txt"), "x f.txt")
        self.assertEqual(scan._clean("eip155:1 block 3: 1/2 (CS 6)"), "eip155:1 block 3: 1/2 (CS 6)")

    def test_log_and_row_errors_cleaned(self):
        import discover
        real_d, real_r = discover.discover_rows, routes.results

        def disc(*a, **kw):
            got = real_d(*a, **kw)
            got["log"].append("read failed at x: code (%s %s)" % (self.SECRET, self.HOME))
            return got

        def res(g, target, *a):
            if target.endswith(B[2:]):
                raise ValueError("bound refused by %s at %s" % (self.SECRET, self.HOME))
            return real_r(g, target, *a)
        with Env() as env:
            with mock.patch.object(discover, "discover_rows", disc), mock.patch.object(routes, "results", res):
                self.assertEqual(env.run("run", chain_=chain()), 1)
            for f in ("summary.json", "results.md"):
                text = read(env.path("run", f))
                self.assertClean(text)
                self.assertNotIn(env.dir, text)
            summary = json.loads(read(env.path("run", "summary.json")))
            self.assertIn("https://rpc.example.test r2.lock", summary["log"][-1])
            self.assertEqual(summary["failed"][0]["error"], "ValueError: bound refused by https://rpc.example.test at r2.lock")
            self.assertFalse(os.path.exists(env.path("records", "r2.json")))

    def test_failed_row_leaves_no_file(self):
        real = graph.write_atomic
        for exc in (OSError("disk full"), KeyboardInterrupt()):
            def wa(path, text):
                if path.endswith(os.path.join("results", "r2.json")):
                    raise exc
                return real(path, text)
            with Env() as env:
                with mock.patch.object(graph, "write_atomic", wa):
                    if isinstance(exc, Exception):
                        self.assertEqual(env.run("run", chain_=chain()), 1)
                    else:
                        with self.assertRaises(KeyboardInterrupt):
                            env.run("run", chain_=chain())
                for sub in ("graphs", "annotations", "results", "evidence"):
                    self.assertFalse(os.path.exists(env.path("run", sub, "r2.json")), (exc, sub))
                self.assertTrue(os.path.exists(env.path("run", "graphs", "r1.json")))
                self.assertFalse(os.path.exists(env.path("records", "r2.json")))
                self.assertTrue(os.path.exists(env.path("run", "summary.json")))

    def test_interrupted_recording_keeps_reads(self):
        import discover

        def disc(c, rows, **kw):
            c.send([("eth_getCode", [C, hex(BLOCK)])])
            raise KeyboardInterrupt()
        with Env() as env:
            with mock.patch.object(discover, "discover_rows", disc), self.assertRaises(KeyboardInterrupt):
                env.run("run", "--record", env.path("fx"), chain_=chain())
            got = [json.loads(x) for x in read(env.path("fx", "calls.jsonl")).splitlines()]
            self.assertIn(("eth_getCode", [C]), [(x["method"], x["params"]) for x in got])
            self.assertEqual(os.listdir(env.path("records")), [])

    def test_record_folder_name_not_stored(self):
        with Env() as env:
            for side, fx in (("x", "rec-one"), ("y", "rec-two")):
                shutil.rmtree(env.path("records"))
                os.mkdir(env.path("records"))
                self.assertEqual(env.run(side + "/run", "--record", env.path(side, fx), chain_=chain()), 0)
            a, b = read(env.path("x", "run", "summary.json")), read(env.path("y", "run", "summary.json"))
            self.assertEqual(a, b)
            self.assertIs(json.loads(a)["record"], True)

    def test_unknown_block_reads_nothing(self):
        inner = Inner()
        t = scan.Tape("eip155:5", None, inner, {})
        with self.assertRaises(scan.MissingRead):
            t.send([("eth_getBalance", [K, "latest"])])
        self.assertEqual(inner.sent, [])

    def test_cli_replay_reads_every_default_chain(self):
        """No chains passed: the offline run asks for every chain `_other_chains` names, as a live run would."""
        def ev():
            return FakeChain(chain_id=0x2105, latest=True, nonces={K2: "0x3"})
        chains = {"made-up-main": (1, "made-up", ["https://main.example.test"])}
        evidence = {"made-up-evidence": (0x2105, ["https://evidence.example.test"])}
        with Env() as env, mock.patch.object(scan, "CHAINS", chains), mock.patch.object(scan, "EVIDENCE", evidence):
            self.assertEqual(env.run("a/run", "--record", env.path("fx"), chain_=chain(), others={EVM: ev()}), 0)
            lines_ = [json.loads(x) for x in read(env.path("fx", "calls.jsonl")).splitlines()]
            write_fx(env.path("cut"), [x for x in lines_ if x["chain"] != EVM])
            for fx, code in (("fx", 0), ("cut", 1)):
                shutil.rmtree(env.path("records"))
                os.mkdir(env.path("records"))
                self.assertEqual(env.run(fx + "/run", "--replay", env.path(fx), others=None), code, fx)
            self.assertEqual(read(env.path("fx", "run", "results", "r2.json")),     # K2 seen on the evidence chain
                             read(env.path("a", "run", "results", "r2.json")))


if __name__ == "__main__":
    unittest.main()
