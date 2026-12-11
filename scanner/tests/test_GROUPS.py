# SPDX-License-Identifier: Apache-2.0
"""Short readings, part 1 (package GROUPS; design 9, as fixed by 13 and 14): the driver exposure-scanner/r2run.py,
`r2.py sum`, the pre-run file check, and the cache condition (14.2).

Every reading, replay and compare runs in-process through the driver's run_child seam (13 F9): scan.py's and r2.py's
main(), each with the fresh net state a new process has, on test_XNET3's no-socket fake hosts (the main chain holds
test_live_run_plan's contracts; each operator set's hosts can be given their own head and block hashes). The driver's
own reads go through net.py to the same fakes. Its clock and sleep are injected. Two small Popen tests use stub
children that open no socket: two readings run side by side and SIGINT reaches both; a child past its bound gets
SIGINT then SIGKILL. Part 2: test 1 (`--max-seconds`, net's time bound, on an injected clock), the timed parts of
tests 3 and 4, and a timed-out reading end to end. Each in-process child's net clock is frozen unless a test gives it
one, so no test reads the wall clock. Side by side is shown with stub children only: in-process readings run one after
the other. The rehearsal (test 11) is tests/test_live_run_plan.py.

Run: PYTHONPATH=<project>/tools/nonet python3 tests/test_GROUPS.py
"""
import builtins
import collections
import contextlib
import hashlib
import io
import json
import os
import py_compile
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCANNER = os.path.join(ROOT, "exposure-scanner")
sys.path.insert(0, SCANNER)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import net  # noqa: E402
import r2  # noqa: E402
import r2run  # noqa: E402
import rpc  # noqa: E402
import scan  # noqa: E402
import test_S12b as s12b  # noqa: E402
import test_XBATCH as xb  # noqa: E402
import test_F2HEAD as f2  # noqa: E402
import test_XNET3 as x3  # noqa: E402
import test_live_run_plan as lp  # noqa: E402

OPS_A, OPS_B = lp.FILL["{OPS_A}"], lp.FILL["{OPS_B}"]
SIDE = {h: "a" if rpc.operator("https://" + h) in OPS_A.split(",") else "b" for h in lp.MAIN_HOSTS}
FRESH = lambda: {"EXTRA_HANDLERS": [x3.Fake], "LOG": None, "_live": False, "_sent": collections.Counter(),  # noqa
                 "_stopped": None, "_limited": set(), "_dropped": {}, "MAX_TOTAL": 200, "MAX_PER_HOST": 100,
                 "_deadline": None, "_bound": None, "_clock": lambda: 0.0,
                 "_down": collections.Counter(), "_held": None}
LAG = 2
# the driver's own requests: one batch from each set, every host of the set's operators tried twice at most
ASK = sum(r2run.TRIES * len(rpc.chosen(rpc.ENDPOINTS, o.split(","))) for o in (OPS_A, OPS_B))


def bhash(n, salt=""):
    return "0x" + hashlib.sha256(("%d%s" % (n, salt)).encode()).hexdigest()


class World:
    """The main chain: one head (set b may lag behind), block hashes per set, and methods a set does not answer."""

    def __init__(self):
        self.head, self.behind, self.hashes, self.down = 5000, {"a": 0, "b": 0}, {"a": {}, "b": {}}, set()


class Chain(xb.Node):
    def __init__(self, world, side):
        super().__init__(lp.CONTRACTS)
        self.world, self.side = world, side

    def answer(self, m, p):
        w = self.world
        if m == "eth_blockNumber":
            return hex(w.head - w.behind[self.side])
        if m == "eth_getBlockByNumber":
            n = int(p[0], 16)
            return {"number": hex(n), "hash": w.hashes[self.side].get(n, bhash(n)), "timestamp": hex(s12b.BLOCK_TS + n)}
        return super().answer(m, p)

    def serve(self, payload):
        if any((self.side, x["method"]) in self.world.down for x in payload):
            return x3.item_error(-32000, "not served")(payload)
        return super().serve(payload)


class Evidence(f2.Moving):
    """An evidence chain's node (F2): test_F2HEAD's moving head and signed transaction, with this chain's id; its
    head is never older than the main block unless a test sets ts0. `short`: after each head read it holds only the
    newest ROW_LAG + 1 blocks (F2b review F4: a row reads at its head less ROW_LAG while that block is held, and the
    oldest block a row read at is gone when the reading ends)."""

    def __init__(self, cid, **kw):
        tx = f2.signed_tx(2, 6, chain_id=cid)
        kw["txs"] = kw.get("txs") or (lambda b: [f2.SYSTEM, tx])
        super().__init__(**kw)
        self.cid, self.ts0 = cid, s12b.BLOCK_TS + 10 ** 6

    short = False         # a short history: the newest ROW_LAG + 1 blocks only

    def __call__(self, payload):
        kind, out = super().__call__(payload)
        if self.short and any(p["method"] == "eth_getBlockByNumber" and p["params"][0] == "latest" for p in payload):
            self.oldest = self.n - scan.ROW_LAG
        ids = {p["id"] for p in payload if p["method"] == "eth_chainId"}
        return kind, [dict(o, result=hex(self.cid)) if o["id"] in ids else o for o in out]


EVIDENCE = {net.host(u): cid for cid, urls in scan.EVIDENCE.values() for u in urls}


def serve(world):
    x3.SERVE.clear()
    x3.SERVE.update({h: lp.other_node(c) for h, c in lp.OTHER.items()})
    nodes = {c: Evidence(c) for c in set(EVIDENCE.values())}
    x3.SERVE.update({h: nodes[c] for h, c in EVIDENCE.items()})
    chains = {s: Chain(world, s) for s in "ab"}
    x3.SERVE.update({h: chains[SIDE[h]].serve for h in lp.MAIN_HOSTS})


class Clock:
    def __init__(self):
        self.t, self.slept = 1000.0, []

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.slept.append(s)
        self.t += s


class Done:
    """A finished child, for the driver's wait loop."""
    pid = None

    def __init__(self, code):
        self.returncode = code

    def poll(self):
        return self.returncode

    def send_signal(self, s):
        pass

    def kill(self):
        pass


def flag(args, name):
    return args[args.index(name) + 1] if name in args else None


def stepping(step):
    """A net clock that moves `step` seconds each time it is read (once at the start, once per request)."""
    t = [0]

    def clock():
        t[0] += step
        return t[0]
    return clock


def in_process(argv, console=None, clock=None):
    """One child, as its own process would run it: scan.py or r2.py main() with fresh net state. -> exit code."""
    i = next(i for i, w in enumerate(argv) if w.endswith(".py"))
    name, args = os.path.basename(argv[i]), list(argv[i + 1:])
    out = io.StringIO()
    with contextlib.ExitStack() as st:
        for k, v in dict(FRESH(), **({"_clock": clock} if clock else {})).items():
            st.enter_context(mock.patch.object(net, k, v))
        st.enter_context(mock.patch.object(rpc, "OPERATORS", None))
        st.enter_context(mock.patch.object(rpc.time, "sleep", lambda s: None))
        st.enter_context(contextlib.redirect_stdout(out))
        st.enter_context(contextlib.redirect_stderr(out))
        try:
            code = {"scan.py": scan.main, "r2.py": r2.main}[name](args)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
        except Exception as exc:                  # a child that crashed
            out.write("crashed: %r\n" % exc)
            code = 1
    if console:
        with open(console, "a") as f:
            f.write(out.getvalue())
    return code


class Hang:
    """A child that never ends by itself (a stuck reading): each poll moves the driver's clock on 100 s; SIGINT is
    ignored, SIGKILL ends it."""
    pid = None

    def __init__(self, clock):
        self.clock, self.returncode, self.signals = clock, None, []

    def poll(self):
        self.clock.t += 100
        return self.returncode

    def send_signal(self, s):
        self.signals.append(s)

    def kill(self):
        self.signals.append(signal.SIGKILL)
        self.returncode = -signal.SIGKILL


class Seam:
    """r2run.run_child for tests: in-process, one child after the other. `before` hooks may change a child's
    arguments (a test's planted fault); `after` hooks run when it has ended. A live reading moves the clock on by
    `step` and the head by one block. `net_clock(args)` may give a child its own net clock; a reading named in `hang`
    is not run and never ends by itself."""

    def __init__(self, clock, world):
        self.clock, self.world, self.step = clock, world, 10
        self.calls, self.before, self.after, self.hang, self.net_clock = [], [], [], set(), lambda args: None

    def __call__(self, argv, console):
        i = next(i for i, w in enumerate(argv) if w.endswith(".py"))
        args = list(argv[i + 1:])
        secs = flag(args, "--max-seconds")
        for h in self.before:
            args = h(argv, args) or args
        if "--live" in args and reading(args) in self.hang:
            h = Hang(self.clock)
            self.calls.append({"argv": list(argv), "args": args, "max_seconds": secs, "code": None, "hang": h})
            return h
        code = in_process(argv[:i + 1] + args, console, self.net_clock(args))
        self.calls.append({"argv": list(argv), "args": args, "max_seconds": secs, "code": code})
        if "--live" in args:
            self.clock.t += self.step
            self.world.head += 1
        for h in self.after:
            h(argv, args)
        return Done(code)


def reading(args):
    """'g002-1-a' for a live reading's or replay's arguments, else None."""
    out = flag(args, "--out")
    return os.path.basename(out) if out else None


def write_tree(root, extra=None):
    """A made-up project: a few scanner files and tools/accepted.sha256 listing them, plus an exempt cache."""
    files = dict({"exposure-scanner/scan.py": "# scan\n", "exposure-scanner/r2.py": "# r2\n",
                  "exposure-scanner/r2run.py": "# driver\n", "exposure-scanner/patterns/pack.py": "# pack\n",
                  "spec/control/t.json": "{}\n"}, **(extra or {}))
    for rel, text in files.items():
        os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
        with open(os.path.join(root, rel), "w") as f:
            f.write(text)
    os.makedirs(os.path.join(root, "tools"), exist_ok=True)
    with open(os.path.join(root, "tools", "accepted.sha256"), "w") as f:
        f.writelines("%s  %s\n" % (hashlib.sha256(t.encode()).hexdigest(), r) for r, t in sorted(files.items()))
    with open(os.path.join(root, "exposure-scanner", "cache.json"), "w") as f:      # exempt (r2.CACHES)
        f.write("{}")


class Base(unittest.TestCase):
    G, N_ROWS = 1, 3

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="groups-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.world, self.clock = World(), Clock()
        serve(self.world)
        self.addCleanup(x3.SERVE.clear)
        for k, v in FRESH().items():
            p = mock.patch.object(net, k, v)
            p.start()
            self.addCleanup(p.stop)
        self.seam = Seam(self.clock, self.world)
        for obj, k, v in ((rpc, "OPERATORS", None), (r2run, "_clock", self.clock), (r2run, "_sleep", self.clock.sleep),
                          (r2run, "run_child", self.seam), (r2run, "HERE", os.path.join(self.tmp, "proj",
                                                                                         "exposure-scanner"))):
            p = mock.patch.object(obj, k, v)
            p.start()
            self.addCleanup(p.stop)
        self.proj = os.path.join(self.tmp, "proj")
        write_tree(self.proj)
        self.use_tree(self.proj)
        self.rows = os.path.join(self.tmp, "rows.json")
        with open(os.path.join(self.tmp, "list.txt"), "w") as f:
            f.write("\n".join(lp.LIST[:self.N_ROWS]) + "\n")
        r2.rows(os.path.join(self.tmp, "list.txt"), self.rows)
        self.run = os.path.join(self.tmp, "run")

    def use_tree(self, proj):
        p = mock.patch.object(r2, "SUM_TREE", (proj, "exposure-scanner"))
        p.start()
        self.addCleanup(p.stop)

    def drive(self, **kw):
        o = dict(ops_a=OPS_A, ops_b=OPS_B, group=self.G, lag=LAG, group_requests=20000, group_per_host=20000,
                 group_seconds=1000, run_requests=10 ** 6, run_seconds=10 ** 7, rate_wait=30)
        o.update(kw)
        argv = [self.rows, "--run", self.run,
                "--accepted", os.path.join(self.proj, "tools", "accepted.sha256"),
                "--scanner-dir", os.path.join(self.proj, "exposure-scanner")]
        argv += [x for k, v in o.items() for x in ("--" + k.replace("_", "-"), str(v))]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = r2run.main(argv)
        self.printed = out.getvalue()
        return code

    def journal(self, run=None):
        with open(os.path.join(run or self.run, "journal.jsonl")) as f:
            return [json.loads(x) for x in f]

    def lines(self, kind, run=None):
        return [x for x in self.journal(run) if x["kind"] == kind]

    def summed(self, run=None, rows=None):
        """-> (exit code, stderr, totals document or None)."""
        run = run or self.run
        out, err = os.path.join(self.tmp, "totals-%d" % len(os.listdir(self.tmp))), io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = r2.main(["sum", rows or self.rows, os.path.join(run, "journal.jsonl"), "--out", out])
        doc = None
        if code == 0:
            with open(out + ".json") as f:
                doc = json.load(f)
            with open(out + ".md") as f:
                self.md = f.read()
        return code, err.getvalue(), doc

    def verdicts(self, doc):
        return [(g["group"], g["verdict"]) for g in doc["groups"]]

    def unchecked(self, doc):
        return doc["floor"]["lines"][r2.UNCHECKED]

    def plant(self, name, max_requests=12):
        """Plant a ceiling stop in the named live reading(s): a smaller --max-requests (stops in discovery, no row)."""
        def h(argv, args):
            if "--live" in args and reading(args) in name:
                args[args.index("--max-requests") + 1] = str(max_requests)
            return args
        self.seam.before.append(h)


# ---------------------------------------------------------------- the driver

class Driver(Base):
    def test_2_three_groups(self):
        """Test 2: plan, before and after lines; N_g = the lower newest block - L, each group at its own block;
        children started with the right flags; the sum reads every group."""
        self.world.behind["b"] = 3                # set b's newest is lower: N_g comes from it
        self.assertEqual(self.drive(), 0)
        j = self.journal()
        self.assertEqual([x["kind"] for x in j], ["plan"] + ["before", "after"] * 3 + ["end"])
        plan = j[0]
        self.assertEqual([g["rows"] for g in plan["groups"]], [["r001"], ["r002"], ["r003"]])
        self.assertEqual((plan["ops_a"], plan["ops_b"], plan["lag"]), (OPS_A.split(","), OPS_B.split(","), LAG))
        with open(os.path.join(self.proj, "tools", "accepted.sha256"), "rb") as f:
            self.assertEqual(plan["scanner_version"], hashlib.sha256(f.read()).hexdigest())
        blocks = []
        for b, a in zip(self.lines("before"), self.lines("after")):
            self.assertEqual(b["block"], min(b["newest"].values()) - LAG)
            self.assertEqual(b["newest"]["a"] - b["newest"]["b"], 3)
            self.assertEqual(b["scanner_version"], plan["scanner_version"])
            self.assertEqual(a["verdict"], "read")
            self.assertEqual(a["replay"], {"a": "equal", "b": "equal"})
            self.assertEqual(a["log_check"], {"a": "ok", "b": "ok"})
            self.assertEqual(a["finality"], {"a": bhash(b["block"]), "b": bhash(b["block"])})
            blocks.append(b["block"])
        self.assertEqual(len(set(blocks)), 3, "each group at its own block")
        end = j[-1]
        self.assertEqual(end["why"], "all groups")
        self.assertEqual([(e["group"], e["block"], e["a"], e["b"]) for e in end["finality"]],
                         [(i + 1, n, bhash(n), bhash(n)) for i, n in enumerate(blocks)])
        live = [c for c in self.seam.calls if "--live" in c["args"]]
        self.assertEqual(len(live), 6)
        for c in live:
            self.assertEqual(c["argv"][1:5], ["-E", "-s", "-X", "pycache_prefix=" + os.path.join(self.run, "pycache")])
            self.assertEqual(c["max_seconds"], "1000")
            self.assertEqual(flag(c["args"], "--operators"), OPS_A if reading(c["args"]).endswith("a") else OPS_B)
            self.assertEqual(flag(c["args"], "--logs"), "rpc")
        code, err, doc = self.summed()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "read"), (3, "read")])
        self.assertEqual(doc["blocks"], {"first": blocks[0], "last": blocks[-1]})
        self.assertEqual(sum(sum(v.values()) for v in doc["floor"]["table_a"].values())
                         + sum(doc["floor"]["lines"].values()), 3)
        self.assertIn("blocks %d to %d" % (blocks[0], blocks[-1]), self.md)
        self.assertEqual(doc["notes"][0], r2.BLOCKS_NOTE % (blocks[0], blocks[-1]))
        self.assertIn(r2.GROUP_NOTE % 1, doc["floor"]["notes"])

    def test_2b_a_keyed_endpoint_leaves_its_host_only(self):
        """--endpoints, as test_S12b's test_private_key_redacted_in_any_shape for scan.py: a made-up keyed URL's path
        segments and query values are in no file of the run folder and on neither stdout nor stderr; its host is (the
        plan line's hosts, the request logs). Each child sees the endpoint lists a new process would. The made-up
        host is its own operator (pq.example), put first in set a."""
        host = "keyed.pq.example"
        url, parts = "https://%s/Zq7PATHseg1/Zq7s/?key=Zq7KEYvalue9&n=Zq7Qv" % host, \
            ["Zq7PATHseg1", "Zq7s", "Zq7KEYvalue9", "Zq7Qv"]
        lists = [us for _, _, us in rpc.CHAINS.values()] + [us for _, us in rpc.EVIDENCE.values()]
        saved = [list(us) for us in lists]

        def fresh(*_):
            for us, was in zip(lists, saved):
                us[:] = was
        self.addCleanup(fresh)
        self.seam.before.append(fresh)
        x3.SERVE[host] = x3.SERVE[next(h for h in sorted(lp.MAIN_HOSTS) if SIDE[h] == "a")]
        with open(os.path.join(self.tmp, "endpoints"), "w") as f:
            f.write("ethereum %s\n" % url)
        err = io.StringIO()
        with mock.patch.object(rpc, "SECRETS", set()), contextlib.redirect_stderr(err):
            code = self.drive(endpoints=os.path.join(self.tmp, "endpoints"), ops_a="pq.example," + OPS_A)
        self.assertEqual(code, 0, self.printed)
        logs = b""
        for r, _, fs in os.walk(self.run):
            for f in fs:
                with open(os.path.join(r, f), "rb") as fh:
                    data = fh.read()
                for p in parts:
                    self.assertFalse(p.encode() in data, "%s holds %s" % (os.path.join(r, f), p))
                logs += data if f.endswith(".log") else b""
        self.assertIn(host.encode(), logs, "the keyed host was asked, and logged by its name")
        self.assertEqual(self.lines("plan")[0]["hosts"]["a"][0], host)
        for p in parts:
            self.assertNotIn(p, self.printed + err.getvalue())

    def test_3a_failed_group_retried_once_at_a_new_block(self):
        self.plant({"g002-1-a", "g002-1-b"})
        self.assertEqual(self.drive(), 0)
        b2 = [b for b in self.lines("before") if b["group"] == 2]
        a2 = [a for a in self.lines("after") if a["group"] == 2]
        self.assertEqual([b["attempt"] for b in b2], [1, 2])
        self.assertNotEqual(b2[0]["block"], b2[1]["block"])
        self.assertTrue(a2[0]["verdict"].startswith("failed: reading a: stopped (request ceiling reached)"), a2[0])
        self.assertEqual(a2[0]["wrote_rows"], {"a": False, "b": False})
        self.assertEqual(a2[0]["replay"], {"a": "stopped the same", "b": "stopped the same"})
        self.assertEqual(a2[1]["verdict"], "read")
        code, err, doc = self.summed()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "read"), (3, "read")])
        self.assertEqual(doc["groups"][1]["attempt"], 2)

    def test_3b_second_failure_could_not_be_checked(self):
        self.plant({"g002-1-a", "g002-1-b", "g002-2-a", "g002-2-b"})
        self.assertEqual(self.drive(), 0)
        self.assertEqual([b["attempt"] for b in self.lines("before") if b["group"] == 2], [1, 2])
        code, err, doc = self.summed()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "failed"), (3, "read")])
        self.assertIn("stopped (request ceiling reached)", doc["groups"][1]["reason"])
        self.assertEqual(self.unchecked(doc), 1)
        self.assertEqual(doc["unchecked_reasons"]["group failed"], 1)

    def test_3c_a_group_with_rows_is_never_retried(self):
        self.plant({"g002-1-a"})                  # a stops with no row; b writes rows
        self.assertEqual(self.drive(), 0)
        self.assertEqual([b["attempt"] for b in self.lines("before") if b["group"] == 2], [1])
        a2 = [a for a in self.lines("after") if a["group"] == 2][0]
        self.assertEqual(a2["wrote_rows"], {"a": False, "b": True})
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "failed"), (3, "read")])

    def test_3d_a_time_bound_stop_is_retried_once(self):
        """Test 3, timed: both readings of group 2 reach their --max-seconds (their net clocks move 100 s a request)
        before any row; the group is retried once at a new block and read."""
        self.seam.net_clock = lambda args: stepping(100) if reading(args) in ("g002-1-a", "g002-1-b") else None
        self.assertEqual(self.drive(), 0)
        a2 = [a for a in self.lines("after") if a["group"] == 2]
        self.assertEqual(a2[0]["stopped"], {"a": "time bound reached (1000 s)", "b": "time bound reached (1000 s)"})
        self.assertEqual(a2[0]["replay"], {"a": "stopped the same", "b": "stopped the same"})
        self.assertEqual([a["verdict"] for a in a2][1:], ["read"])
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "read"), (3, "read")])

    def test_3e_a_timed_out_reading_end_to_end(self):
        """A reading that never ends (stuck past --max-seconds): at its bound plus the grace it gets SIGINT, 10 s
        later SIGKILL; nothing of it is checked; the other reading wrote rows, so there is no retry; the group fails
        and the sum counts it as could not be checked."""
        self.seam.hang = {"g002-1-a"}
        self.assertEqual(self.drive(), 0)
        a2 = [a for a in self.lines("after") if a["group"] == 2]
        self.assertEqual([a["verdict"] for a in a2], ["failed: reading a timed out"])
        self.assertEqual((a2[0]["timed_out"], a2[0]["exit"]["a"]), ({"a": True, "b": False}, -signal.SIGKILL))
        self.assertEqual(a2[0]["replay"]["a"], "not checked: timed out")
        h = next(c["hang"] for c in self.seam.calls if c.get("hang"))
        self.assertEqual(h.signals, [signal.SIGINT, signal.SIGKILL])
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "failed"), (3, "read")])
        self.assertIn("timed out", doc["groups"][1]["reason"])

    def test_4a_run_request_ceiling_ends_before_a_group(self):
        need = 2 * 20000 + 3 * ASK               # two readings, the driver's group, the end-of-run batch
        self.assertEqual(self.drive(run_requests=need + 1), 1)
        j = self.journal()
        self.assertEqual(j[-1]["why"], "run request ceiling")
        self.assertEqual({b["group"] for b in self.lines("before")}, {1})
        logs = [os.path.join(self.run, x) for x in os.listdir(self.run) if x.endswith(".log")]
        self.assertLessEqual(sum(r2run._sends(p) for p in logs), need + 1)
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "not reached"), (3, "not reached")])
        self.assertEqual(doc["unchecked_reasons"]["not reached"], 2)
        self.assertEqual(doc["dimensions"]["keys"][-1], {"bucket": r2.UNCHECKED, "rows": 2, "share_of_all_rows": 2 / 3})

    def test_4b_a_retry_passes_the_run_limits_first(self):
        """13 F3: the run has room for one attempt; group 1 fails with no rows; the retry is not started."""
        self.plant({"g001-1-a", "g001-1-b"})
        need = 2 * 20000 + 3 * ASK
        self.assertEqual(self.drive(run_requests=need + 1), 1)
        self.assertEqual([(b["group"], b["attempt"]) for b in self.lines("before")], [(1, 1)])
        self.assertEqual(self.journal()[-1]["why"], "run request ceiling")

    def test_4c_run_time_window_ends_before_a_group(self):
        self.seam.step = 400
        need = 3 * ASK * r2run.DRIVER_SECONDS + 1000 + r2run.GRACE
        self.assertEqual(self.drive(run_seconds=need + 500), 1)
        self.assertEqual(self.journal()[-1]["why"], "run time window")
        self.assertEqual({b["group"] for b in self.lines("before")}, {1})
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "not reached"), (3, "not reached")])

    def test_4d_no_driver_request_after_the_window(self):
        """The window passes during the readings: the finality and end checks are not sent; the group is void."""
        self.seam.step = 10 ** 7
        self.assertEqual(self.drive(), 1)
        self.assertEqual(r2run._sends(os.path.join(self.run, "driver.log")), 2)       # the newest blocks only
        a = self.lines("after")[0]
        self.assertEqual((a["verdict"], a["finality"]),
                         ("void: no answer to the finality check", {"a": None, "b": None}))
        self.assertEqual(self.journal()[-1]["why"], "run time window")

    def test_4e_three_rate_limited_readings_from_one_host_end_the_run(self):
        """And F4 (a): after a rate-limit stop nothing more is sent, not even the end-of-run finality, so
        the groups read are void. Every main-chain fake host counts what it is asked after group 3's after line."""
        x3.SERVE["base-rpc.publicnode.com"] = lambda payload: ("http", 429)
        late = []
        for host in lp.MAIN_HOSTS:
            def counted(payload, real=x3.SERVE[host], host=host):
                if os.path.exists(os.path.join(self.run, "journal.jsonl")) and len(self.lines("after")) >= 3:
                    late.append(host)
                return real(payload)
            x3.SERVE[host] = counted
        self.N_ROWS = 4
        self.setUp_rows(4)
        self.assertEqual(self.drive(), 1)
        self.assertEqual(self.journal()[-1]["why"], "rate limit: one host limited in 3 readings")
        self.assertEqual(sorted({b["group"] for b in self.lines("before")}), [1, 2, 3])
        self.assertEqual(self.clock.slept, [1] * 60, "a wait of --rate-wait after groups 1 and 2, through _sleep")
        self.assertEqual((late, self.journal()[-1]["finality"]), ([], None))
        read = [a["group"] for a in self.lines("after") if a["verdict"] == "read"]
        self.assertTrue(read)
        self.assertIn("rate limit: one host limited in 3 readings: no end check made; groups %s not re-checked until "
                      "r2run.py end" % ", ".join(map(str, read)), self.printed)
        code, err, doc = self.summed()
        self.assertEqual([v for g, v in self.verdicts(doc) if g in read], ["void"] * len(read))
        self.assertNotIn("read", [v for _, v in self.verdicts(doc)])
        self.assertEqual(self.verdicts(doc)[3], (4, "not reached"))

    def setUp_rows(self, n):
        with open(os.path.join(self.tmp, "list.txt"), "w") as f:
            f.write("\n".join(lp.LIST[:n]) + "\n")
        os.remove(self.rows)
        r2.rows(os.path.join(self.tmp, "list.txt"), self.rows)

    def test_no_newest_block_fails_the_group_without_retry(self):
        """Set a gives no newest block for group 2: the group fails at once, with no reading and no retry."""
        self.seam.after.append(lambda argv, args: self.world.down.add(("a", "eth_blockNumber")) if os.path.basename(
            argv[-1]) == "g001-1-b-replay" and argv[-3] == "compare" else None)
        ready = r2run.Driver.ready

        def lift(drv):                            # set a answers again before group 3
            if any(b["group"] == 2 for b in self.lines("before")):
                self.world.down.discard(("a", "eth_blockNumber"))
            return ready(drv)
        with mock.patch.object(r2run.Driver, "ready", lift):
            self.assertEqual(self.drive(), 0)
        b2 = [b for b in self.lines("before") if b["group"] == 2]
        self.assertEqual([(b["attempt"], b["block"], b["newest"]["a"]) for b in b2], [(1, None, None)])
        self.assertEqual([a["verdict"] for a in self.lines("after") if a["group"] == 2], ["failed: no newest block"])
        self.assertFalse(any(reading(c["args"]) and reading(c["args"]).startswith("g002") for c in self.seam.calls))
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "failed"), (3, "read")])

    def test_8a_hash_changed_after_the_group(self):
        def h(argv, args):
            if reading(args) == "g002-1-b" and "--live" in args:
                n = int(flag(args, "--block"))
                for s in "ab":
                    self.world.hashes[s][n] = bhash(n, "moved")
        self.seam.after.append(h)
        self.assertEqual(self.drive(), 0)
        self.assertEqual([a["verdict"] for a in self.lines("after")], ["read", "void: block changed", "read"])
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "void"), (3, "read")])

    def test_8b_hash_changed_at_the_end(self):
        first = []

        def h(argv, args):
            if reading(args) == "g001-1-a" and "--live" in args:
                first.append(int(flag(args, "--block")))
            if os.path.basename(argv[-1]) == "g003-1-b-replay" and argv[-3] == "compare":
                self.world.hashes["b"][first[0]] = bhash(first[0], "moved")
        self.seam.after.append(h)
        self.assertEqual(self.drive(), 0)
        self.assertEqual([a["verdict"] for a in self.lines("after")], ["read"] * 3)
        self.assertEqual(self.journal()[-1]["finality"][0]["b"], bhash(first[0], "moved"))
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "void"), (2, "read"), (3, "read")])

    def test_8c_a_missing_finality_answer_voids_the_group(self):
        def h(argv, args):
            if os.path.basename(argv[-1]) == "g002-1-b-replay" and argv[-3] == "compare":
                self.world.down.add(("a", "eth_getBlockByNumber"))

        def lift(argv, args):
            if reading(args) == "g003-1-a" and "--live" in args:
                self.world.down.discard(("a", "eth_getBlockByNumber"))
            return args
        self.seam.after.append(h)
        self.seam.before.append(lift)
        self.assertEqual(self.drive(), 0)
        self.assertEqual([a["verdict"] for a in self.lines("after")],
                         ["read", "void: no answer to the finality check", "read"])
        self.assertEqual(self.lines("after")[1]["finality"]["a"], None)
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "void"), (3, "read")])

    def test_8e_one_unanswered_part_at_the_end_voids_only_its_groups(self):
        """KNOWN-ISSUES 2: the end check asks in parts of rpc.MAX_ITEMS blocks (2 here, so groups 1-2 and 3). No
        set-a host answers the part holding group 3's block: group 3 alone is void; groups 1 and 2 keep their hashes
        and count. The run's end reason and exit code are those the rules already give."""
        blocks = []

        def h(argv, args):
            if reading(args) and reading(args).endswith("-1-a") and "--live" in args:
                blocks.append(int(flag(args, "--block")))
            if os.path.basename(argv[-1]) == "g003-1-b-replay" and argv[-3] == "compare":
                p = mock.patch.object(rpc, "MAX_ITEMS", 2)     # from here on: the end check only
                p.start()
                self.addCleanup(p.stop)
        self.seam.after.append(h)
        for u in rpc.chosen(rpc.ENDPOINTS, OPS_A.split(",")):
            def down(payload, real=x3.SERVE[net.host(u)]):
                if len(self.lines("after")) == 3 and any(x["method"] == "eth_getBlockByNumber" and
                                                         x["params"][0] == hex(blocks[2]) for x in payload):
                    return x3.item_error(-32000, "not served")(payload)
                return real(payload)
            x3.SERVE[net.host(u)] = down
        self.assertEqual(self.drive(), 0)
        self.assertEqual([a["verdict"] for a in self.lines("after")], ["read"] * 3)
        end = self.journal()[-1]
        self.assertEqual(end["why"], "all groups")
        self.assertEqual([(e["group"], e["a"], e["b"]) for e in end["finality"]],
                         [(1, bhash(blocks[0]), bhash(blocks[0])), (2, bhash(blocks[1]), bhash(blocks[1])),
                          (3, None, bhash(blocks[2]))])
        self.assertIn("all groups: groups 3 not re-checked, void", self.printed)
        self.assertIn("run ended: all groups; 3 of 3 groups read", self.printed)
        code, err, doc = self.summed()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "read"), (3, "void")])

    def test_8d_no_end_line_or_a_torn_one(self):
        """13 F1: finality is shown, never inferred from silence."""
        self.assertEqual(self.drive(), 0)
        path = os.path.join(self.run, "journal.jsonl")
        with open(path) as f:
            text = f.read()
        last = text.rstrip("\n").rsplit("\n", 1)[1]
        for torn in ("", last[:len(last) // 2]):
            with self.subTest(torn=bool(torn)):
                with open(path, "w") as f:
                    f.write(text[:len(text) - len(last) - 1] + torn)
                code, err, doc = self.summed()
                self.assertEqual(code, 0, err)
                self.assertEqual(self.verdicts(doc), [(1, "void"), (2, "void"), (3, "void")])
                self.assertEqual(self.unchecked(doc), 3)
                self.assertEqual(doc["journal_last_line_dropped"], bool(torn))

    def test_14_1_same_number_different_hash_is_void(self):
        """14.1: two readings at the same block number with different hashes: the group is void."""
        def h(argv, args):
            if reading(args) == "g002-1-a" and "--live" in args:
                n = int(flag(args, "--block"))
                self.world.hashes["b"][n] = bhash(n, "other")
            return args
        self.seam.before.append(h)
        self.assertEqual(self.drive(), 0)
        a2 = self.lines("after")[1]
        self.assertEqual(a2["verdict"], "void: block changed (the two readings' block hashes differ)")
        code, err, doc = self.summed()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "void"), (3, "read")])
        self.assertIn("block hashes differ", doc["groups"][1]["reason"])

    def test_request_log_mismatch_voids_the_group_and_ends_the_run(self):
        def h(argv, args):
            if reading(args) == "g002-1-a" and "--live" in args:
                with open(flag(args, "--live"), "a") as f:
                    f.write("2026-12-08T00:00:00Z 1-999 send made-up.example POST rpc=eth_call\n")
        self.seam.after.append(h)
        self.assertEqual(self.drive(), 1)
        self.assertEqual(self.lines("after")[1]["verdict"], "void: request log does not match its request count")
        self.assertEqual(self.journal()[-1]["why"], "request log mismatch")
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "void"), (3, "not reached")])

    def test_replay_differed_voids_the_group_and_ends_the_run(self):
        def h(argv, args):
            if reading(args) == "g002-1-a-replay" and flag(args, "--replay"):
                p = os.path.join(flag(args, "--out"), "results", "r002.json")
                with open(p) as f:
                    d = json.load(f)
                d["status_note"] = "changed"
                with open(p, "w") as f:
                    json.dump(d, f)
        self.seam.after.append(h)
        self.assertEqual(self.drive(), 1)
        self.assertEqual(self.lines("after")[1]["verdict"], "void: replay differed")
        self.assertEqual(self.journal()[-1]["why"], "replay differed")

    def test_10_clean_stop(self):
        """Test 10: the operator's stop mid-group (the handler SIGINT and SIGTERM call): the readings end, the journal
        has the group's after line and the end line. Changed by the F4 ruling: the end-of-run finality is
        still asked (one batch per set), so group 1, read before the stop, keeps its evidence and counts; group 2
        fails and group 3 is not reached."""
        def h(argv, args):
            if reading(args) == "g002-1-a" and "--live" in args:
                r2run._on_signal(signal.SIGINT, None)
            return args
        self.seam.before.append(h)
        sends = []
        self.seam.after.append(lambda argv, args: sends.append(r2run._sends(os.path.join(self.run, "driver.log"))))
        self.assertEqual(self.drive(), 1)
        j = self.journal()
        self.assertEqual([x["kind"] for x in j], ["plan", "before", "after", "before", "after", "end"])
        self.assertEqual(j[4]["verdict"], "failed: stopped by operator")
        n = j[1]["block"]
        self.assertEqual((j[-1]["why"], j[-1]["finality"]), ("stopped by operator", [
            {"group": 1, "attempt": 1, "block": n, "a": bhash(n), "b": bhash(n)}]))
        self.assertEqual(r2run._sends(os.path.join(self.run, "driver.log")), sends[-1] + 2)   # the end batches only
        self.assertIn("stopped by operator: finality re-checked for groups 1\n", self.printed)
        code, err, doc = self.summed()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "failed"), (3, "not reached")])
        self.assertEqual(self.unchecked(doc), 2)

    def test_f4_operator_stop_after_group_2_keeps_groups_1_and_2(self):
        ready = r2run.Driver.ready

        def stop(drv):
            if any(a["group"] == 2 for a in self.lines("after")):
                r2run._on_signal(signal.SIGINT, None)
            return ready(drv)
        with mock.patch.object(r2run.Driver, "ready", stop):
            self.assertEqual(self.drive(), 1)
        self.assertEqual(self.journal()[-1]["why"], "stopped by operator")
        self.assertIn("stopped by operator: finality re-checked for groups 1, 2\n", self.printed)
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "read"), (3, "not reached")])

    def test_f1_one_limit_on_a_driver_host_moves_to_the_next_host(self):
        """Review F1's probe: set a's first host answers group 2's newest-block ask with one 429. The
        driver asks set a's next host; the run reads every group and the end-of-run finality comes from it."""
        host = net.host(rpc.chosen(rpc.ENDPOINTS, OPS_A.split(","))[0])
        real, n = x3.SERVE[host], []

        def h(payload):
            if any(x["method"] == "eth_blockNumber" for x in payload):
                n.append(1)
                if len(n) == 2:
                    return ("http", 429)
            return real(payload)
        x3.SERVE[host] = h
        self.assertEqual(self.drive(), 0)
        self.assertEqual(len(n), 2, "the limited host is never asked again")
        self.assertEqual([a["verdict"] for a in self.lines("after")], ["read"] * 3)
        self.assertEqual(self.journal()[-1]["why"], "all groups")
        self.assertTrue(all(e["a"] and e["b"] for e in self.journal()[-1]["finality"]))
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "read"), (3, "read")])

    def test_f1_no_driver_host_left_ends_the_run(self):
        """Every set-a host limited at group 2's newest-block ask: the run ends with that reason, exit 1, never "all
        groups"; groups 2 and 3 are "not reached", not failed reads; nothing more is sent, so group 1 is void."""
        for u in rpc.chosen(rpc.ENDPOINTS, OPS_A.split(",")):
            def h(payload, real=x3.SERVE[net.host(u)]):
                if any(x["method"] == "eth_blockNumber" for x in payload) and self.lines("after"):
                    return ("http", 429)
                return real(payload)
            x3.SERVE[net.host(u)] = h
        self.assertEqual(self.drive(), 1)
        self.assertEqual(self.journal()[-1]["why"], "rate limit: no driver host of set a left")
        self.assertEqual([b["group"] for b in self.lines("before")], [1])
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "void"), (2, "not reached"), (3, "not reached")])
        self.assertEqual(doc["unchecked_reasons"]["not reached"], 2)

    def test_f2_read_twice_names_only_the_contracts_counted(self):
        self.assertEqual(self.drive(run_requests=2 * 20000 + 3 * ASK + 1), 1)
        code, err, doc = self.summed()
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "not reached"), (3, "not reached")])
        self.assertIn("of the list, each contract counted read twice.", self.md)
        self.assertNotIn("each read twice", self.md)

    def test_f5_the_driver_must_be_in_the_scanner_dir(self):
        with mock.patch.object(r2run, "HERE", SCANNER):
            self.assertEqual(self.drive(), 2)
        self.assertIn("its own code would not be checked", self.printed)
        self.assertFalse(os.path.exists(self.run))

    def test_9_pre_run_check_at_start(self):
        for change in self.changes():
            with self.subTest(change=change.__doc__):
                proj = os.path.join(self.tmp, "p-" + change.__name__)
                write_tree(proj)
                change(proj)
                self.proj, run = proj, self.run
                self.run = os.path.join(self.tmp, "r-" + change.__name__)
                with mock.patch.object(r2run, "HERE", os.path.join(proj, "exposure-scanner")):
                    self.assertEqual(self.drive(), 2)
                self.assertIn("not the accepted list's", self.printed)
                self.assertFalse(os.path.exists(os.path.join(self.run, "journal.jsonl")))
                self.run = run

    def test_9_pre_run_check_between_groups(self):
        for change in self.changes() + [self.edit_list]:
            with self.subTest(change=change.__doc__):
                proj, run = os.path.join(self.tmp, "p-" + change.__name__), os.path.join(self.tmp, "r-" + change.__name__)
                write_tree(proj)
                self.proj, self.run = proj, run
                self.seam.after[:] = [lambda argv, args, c=change, p=proj: c(p) if os.path.basename(
                    argv[-1]) == "g001-1-b-replay" and argv[-3] == "compare" else None]
                with mock.patch.object(r2run, "HERE", os.path.join(proj, "exposure-scanner")):
                    self.assertEqual(self.drive(), 1)
                self.assertEqual(self.journal()[-1]["why"], "scanner files changed")
                self.assertEqual({b["group"] for b in self.lines("before")}, {1})
                self.use_tree(proj)
                code, err, _ = self.summed()          # the sum checks its own tree too (F20): refused while changed
                if change == self.edit_list:          # the tree is unchanged; the run's own copy of the list decides
                    self.assertEqual(code, 0, err)
                else:
                    self.assertEqual(code, 2)
                    self.assertIn("scanner files", err)

    def changes(self):
        def added_pattern(p):
            """an added patterns/zz.py"""
            with open(os.path.join(p, "exposure-scanner", "patterns", "zz.py"), "w") as f:
                f.write("x = 1\n")

        def added_json(p):
            """an added .json"""
            with open(os.path.join(p, "exposure-scanner", "extra.json"), "w") as f:
                f.write("{}")

        def edited(p):
            """an edited listed file"""
            with open(os.path.join(p, "exposure-scanner", "scan.py"), "a") as f:
                f.write("# edited\n")

        def missing(p):
            """a missing listed file"""
            os.remove(os.path.join(p, "spec", "control", "t.json"))
        return [added_pattern, added_json, edited, missing]

    def edit_list(self, p):
        """the accepted list rewritten mid-run (F5)"""
        path = os.path.join(p, "tools", "accepted.sha256")
        with open(path, "a") as f:
            f.write("%s  exposure-scanner/new.py\n" % ("0" * 64))

    def test_refused_at_start(self):
        os.makedirs(self.run)
        with open(os.path.join(self.run, "journal.jsonl"), "w") as f:
            f.write("{}\n")
        self.assertEqual(self.drive(), 2)                 # no resume of a run
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                self.drive(group_seconds=(100 - LAG) * 12 + 1)  # more than the state window allows
        self.assertEqual(self.seam.calls, [])
        self.assertFalse(os.path.exists(os.path.join(self.run, "driver.log")))


# ---------------------------------------------------------------- test 1: the time bound (design 2), and its timed uses

class TimeBound(unittest.TestCase):
    """net's time bound on an injected clock: no request leaves at or after the bound; the stop line and reason; the
    stop is sticky; it holds only on live runs, so a replay is unaffected; scan.py takes --max-seconds."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="groups-tb-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.log, self.t = os.path.join(self.tmp, "requests.log"), [0]
        for k, v in dict(FRESH(), LOG=self.log, _live=True, _clock=lambda: self.t[0]).items():
            p = mock.patch.object(net, k, v)
            p.start()
            self.addCleanup(p.stop)

    def sends(self):
        return sum(1 for f in r2.log_lines(self.log) if f[2:3] == ["send"])

    def test_no_request_at_or_after_the_bound_and_sticky(self):
        net.set_deadline(5)
        for self.t[0] in (0, 4):
            net.fetch("https://one.example/x")
        self.assertEqual(self.sends(), 2)
        self.t[0] = 5
        with self.assertRaises(net.Stopped):
            net.fetch("https://one.example/x")
        self.assertEqual((self.sends(), net.stopped()), (2, "time bound reached (5 s)"))
        self.t[0] = 0                             # sticky: an earlier clock does not reopen it
        with self.assertRaises(net.Stopped):
            net.fetch("https://two.example/x")
        stops = [f for f in r2.log_lines(self.log) if f[1:2] == ["stop"]]
        self.assertEqual([" ".join(f[2:]) for f in stops], ["time bound reached (5 s)"])

    def test_not_live_is_not_bound(self):
        net.set_deadline(1)
        self.t[0] = 10 ** 6
        with mock.patch.object(net, "_live", False):
            net.fetch("https://one.example/x")
        self.assertIsNone(net.stopped())

    def test_a_report_only_end_read_never_loses_a_finished_reading(self):
        """SR part 2 review F3, a probe case: with a bound (or a request ceiling) that only the last
        requests, the evidence chains' report-only end re-reads, would cross, the reading still finishes and writes its
        rows; the end re-reads near the bound are not asked (end_readable null), and its replay reads the same."""
        world = World()
        rows = os.path.join(self.tmp, "rows.json")
        with open(os.path.join(self.tmp, "list.txt"), "w") as f:
            f.write("\n".join(lp.LIST[:2]) + "\n")
        r2.rows(os.path.join(self.tmp, "list.txt"), rows)
        self.addCleanup(x3.SERVE.clear)

        def read(tag, *more):
            serve(world)
            d = lambda x: os.path.join(self.tmp, tag + x)                              # noqa: E731
            code = in_process([os.path.join(SCANNER, "scan.py"), rows, "--rules", "control-1", "--block", "4998",
                               "--logs", "rpc", "--operators", OPS_A, "--out", d("o"), "--record", d("fx"),
                               "--records", d("rec"), "--overrides", d("none"), "--live", d(".log"),
                               "--max-per-host", "20000"] + (list(more) or ["--max-requests", "20000"]),
                              clock=stepping(100))
            return code, r2._read_json(d("o"), "summary.json"), r2.wrote_rows(d("o"), d("rec")), d
        code, s, wrote, _ = read("free")
        n = s["http_total"]
        self.assertEqual((code, wrote, [c["end_readable"] for c in s["evidence_canary"].values()]),
                         (0, True, [True] * 4))
        for tag, more in (("bound", ("--max-requests", "20000", "--max-seconds", str(100 * n - 50))),
                          ("ceiling", ("--max-requests", str(n - 1)))):
            with self.subTest(tag):
                code, s, wrote, d = read(tag, *more)
                self.assertEqual((code, s["stopped"], wrote), (0, None, True))
                self.assertIn(None, [c["end_readable"] for c in s["evidence_canary"].values()])
                code = in_process([os.path.join(SCANNER, "scan.py"), rows, "--rules", "control-1", "--block", "4998",
                                   "--logs", "rpc", "--replay", d("fx"), "--out", d("r"), "--records", d("rr"),
                                   "--overrides", d("none")])
                self.assertEqual(code, 0)
                self.assertEqual(r2.compare(d("o"), d("r"))[0:2], ([], 0))

    def test_the_flag(self):
        import argparse
        for argv, want in ((["--max-seconds", "7"], 7), (["--max-seconds", "0"], SystemExit), ([], None)):
            with self.subTest(argv=argv):
                ap = argparse.ArgumentParser()
                net.add_ceiling_flags(ap)
                with mock.patch.object(net, "_deadline", None), mock.patch.object(net, "_bound", None):
                    if want is SystemExit:
                        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                            net.apply_ceilings(ap.parse_args(argv), ap)
                        continue
                    net.apply_ceilings(ap.parse_args(argv), ap)
                    self.assertEqual(net._bound, want)

    def test_a_reading_stops_at_its_bound_and_its_replay_is_unaffected(self):
        """scan.py --max-seconds: a live reading whose net clock moves 100 s a request stops at 1000 s, writes no row,
        and its offline replay stops the same way ("replayed: ...") even with its own clock far past the bound."""
        world = World()
        serve(world)
        self.addCleanup(x3.SERVE.clear)
        rows = os.path.join(self.tmp, "rows.json")
        with open(os.path.join(self.tmp, "list.txt"), "w") as f:
            f.write("\n".join(lp.LIST[:2]) + "\n")
        r2.rows(os.path.join(self.tmp, "list.txt"), rows)
        d = lambda x: os.path.join(self.tmp, x)                                        # noqa: E731
        base = [os.path.join(SCANNER, "scan.py"), rows, "--rules", "control-1", "--block", "4998", "--logs", "rpc"]
        code = in_process(base + ["--operators", OPS_A, "--out", d("a"), "--record", d("fx"), "--records", d("rec"),
                                  "--overrides", d("none"), "--live", d("a.log"), "--max-requests", "20000",
                                  "--max-per-host", "20000", "--max-seconds", "1000"], clock=stepping(100))
        s = r2._read_json(d("a"), "summary.json")
        self.assertEqual((code, s["stopped"]), (1, "time bound reached (1000 s)"))
        self.assertEqual(r2.request_log_check(d("a.log"), s), "ok")
        self.assertEqual(s["http_total"], 9, "requests at 100, 200 .. 900 s; none at 1000 s")
        self.assertFalse(r2.wrote_rows(d("a"), d("rec")))
        code = in_process(base + ["--replay", d("fx"), "--out", d("a-replay"), "--records", d("rec-replay"),
                                  "--overrides", d("none"), "--max-seconds", "1"], clock=stepping(10 ** 6))
        rs = r2._read_json(d("a-replay"), "summary.json")
        self.assertEqual((rs["stopped"], rs["http_total"]), ("replayed: time bound reached (1000 s)", 0))


# ---------------------------------------------------------------- the evidence canary report

CLEAN = {"block": 990, "checks": 2, "dropped": [], "doubt": None, "full_tx_block": True, "source": 0,
         "end_readable": True, "rows_in_doubt": 0}
REFS = sorted(r2run.EVIDENCE_REFS)


def every(first=CLEAN, **more):
    """`evidence_canary` with every evidence chain clean, the first one as given, plus `more`."""
    return dict({r: CLEAN for r in REFS}, **{REFS[0]: first}, **more)


class Canary(Base):
    def test_a_reading_without_the_field_is_not_reported_and_never_clean(self):
        """scan.py before F2 wrote no `evidence_canary` (taken out of each reading's summary here): every reading
        prints "not reported" and is not clean."""
        def h(argv, args):
            if "--live" in args:
                path = os.path.join(flag(args, "--out"), "summary.json")
                with open(path) as f:
                    d = json.load(f)
                del d["evidence_canary"]
                with open(path, "w") as f:
                    json.dump(d, f)
        self.seam.after.append(h)
        self.assertEqual(self.drive(), 0)
        for a in self.lines("after"):
            self.assertEqual((a["evidence_canary"], a["canary_clean"]), ({"a": None, "b": None},
                                                                         {"a": False, "b": False}))
        self.assertEqual(self.printed.count("evidence canary: not reported"), 6)
        self.assertIn("group 2 attempt 1 at block ", self.printed)

    def test_the_field_as_written_goes_to_the_journal_and_the_report(self):
        """Summaries written with the field (not F2's code): one chain clean in reading a; one chain with every row
        in doubt and no usable host in reading b."""
        bad = dict(CLEAN, dropped=["x.example", "y.example"], doubt="no usable host", full_tx_block=None,
                   end_readable=None, rows_in_doubt=1, checks=0, source=None)

        def h(argv, args):
            if "--live" in args and reading(args).startswith("g002"):
                path = os.path.join(flag(args, "--out"), "summary.json")
                with open(path) as f:
                    d = json.load(f)
                d["evidence_canary"] = every() if reading(args).endswith("a") else {"eip155:10": bad}
                with open(path, "w") as f:
                    json.dump(d, f)
        self.seam.after.append(h)
        self.assertEqual(self.drive(), 0)
        a2 = self.lines("after")[1]
        self.assertEqual(a2["evidence_canary"], {"a": every(), "b": {"eip155:10": bad}})
        self.assertEqual(a2["canary_clean"], {"a": True, "b": False})
        self.assertIn("reading a: evidence chain eip155:10: full-transaction block served: yes; canary source: block "
                      "N; canary checks: 2; hosts dropped: none; oldest read block readable at the end: yes; rows in doubt: 0",
                      self.printed)
        self.assertIn("reading b: all 1 rows in doubt: evidence chain eip155:10 had no usable host", self.printed)
        # once a group, after both readings' lines: BNB Chain has no canary of its own (method note, amendment 7)
        self.assertEqual(self.printed.count("\n  BNB Chain is read at its own pinned block and has no host check: no "
                                            "evidence-chain line for it\n"), len(self.lines("after")))

    def test_an_end_read_not_asked_says_so_and_why(self):
        """Report text only: a missing end_readable is "not reported", a null one "not asked" with the reason the
        summary shows (a row read there, so a canary check, and no doubt or stop: end_check's margin); never clean."""
        def end(first, **summary):
            got, ok, lines = r2run.canary(dict(summary, evidence_canary=every(first)), 3)
            return ok, lines[0].split("readable at the end: ")[1].split("; rows in doubt")[0]
        null = dict(CLEAN, end_readable=None)
        for first, summary, said in (
                ({k: v for k, v in CLEAN.items() if k != "end_readable"}, {}, "not reported"),
                (null, {}, "not asked (time or requests left under the margin kept for a finished reading)"),
                (dict(null, doubt="no usable host"), {}, "not asked (chain in doubt)"),
                (dict(null, checks=0), {}, "not asked (no row read on this chain)"),
                (dict(null, checks=None), {}, "not asked"),
                (null, {"stopped": "time bound reached (1176 s)"}, "not asked")):
            with self.subTest(said=said):
                self.assertEqual(end(first, **summary), (False, said))
        self.assertEqual(end(CLEAN), (True, "yes"))

    def test_a_stopped_reading_blames_the_stop_not_the_hosts(self):
        """SR part 2 review F2: reading a of group 2 reaches its time bound (its net clock moves 100 s a request)
        while its evidence chains' newest blocks are read: every chain is in doubt, and the report says the reading
        stopped, never that a chain had no usable host; never clean."""
        self.seam.net_clock = lambda args: stepping(100) if reading(args) == "g002-1-a" else None
        self.assertEqual(self.drive(group_seconds=1050), 0)      # the review probe: the 11th request is refused
        a2 = self.lines("after")[1]
        self.assertEqual(a2["stopped"]["a"], "time bound reached (1050 s)")
        self.assertEqual(a2["canary_clean"], {"a": False, "b": True})
        doubt = [c for c in a2["evidence_canary"]["a"].values() if c["doubt"]]
        self.assertTrue(doubt and all("time bound reached" in c["doubt"] for c in doubt), a2["evidence_canary"]["a"])
        g2 = self.printed.split("group 2 attempt 1")[1].split("group 3")[0]
        self.assertIn("reading a: reading stopped (time bound reached (1050 s)): canary figures not about hosts", g2)
        self.assertNotIn("had no usable host", g2)

    def test_read_defensively(self):
        e = lambda x: {"evidence_canary": x}                                        # noqa: E731
        for summary, clean in ((e(every()), True),
                               (e({}), False), (e("yes"), False), (None, False), (e(every("clean")), False),
                               (e(every(dict(CLEAN, end_readable="yes"))), False),
                               (e(every({k: v for k, v in CLEAN.items() if k != "rows_in_doubt"})), False),
                               (e(every(dict(CLEAN, dropped=["h"]))), False),
                               (e(every(dict(CLEAN, rows_in_doubt=False))), False),   # review F3
                               (e(every(dict(CLEAN, rows_in_doubt=0.0))), False),
                               (e(every({k: v for k, v in CLEAN.items() if k != "doubt"})), False),
                               (e(every(dict(CLEAN, doubt=0))), False),
                               (e(every(dict(CLEAN, doubt=0.0))), False),
                               (e(every(dict(CLEAN, doubt=False))), True),
                               (e(every(dict(CLEAN, dropped="none"))), False),
                               # SR part 2 review F7: no canary check made, a chain missing, a chain not of rpc.py's
                               (e(every(dict(CLEAN, checks=0))), False), (e(every(dict(CLEAN, checks=True))), False),
                               (e({REFS[0]: CLEAN}), False), (e(every(**{"eip155:56": CLEAN})), False),
                               # review F2: a stopped reading is never clean
                               (dict(e(every()), stopped="time bound reached (1000 s)"), False)):
            with self.subTest(summary=summary):
                got, ok, lines = r2run.canary(summary, 3)
                self.assertEqual(ok, clean)
                self.assertTrue(lines)
        self.assertIn("rows in doubt: not reported", r2run.canary({"evidence_canary": {"c": {}}}, 3)[2][0])


# ---------------------------------------------------------------- the sum, on one run of three groups of two rows

class Sum(Base):
    G, N_ROWS = 2, 6
    _cache = None

    def setUp(self):
        super().setUp()
        cache = Sum._cache
        if cache is None:
            self.assertEqual(self.drive(), 0)
            cache = Sum._cache = tempfile.mkdtemp(prefix="groups-sum-")
            for x in ("run", "proj", "rows.json"):
                (shutil.copytree if x != "rows.json" else shutil.copy)(os.path.join(self.tmp, x), os.path.join(cache, x))
        else:
            shutil.rmtree(self.proj)
            for x in ("run", "proj"):
                shutil.copytree(os.path.join(cache, x), os.path.join(self.tmp, x))
            shutil.copy(os.path.join(cache, "rows.json"), self.rows)

    @classmethod
    def tearDownClass(cls):
        if cls._cache:
            shutil.rmtree(cls._cache, True)
            cls._cache = None

    def p(self, *parts):
        return os.path.join(self.run, *parts)

    def edit(self, path, fn):
        with open(path) as f:
            d = json.load(f)
        fn(d)
        with open(path, "w") as f:
            json.dump(d, f)

    def edit_journal(self, fn):
        j = self.journal()
        fn(j)
        with open(self.p("journal.jsonl"), "w") as f:
            f.writelines(json.dumps(x) + "\n" for x in j)

    def refused(self, why):
        code, err, doc = self.summed()
        self.assertEqual(code, 2, doc and self.verdicts(doc))
        self.assertIn(why, err)

    def doubt(self, group, verdict, why):
        code, err, doc = self.summed()
        self.assertEqual(code, 0, err)
        self.assertEqual(doc["groups"][group - 1]["verdict"], verdict)
        self.assertIn(why, doc["groups"][group - 1]["reason"])
        self.assertEqual(self.unchecked(doc), 2)
        return doc

    def test_the_run_sums(self):
        code, err, doc = self.summed()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.verdicts(doc), [(1, "read"), (2, "read"), (3, "read")])
        self.assertEqual(self.unchecked(doc), 0)
        n = {k: sum(1 for t in lp.LIST[:6] if lp.SHAPE_OF[t] == k) for k in lp.SHAPES}
        self.assertEqual(doc["floor"]["table_a"]["1 key"]["0 s"], n["plain"])
        self.assertEqual(doc["floor"]["table_a"]["2 keys"]["0 s"], n["multisig"])
        self.assertEqual(doc["floor"]["lines"]["a route may exist, none could be stated"], n["timelock"])
        for k, rowsd in doc["dimensions"].items():
            self.assertEqual(sum(x["rows"] for x in rowsd), 6)
            for x in rowsd:
                self.assertEqual(x["share_of_all_rows"], x["rows"] / 6)      # every share over all rows
        self.assertTrue(doc["notes"][5].endswith(r2.chains_read(self.p("g001-1-a"), ["r001", "r002"])))
        self.assertIn("Of the 0 contracts that could not be checked", self.md)

    def test_5_row_independence(self):
        """Test 5: each row's result in its group equals that row read alone at the same block (whole documents,
        less the run id), and the sum equals the sum of the rows read alone (agree of one-row readings)."""
        code, err, doc = self.summed()
        alone = {"keys": collections.Counter(), "delay": collections.Counter(), "exposed": collections.Counter()}
        table, flines = collections.Counter(), collections.Counter()
        for b in self.lines("before"):
            for rid in self.journal()[0]["groups"][b["group"] - 1]["rows"]:
                d = os.path.join(self.tmp, "alone-" + rid)
                os.makedirs(d)
                with open(self.rows) as f:
                    one = [r for r in json.load(f) if r["row_id"] == rid]
                with open(os.path.join(d, "rows.json"), "w") as f:
                    json.dump(one, f)
                for x, ops in (("a", OPS_A), ("b", OPS_B)):
                    self.assertIn(in_process(r2run.python(d) + [
                        os.path.join(SCANNER, "scan.py"), os.path.join(d, "rows.json"), "--rules", "control-1",
                        "--block", str(b["block"]), "--logs", "rpc", "--operators", ops, "--out", os.path.join(d, x),
                        "--record", os.path.join(d, x + "-fx"), "--records", os.path.join(d, "rec-" + x),
                        "--overrides", os.path.join(d, "none"), "--live", os.path.join(d, x + ".log"),
                        "--max-requests", "20000", "--max-per-host", "20000"]), (0, 1))
                    with open(os.path.join(d, x, "results", rid + ".json")) as f, \
                            open(self.p("g%03d-1-%s" % (b["group"], x), "results", rid + ".json")) as g:
                        one_doc, grp_doc = json.load(f), json.load(g)
                    one_doc.pop("scan_run"), grp_doc.pop("scan_run")
                    self.assertEqual(one_doc, grp_doc, rid)
                with mock.patch.object(net, "EXTRA_HANDLERS", []):
                    a = r2.agree(os.path.join(d, "a"), os.path.join(d, "b"), os.path.join(d, "rows.json"),
                                 os.path.join(d, "a-fx", "calls.jsonl"), os.path.join(d, "b-fx", "calls.jsonl"))
                for k in alone:
                    alone[k].update({x["bucket"]: x["rows"] for x in a["dimensions"][k]})
                table.update({(r, c): v for r, cols in a["floor"]["table_a"].items() for c, v in cols.items()})
                flines.update(a["floor"]["lines"])
        for k in alone:
            self.assertEqual({x["bucket"]: x["rows"] for x in doc["dimensions"][k] if x["rows"]},
                             {b: v for b, v in alone[k].items() if v})
        self.assertEqual({(r, c): v for r, cols in doc["floor"]["table_a"].items() for c, v in cols.items() if v},
                         {k: v for k, v in table.items() if v})
        self.assertEqual({k: v for k, v in doc["floor"]["lines"].items() if v}, {k: v for k, v in flines.items() if v})

    def test_6_no_figure_gets_better_when_a_group_fails(self):
        """Test 6: each read group in turn made failed (a planted stop, or its summary gone): no bucket but could
        not be checked grows, and could not be checked grows by what the others lost."""
        _, _, base = self.summed()
        for g in (1, 2, 3):
            for how in ("stop", "no summary"):
                with self.subTest(group=g, how=how):
                    saved = self.p("g%03d-1-a" % g, "summary.json")
                    with open(saved) as f:
                        keep = f.read()
                    if how == "stop":
                        self.edit(saved, lambda d: d.update(stopped="request ceiling reached at x.example "
                                                                    "(1 of 1 in all, 1 of 1 for this host)"))
                    else:
                        os.remove(saved)
                    code, err, doc = self.summed()
                    with open(saved, "w") as f:
                        f.write(keep)
                    self.assertEqual(code, 0, err)
                    self.assertEqual(doc["groups"][g - 1]["verdict"], "failed")
                    for k in doc["dimensions"]:
                        old = {x["bucket"]: x["rows"] for x in base["dimensions"][k]}
                        new = {x["bucket"]: x["rows"] for x in doc["dimensions"][k]}
                        for b in old:
                            if b != r2.UNCHECKED:
                                self.assertLessEqual(new[b], old[b], (k, b))
                        self.assertEqual(new[r2.UNCHECKED] - old[r2.UNCHECKED],
                                         sum(old[b] - new[b] for b in old if b != r2.UNCHECKED))
                        self.assertEqual(new[r2.UNCHECKED] - old[r2.UNCHECKED], 2)   # the group's rows, all counted before
                    fo, fn = base["floor"], doc["floor"]
                    for r in r2.A_ROWS:
                        for c in r2.A_COLS:
                            self.assertLessEqual(fn["table_a"][r][c], fo["table_a"][r][c])
                    for ln in r2.FLOOR_LINES[:-1]:
                        self.assertLessEqual(fn["lines"][ln], fo["lines"][ln])
                    for c in r2.COUNTERS:                     # F2b: line B's X and Y among them
                        self.assertLessEqual(fn[c], fo[c])
                    self.assertEqual(fn["lines"][r2.UNCHECKED], fo["lines"][r2.UNCHECKED] + 2)

    # -- test 7: every refusal row of 5.2 / 13 / 14, one smallest input each
    def test_7_refused_same_recording_twice(self):
        os.remove(self.p("g002-1-b-fx", "calls.jsonl"))
        os.link(self.p("g002-1-a-fx", "calls.jsonl"), self.p("g002-1-b-fx", "calls.jsonl"))
        self.refused("same recording")

    def test_7_refused_same_run_id(self):
        self.edit(self.p("g002-1-b", "summary.json"), lambda d: d.update(run_id="g002-1-a"))
        self.refused("same run id")

    def test_7_refused_an_operator_outside_the_set(self):
        self.edit(self.p("g002-1-b", "summary.json"),
                  lambda d: d["http_requests"].update({"ethereum-rpc.publicnode.com": 1}))
        self.refused("outside its planned set")

    def test_7_refused_a_replay_given_as_a_reading(self):
        self.edit(self.p("g002-1-b", "summary.json"), lambda d: d.update(replay=True))
        self.refused("a run is a replay")

    def test_7_refused_a_reading_that_made_no_request(self):
        """13 F17: rows written with no request is agree's B2 refusal, never doubt."""
        self.edit(self.p("g002-1-b", "summary.json"), lambda d: d.update(http_requests={}, host_operators={}))
        self.refused("made no request")

    def test_14_1_refused_different_block_numbers_in_one_group(self):
        """14.1: two readings of one group at different block numbers: a driver contradiction."""
        self.edit(self.p("g002-1-b", "summary.json"), lambda d: d.update(block=d["block"] + 1))
        self.refused("different block numbers")

    def test_7_refused_a_group_whose_rows_are_not_its_slice(self):
        self.edit(self.p("rows-g002.json"), lambda d: d.reverse())
        self.refused("not its planned slice")

    def test_7_refused_different_endpoint_lists(self):
        for x in "ab":
            self.edit(self.p("g003-1-%s" % x, "summary.json"), lambda d: d.update(endpoints_sha256="0" * 64))
        self.refused("groups differ in endpoints_sha256")

    def test_7_refused_operator_sets_other_than_the_plan(self):
        self.edit_journal(lambda j: j[0].update(ops_b=["blastapi.io", "cloudflare-eth.com", "optimism.io"]))
        self.refused("planned operator set")

    def test_7_refused_another_scanner_version(self):
        self.edit_journal(lambda j: j[3].update(scanner_version="0" * 64))
        self.refused("another scanner version")
        self.setUp()
        with open(self.p("accepted.sha256"), "a") as f:
            f.write("\n")
        self.refused("not the plan's scanner version")
        self.setUp()
        with open(os.path.join(self.proj, "exposure-scanner", "r2.py"), "a") as f:
            f.write("# changed\n")
        self.refused("not the accepted list's: listed file changed: exposure-scanner/r2.py")

    def test_7_refused_a_row_in_two_groups_or_a_missing_group(self):
        self.edit_journal(lambda j: j[0]["groups"][1].update(rows=["r001", "r004"]))
        self.refused("every row once")
        self.setUp()
        self.edit_journal(lambda j: j[0]["groups"].pop())
        self.refused("every row once")

    def test_7_refused_a_third_attempt(self):
        def f(j):
            j.insert(-1, dict(j[3], attempt=3))
        self.edit_journal(f)
        self.refused("third attempt")

    def test_7_refused_attempt_2_without_attempt_1(self):
        def f(j):
            j.insert(-1, dict(j[3], attempt=2))
            del j[3:5]
        self.edit_journal(f)
        self.refused("attempt 2 whose attempt 1 is not in the journal")

    def test_7_refused_unnamed_reading_folders(self):
        os.makedirs(self.p("g004-1-a"))
        self.refused("no before line names: g004-1-a")

    def test_7_refused_a_malformed_line_that_is_not_the_last(self):
        with open(self.p("journal.jsonl")) as f:
            lines = f.readlines()
        lines.insert(2, '{"kind": "before", "gro\n')
        with open(self.p("journal.jsonl"), "w") as f:
            f.writelines(lines)
        self.refused("line 3 is malformed")

    def test_7_refused_another_rows_file(self):
        with open(self.rows, "a") as f:
            f.write(" ")
        self.refused("not the file the run was planned on")

    def test_7_refused_rules_or_chain_differing_across_groups(self):
        for k, v in (("rules", "control-0"), ("chain", "eip155:2")):
            with self.subTest(k=k):
                self.setUp()
                for x in "ab":
                    self.edit(self.p("g003-1-%s" % x, "summary.json"), lambda d: d.update({k: v}))
                self.refused("groups differ in " + k)

    def test_7_refused_a_reading_not_of_its_slice_or_not_at_its_block(self):
        self.edit(self.p("g002-1-a", "summary.json"), lambda d: d["rows"].pop())
        self.refused("a reading's rows are not its group's slice")
        self.setUp()
        for x in "ab":                            # both moved together: not 14.1's two numbers
            self.edit(self.p("g002-1-%s" % x, "summary.json"), lambda d: d.update(block=d["block"] + 1))
        self.refused("not at its group's block")

    def test_7_refused_malformed_journals(self):
        for why, fn in (("two before lines for group 2 attempt 1", lambda j: j.insert(4, dict(j[3]))),
                        ("a journal line after the end line", lambda j: j.append(dict(j[3]))),
                        ("unknown kind", lambda j: j.insert(4, dict(j[3], kind="note"))),
                        ("share an operator", lambda j: j[0].update(ops_b=j[0]["ops_b"] + [j[0]["ops_a"][0]])),
                        ("not of its group size", lambda j: j[0].update(group_size=1)),            # review F8 (b)
                        ("another scanner version", lambda j: j[3].pop("scanner_version")),        # review F8 (c)
                        ("does not begin with a plan line", lambda j: j.pop(0))):
            with self.subTest(why=why):
                self.setUp()
                self.edit_journal(fn)
                self.refused(why)
        self.setUp()
        os.remove(self.p("accepted.sha256"))
        self.refused("no copy of the accepted list")

    def test_8a_refused_an_attempt_2_the_driver_never_makes(self):
        """Review F8 (a): an attempt 2 after an attempt 1 that was read, or that had no newest block."""
        for change in (lambda j: j[4].update(verdict="read"), lambda j: j[3].update(block=None, readings={})):
            with self.subTest():
                self.setUp()

                def f(j):
                    j.insert(5, dict(j[3], attempt=2))
                    change(j)
                self.edit_journal(f)
                self.refused("an attempt 2 the driver never makes")

    def test_f6_the_sum_redoes_the_request_log_check(self):
        """Review F6: a send line with no request in the reading's count voids the group, whatever the journal says."""
        with open(self.p("g002-1-a.log"), "a") as f:
            f.write("2026-12-08T00:00:00Z 1-999 send made-up.example POST rpc=eth_call\n")
        self.doubt(2, "void", "request log does not match")

    # -- test 7: every doubt row, with its reason
    def test_7_doubt_a_reading_stopped(self):
        self.edit(self.p("g002-1-a", "summary.json"), lambda d: d.update(
            stopped="rate-limited: no main-chain host left that is not limited"))
        self.doubt(2, "failed", "reading a: stopped (rate limited, no host left)")

    def test_7_doubt_no_summary(self):
        os.remove(self.p("g002-1-b", "summary.json"))
        self.doubt(2, "failed", "reading b: no summary")

    def test_7_doubt_an_error(self):
        self.edit(self.p("g002-1-a", "summary.json"), lambda d: d.update(error="refused: made up"))
        self.doubt(2, "failed", "reading a: error")

    def test_7_doubt_no_row_scanned(self):
        self.edit(self.p("g002-1-a", "summary.json"), lambda d: [r.update(state="failed") for r in d["rows"]])
        self.doubt(2, "failed", "reading a: no row scanned")

    def test_7_doubt_a_replay_missing(self):
        shutil.rmtree(self.p("g002-1-a-replay"))
        self.doubt(2, "void", "replay differed or is missing")

    def test_7_doubt_a_replay_that_is_a_copy_of_the_reading(self):
        shutil.rmtree(self.p("g002-1-a-replay"))
        shutil.copytree(self.p("g002-1-a"), self.p("g002-1-a-replay"))
        self.doubt(2, "void", "replay differed or is missing")

    def test_7_doubt_no_after_line(self):
        self.edit_journal(lambda j: j.pop(4))
        self.doubt(2, "failed", "no after line")

    def test_7_doubt_the_after_line_not_read(self):
        self.edit_journal(lambda j: j[4].update(verdict="void: block changed"))
        self.doubt(2, "void", "block changed")

    def test_7_doubt_finality_hashes_not_shown(self):
        self.edit_journal(lambda j: j[4].update(finality={"a": None, "b": j[4]["finality"]["b"]}))
        self.doubt(2, "void", "not confirmed")
        self.setUp()
        self.edit_journal(lambda j: j[-1]["finality"].pop(1))
        self.doubt(2, "void", "not confirmed")

    def test_7_doubt_same_number_different_hash(self):
        self.edit(self.p("g002-1-b", "summary.json"), lambda d: d.update(block_hash="0x" + "ee" * 32))
        self.doubt(2, "void", "block hashes differ")


# ---------------------------------------------------------------- attempt 2 in the sum

class Retry(Base):
    def test_7_refused_attempt_2_whose_attempt_1_wrote_rows(self):
        self.plant({"g002-1-a", "g002-1-b"})
        self.assertEqual(self.drive(), 0)
        self.assertEqual(self.summed()[0], 0)
        os.makedirs(os.path.join(self.run, "g002-1-a", "graphs"))
        with open(os.path.join(self.run, "g002-1-a", "graphs", "r002.json"), "w") as f:
            f.write("{}")                         # 13 F13: a half-written row
        code, err, _ = self.summed()
        self.assertEqual(code, 2)
        self.assertIn("attempt 2 whose attempt 1 wrote rows", err)
        os.remove(os.path.join(self.run, "g002-1-a", "graphs", "r002.json"))
        j = self.journal()
        j[[i for i, x in enumerate(j) if x["kind"] == "after" and x["group"] == 2][0]]["wrote_rows"]["b"] = True
        with open(os.path.join(self.run, "journal.jsonl"), "w") as f:
            f.writelines(json.dumps(x) + "\n" for x in j)
        code, err, _ = self.summed()
        self.assertIn("attempt 2 whose attempt 1 wrote rows", err)


# ---------------------------------------------------------------- the pre-run check (design 6, 13 F8, 14.2)

class FileCheck(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="groups-tree-")
        self.addCleanup(shutil.rmtree, self.root, True)
        write_tree(self.root)
        with open(os.path.join(self.root, "tools", "accepted.sha256"), "rb") as f:
            self.listed = f.read()

    def check(self):
        return r2.file_check(self.listed, self.root)

    def put(self, rel, text="x"):
        os.makedirs(os.path.dirname(os.path.join(self.root, rel)), exist_ok=True)
        with open(os.path.join(self.root, rel), "w") as f:
            f.write(text)

    def test_a_clean_tree_passes_with_the_four_caches(self):
        for c in r2.CACHES:
            self.put("exposure-scanner/" + c, "poison")
        self.put("exposure-scanner/__pycache__/scan.cpython-314.pyc")
        self.put("exposure-scanner/patterns/__pycache__/pack.cpython-314.pyc")
        self.assertEqual(self.check(), [])

    def test_every_unlisted_file_is_refused_whatever_its_suffix(self):
        for rel in ("exposure-scanner/patterns/zz.py", "exposure-scanner/extra.json", "exposure-scanner/README.md",
                    "exposure-scanner/hashlib.pyc", "exposure-scanner/json.cpython-314-darwin.so",
                    "exposure-scanner/patterns/cache.json", "exposure-scanner/x01-requests/S03a.json"):
            with self.subTest(rel=rel):
                self.put(rel)
                self.assertEqual(self.check(), ["unlisted file: " + rel])
                os.remove(os.path.join(self.root, rel))

    def test_out_and_linked_folders_are_refused(self):
        os.makedirs(os.path.join(self.root, "exposure-scanner", "out"))
        self.assertEqual(self.check(), ["an out folder: exposure-scanner/out"])
        os.rmdir(os.path.join(self.root, "exposure-scanner", "out"))
        os.symlink(self.root, os.path.join(self.root, "exposure-scanner", "json"))
        self.assertEqual(self.check(), ["a linked folder: exposure-scanner/json"])

    def test_listed_files_edited_or_missing(self):
        self.put("exposure-scanner/scan.py", "# changed\n")
        os.remove(os.path.join(self.root, "spec", "control", "t.json"))
        self.assertEqual(self.check(), ["listed file changed: exposure-scanner/scan.py",
                                        "listed file missing: spec/control/t.json"])
        self.assertEqual(r2.file_check(b"not a line\n", self.root)[0], "accepted list line 1 is not `sha256  path`")

    def test_a_tree_pycache_is_never_loaded(self):
        """A planted, valid .pyc in a tree __pycache__ is loaded by a plain interpreter but never by a child started
        as the driver starts it (-E -s -X pycache_prefix)."""
        d = os.path.join(self.root, "pkg")
        os.makedirs(os.path.join(d, "__pycache__"))
        with open(os.path.join(d, "mod.py"), "w") as f:
            f.write("print('source')\n")
        with open(os.path.join(self.root, "planted.py"), "w") as f:
            f.write("print('planted')\n")
        pyc = os.path.join(d, "__pycache__", "mod.%s.pyc" % sys.implementation.cache_tag)
        py_compile.compile(os.path.join(self.root, "planted.py"), cfile=pyc)
        st = os.stat(os.path.join(d, "mod.py"))
        with open(pyc, "r+b") as f:                # the planted file claims the source's time and size
            f.seek(8)
            f.write(struct.pack("<II", int(st.st_mtime) & 0xFFFFFFFF, st.st_size & 0xFFFFFFFF))
        runner = os.path.join(self.root, "runner.py")
        with open(runner, "w") as f:
            f.write("import sys\nsys.path.insert(0, %r)\nimport mod\n" % d)
        plain = subprocess.run([sys.executable, "-E", "-s", runner], capture_output=True, text=True)
        self.assertEqual(plain.stdout, "planted\n", "the plant works on a plain interpreter")
        ours = subprocess.run(r2run.python(self.root) + [runner], capture_output=True, text=True)
        self.assertEqual(ours.stdout, "source\n")


# ---------------------------------------------------------------- real child processes (stub children, no socket)

STUB = """import os, signal, sys, time
me, other, out, ignore = sys.argv[1:5]
got = []
signal.signal(signal.SIGINT, signal.SIG_IGN if ignore == "1" else lambda s, f: got.append(s))
open(me, "w").close()
while not got:
    time.sleep(0.01)
with open(out, "w") as f:
    f.write("SIGINT while the other had started: %s\\n" % os.path.exists(other))
"""


class Children(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="groups-kids-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.stub = os.path.join(self.d, "stub.py")
        with open(self.stub, "w") as f:
            f.write(STUB)
        del r2run._stopping[:]
        self.addCleanup(r2run._stopping.clear)

    def spec(self, x, ignore="0", limit=None):
        p = lambda n: os.path.join(self.d, n)                                    # noqa: E731
        return (r2run.python(self.d) + [self.stub, p(x + ".start"), p(("b" if x == "a" else "a") + ".start"),
                                        p(x + ".done"), ignore], p(x + ".console"), limit)

    def test_side_by_side_and_sigint_reaches_both(self):
        """Both readings are started before either ends (each waits for a signal), and the operator's SIGINT to the
        driver reaches both; neither has a bound here."""
        def operator():
            while not all(os.path.exists(os.path.join(self.d, x + ".start")) for x in "ab"):
                time.sleep(0.01)
            os.kill(os.getpid(), signal.SIGINT)
        old = signal.signal(signal.SIGINT, r2run._on_signal)
        self.addCleanup(signal.signal, signal.SIGINT, old)
        t = threading.Thread(target=operator)
        t.start()
        res = r2run.Driver.wait(None, [self.spec("a"), self.spec("b")])
        t.join()
        self.assertEqual([r["timed_out"] for r in res], [False, False])
        self.assertEqual([r["exit"] for r in res], [0, 0])
        for x in "ab":
            with open(os.path.join(self.d, x + ".done")) as f:
                self.assertEqual(f.read(), "SIGINT while the other had started: True\n")

    def test_a_child_past_its_bound_gets_sigint_then_sigkill(self):
        """13 F15: at its bound plus the grace (here 0), SIGINT; still running after KILL_WAIT (here 0), SIGKILL."""
        started = lambda: 10 ** 6 if os.path.exists(os.path.join(self.d, "a.start")) else 0     # noqa: E731
        with mock.patch.object(r2run, "KILL_WAIT", 0), mock.patch.object(r2run, "_clock", started):
            res = r2run.Driver.wait(None, [self.spec("a", ignore="1", limit=1)])
        self.assertEqual((res[0]["timed_out"], res[0]["exit"]), (True, -signal.SIGKILL))

    def test_the_driver_and_the_sum_refuse_without_the_flags(self):
        for argv, cmd in (([os.path.join(SCANNER, "r2run.py"), "x"], "driver"),
                          ([os.path.join(SCANNER, "r2.py"), "sum", "a", "b", "--out", "c"], "sum")):
            with self.subTest(cmd=cmd):
                p = subprocess.run([sys.executable] + argv, capture_output=True, text=True, cwd=self.d)
                self.assertEqual(p.returncode, 2)
                self.assertIn("-E -s -X pycache_prefix", p.stdout + p.stderr)


# ---------------------------------------------------------------- the cache condition (14.2)

CACHE_NAME = re.compile(r"(cache|cache\.bnb|btc_cache|value_cache)\.json.*|addresses\.json")


class Poisoned(Exception):
    pass


class Caches(unittest.TestCase):
    """A release-two reading (control-1, --logs rpc, no --values, no --bundles, --record on) gives byte-identical
    output when each of the four control-0 caches (and addresses.json) holds a poisoned answer, in the working folder
    and in exposure-scanner/, and when opening any file of those names anywhere raises. Who reads and writes them,
    by search: scan.py --rules control-0 (cache.json and cache.<chain>.json beside it, scan.py:223-229; value_cache.json
    only under --values, scan.py:244), control-1 --values (<out>/value_cache.json, scan.py:846), btc.py
    (btc_cache.json, btc.py:490), every default relative to the working folder; control-1 refuses --cache and
    --refresh (scan.py:973-974) and builds every Rpc without a cache path (scan.py:622, 688)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="groups-caches-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.world = World()
        serve(self.world)
        self.addCleanup(x3.SERVE.clear)
        self.rows = os.path.join(self.tmp, "rows.json")
        with open(os.path.join(self.tmp, "list.txt"), "w") as f:
            f.write("\n".join(lp.LIST[:3]) + "\n")
        r2.rows(os.path.join(self.tmp, "list.txt"), self.rows)

    def reading(self, name, cwd, guard):
        base = os.path.join(self.tmp, name)
        os.makedirs(base)
        serve(self.world)             # the same hosts afresh: F2's evidence heads move as they are read
        opened = []

        def check(f):
            try:
                b = os.path.basename(os.fsdecode(f))
            except TypeError:
                return
            if CACHE_NAME.fullmatch(b):
                opened.append(b)
                if guard:
                    raise Poisoned(b)
        real_open, real_os_open = builtins.open, os.open

        def g_open(f, *a, **k):
            check(f)
            return real_open(f, *a, **k)

        def g_os_open(f, *a, **k):
            check(f)
            return real_os_open(f, *a, **k)
        argv = [os.path.join(SCANNER, "scan.py"), self.rows, "--rules", "control-1", "--block", "4998", "--logs", "rpc",
                "--operators", OPS_A, "--out", os.path.join(base, "run"), "--record", os.path.join(base, "fx"),
                "--records", os.path.join(base, "rec"), "--overrides", os.path.join(base, "none"),
                "--live", os.path.join(base, "requests.log"), "--max-requests", "20000", "--max-per-host", "20000"]
        here = os.getcwd()
        os.chdir(cwd)
        try:
            with mock.patch("builtins.open", g_open), mock.patch("io.open", g_open), \
                    mock.patch.object(os, "open", g_os_open), mock.patch.object(net, "_ids", iter(range(1, 10 ** 6))):
                code = in_process(argv)
        finally:
            os.chdir(here)
        return code, opened, self.snapshot(base)

    def snapshot(self, base):
        out = {}
        for d, _, files in os.walk(base):
            for x in files:
                p = os.path.join(d, x)
                with open(p, "rb") as f:
                    data = f.read()
                if x == "requests.log":           # time and request id differ between runs; the rest may not
                    data = b"\n".join(b" ".join(ln.split()[2:]) for ln in data.splitlines())
                out[os.path.relpath(p, base)] = data
        return out

    def poison(self, d, recording):
        """Rpc-shaped caches whose every answer for the reads made would be different, and a block, prices and a
        bitcoin tip that are wrong."""
        calls = {}
        with open(recording) as f:
            for ln in f:
                x = json.loads(ln)
                if "method" in x:
                    calls[json.dumps([x["method"], x["params"]], sort_keys=True)] = \
                        "0x" if x["method"] in ("eth_getCode", "eth_call") else "0x7"
        rpc_cache = {"version": rpc.CACHE_VERSION, "block": 1, "timestamp": 1, "calls": calls, "revert_data": {},
                     "prices": {"ETH": 1, "BTC": 1, "source": "poison", "time_utc": "x"}}
        for c in r2.CACHES:
            with open(os.path.join(d, c), "w") as f:
                json.dump({"tip_start": 1, "addresses": {}} if c == "btc_cache.json" else rpc_cache, f)
        with open(os.path.join(d, "addresses.json"), "w") as f:
            json.dump({"entries": [{"name": "poison", "address": "0x" + "11" * 20}]}, f)

    def test_a_release_two_reading_reads_no_cache(self):
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(empty)
        code, opened, want = self.reading("baseline", empty, guard=False)
        self.assertEqual((code, opened), (0, []))
        self.assertTrue(any(k.startswith("run/results/") for k in want))
        poisoned = os.path.join(self.tmp, "poisoned")
        os.makedirs(poisoned)
        self.poison(poisoned, os.path.join(self.tmp, "baseline", "fx", "calls.jsonl"))
        fake_scanner = os.path.join(self.tmp, "exposure-scanner")     # the same names inside an exposure-scanner/
        shutil.copytree(poisoned, fake_scanner)
        for name, cwd, guard in (("poisoned-cwd", poisoned, False), ("poisoned-cwd-raises", poisoned, True),
                                 ("poisoned-scanner-folder", fake_scanner, False),
                                 ("tree-scanner-folder-raises", SCANNER, True)):
            with self.subTest(name=name):
                code, opened, got = self.reading(name, cwd, guard)
                self.assertEqual((code, opened), (0, []))
                self.assertEqual(sorted(got), sorted(want))
                for k in want:
                    self.assertEqual(got[k], want[k], k)


if __name__ == "__main__":
    unittest.main()
