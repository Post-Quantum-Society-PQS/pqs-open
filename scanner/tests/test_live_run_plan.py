# SPDX-License-Identifier: Apache-2.0
"""LIVEPLAN: the first-live-run plan's commands, taken from the plan file and run offline in the plan's order.

Every backticked command in the plan is either marked "(not run" right after it, or run here; the test fails if an
unmarked command is not run. scan.py and r2.py run through their main(), each with the fresh net state a new process
has; `shasum`, `awk` and `mkdir` run in a local shell. Every host of rpc.py is served by test_XNET3's no-socket fake.
The placeholders the owner sets are filled with test values. The list mixes three shapes (a plain owner key, a 2-of-3
wallet of the common multisig design, a timelock with a proposer), so log reads happen; a reading's main-host requests
must be at most the sum of its rows' costs read alone, each shape measured once (counts only). Before anything runs,
the plan is checked: only the two lines in NOT_RUN may be marked "not run", every other command must be one this test
runs (a variable setting in front is not), each compare must name a reading and that reading's own replay, the driver
and the sum start with -E -s -X pycache_prefix, and each driver run is summed from its own journal; and before the
first live read, scanner-version.txt must hold the sha256 of tools/accepted.sha256. A test of the test alters the
plan for each of these and expects a failure.

Short readings (part 2): the plan's pilot and full run are driver runs (exposure-scanner/r2run.py) and `r2.py sum`.
The driver runs in-process on test_GROUPS's harness: an injected clock and sleep, its children through the run_child
seam (scan.py and r2.py main() with fresh net state, one after the other), the main chain's head moving one block per
reading, the evidence chains served by F2's canary nodes (test_F2HEAD's signed transactions). The scanner folder it
checks is a copy of this tree's, with an accepted list written for the copy (this tree is under change, so its own
list is not checked: NOT_RUN). The full run has three groups; group 2 fails (a planted request ceiling in both its
readings, on both attempts), so its rows are could not be checked and the other groups count. The canary cases,
each in both readings of a group so the readings still agree: group 1, a short history on one evidence chain (the oldest
block a row read at gone at the end: end_readable false); group 3, a host serving only transaction hashes on one chain (full_tx_block
false, the chain in doubt) and a stuck head older than the main block on another (doubt, review F4). The driver's
printed report and its journal must show each, and the pilot's must be clean.

Run: PYTHONPATH=<project>/tools/nonet python3 tests/test_live_run_plan.py
"""
import collections
import contextlib
import datetime
import hashlib
import io
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import net  # noqa: E402
import r2  # noqa: E402
import rpc  # noqa: E402
import scan  # noqa: E402
import test_S12b as s12b  # noqa: E402
import test_XBATCH as xb  # noqa: E402
import test_XNET3 as x3  # noqa: E402
import r2run  # noqa: E402
from classify import sel  # noqa: E402

PLAN = os.environ.get("PQ_PLAN") or os.path.join(ROOT, "docs", "release", "first-live-run-plan.md")
WORDS = ("python3 ", "python ", "mkdir ", "shasum ", "awk ", "head ", "cp ", "mv ", "rm ", "sh ", "bash ", "cd ",
         "curl ", "export ", "RUN=")
SHELL = ("mkdir", "shasum", "awk")                    # local, no network: run as written in a shell
FROZEN = "docs/release/release-two-method.frozen.sha256"     # written once, when the note is frozen
FROZEN_CHECK = "shasum -a 256 -c " + FROZEN
NOT_RUN = ["RUN=/path/of/your/choice", "shasum -a 256 -c tools/accepted.sha256"]   # the only lines that may be marked
FILL = {"{OPS_A}": "publicnode.com,nownodes.io,drpc.org",            # test_R2FLOOR_b_tester's disjoint sets
        "{OPS_B}": "blastapi.io,cloudflare-eth.com,optimism.io,tenderly.co",
        "{CEIL_TOTAL}": "20000", "{CEIL_HOST}": "20000",
        # short readings: 50 rows in groups of 17 are three groups; the bounds are on the injected clock
        "{GROUP_SIZE}": "17", "{LAG}": "2", "{PILOT_SECONDS}": "1000", "{GROUP_SECONDS}": "1000",
        "{CEIL_RUN}": "1000000", "{WINDOW}": "10000000", "{RATE_WAIT}": "30"}
FLAGGED = r"python3 -E -s -X pycache_prefix=\S+ "                      # how the driver and the sum must be started
# the canary cases, per full-run group, in both readings: evidence chain id -> what its host does
SUM_FULL = ("python3 -E -s -X pycache_prefix=$RUN/pycache exposure-scanner/r2.py sum $RUN/rows.json "
            "$RUN/full/journal.jsonl --out $RUN/totals")
SIGNED_ON = 42161          # the plain owner key has signed on this evidence chain: exposed where the chain is read
CASES = {1: {8453: "short history"}, 3: {42161: "transaction hashes only", 10: "stuck head"}}
MAIN_HOSTS = {net.host(u) for c_id, _, us in rpc.CHAINS.values() if c_id == 1 for u in us}
OTHER = {net.host(u): int(ref.split(":")[1]) for ref, (_, urls) in scan._other_chains(1).items() for u in urls}
SHAPES = ("plain", "multisig", "timelock")


class Timelock(xb.Contract):
    """A timelock with a minimum delay whose proposer role is held by one key; its role holders come from logs."""

    def __init__(self, proposer, delay):
        self.proposer = proposer.lower()
        super().__init__(views={"getMinDelay()": xb.word(delay), "hasRole(bytes32,address)": "0x"})

    def call(self, frm, data):
        if data[:10] == sel("hasRole(bytes32,address)"):
            return xb.word(1 if "0x" + data[-40:] == self.proposer else 0)
        return super().call(frm, data)


def shape(i, name):
    """-> (target, {address: contract}) of list line i+1 in that shape. Addresses above 0x10000 (not burnt)."""
    t = "0x%040x" % (0x30000 + i)
    if name == "plain":                                  # owner() is one key, an EOA (test_XBATCH case "a")
        return t, {t: xb.two_step(xb.K)}
    if name == "multisig":                               # owned by a 2-of-3 wallet of the common multisig design
        w = "0x%040x" % (0x40000 + i)
        return t, {t: xb.two_step(w), w: xb.safe_2_of_3()}
    tl = "0x%040x" % (0x50000 + i)                       # owned by a timelock, 2 days, with a proposer
    return t, {t: xb.two_step(tl), tl: Timelock("0x%040x" % (0x60000 + i), 2 * 86400)}


LINES = [shape(i, SHAPES[(i - 49) % 3]) for i in range(50)]   # 50 lines; line 50, the pilot's, is plain
LIST = [t for t, _ in LINES]
SHAPE_OF = {t: SHAPES[(i - 49) % 3] for i, t in enumerate(LIST)}
CONTRACTS = {a: c for _, cs in LINES for a, c in cs.items()}


def is_command(span):
    """A backticked span that is a command: a known command word, a variable setting, `env`, `./`, any python, or
    anything with a space that names exposure-scanner/."""
    return span.startswith(WORDS + ("env ", "./", "python")) or bool(re.match(r"[A-Za-z_][A-Za-z0-9_]*=", span)) \
        or (" " in span and "exposure-scanner/" in span)


def plan_text(path=PLAN):
    with open(path, encoding="utf-8") as f:
        return f.read()


def plan_commands(text):
    """[(command, marked not run)] in the plan's order."""
    out = []
    for m in re.finditer(r"`([^`]+)`", text):
        if is_command(m.group(1)):
            out.append((" ".join(m.group(1).split()), text[m.end():].lstrip().startswith("(not run")))
    return out


def other_node(chain_id):
    answers = {"eth_chainId": hex(chain_id), "eth_blockNumber": "0x10", "eth_getCode": "0x",
               "eth_getTransactionCount": "0x0",
               "eth_getBlockByNumber": {"number": "0x10", "hash": "0x" + "cd" * 32, "timestamp": "0x5f5e1000"}}
    return lambda payload: ("json", [{"jsonrpc": "2.0", "id": p["id"], "result": answers[p["method"]]}
                                     for p in payload])


class MainNode(xb.Node):
    def answer(self, m, p):
        return hex(s12b.BLOCK) if m == "eth_blockNumber" else super().answer(m, p)


class Plan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="liveplan-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.run_dir = os.path.join(self.tmp, "run")
        cwd = os.getcwd()
        os.chdir(ROOT)                                # the plan's paths are from the project folder
        self.addCleanup(os.chdir, cwd)
        self.addCleanup(x3.SERVE.clear)
        self.copy = os.path.join(self.tmp, "project")     # shell lines run here: the files they read, and the freeze
        for rel in ("docs/release/release-two-method.md", "tools/accepted.sha256"):
            os.makedirs(os.path.dirname(os.path.join(self.copy, rel)), exist_ok=True)
            shutil.copy(os.path.join(ROOT, rel), os.path.join(self.copy, rel))
        with open(os.path.join(self.copy, "docs/release/release-two-method.md"), "rb") as f, \
                open(os.path.join(self.copy, FROZEN), "w") as g:     # the freeze, as shasum writes it
            g.write("%s  docs/release/release-two-method.md\n" % hashlib.sha256(f.read()).hexdigest())
        # the driver's file check runs on a copy of the scanner folder, listed by a test list written for the copy
        # (no out/ folder and no caches, which r2.file_check refuses or exempts)
        shutil.copytree(os.path.join(ROOT, "exposure-scanner"), os.path.join(self.copy, "exposure-scanner"),
                        ignore=shutil.ignore_patterns("__pycache__", "out", *r2.CACHES))
        listed = []
        for d, _, names in os.walk(os.path.join(self.copy, "exposure-scanner")):
            for n in names:
                with open(os.path.join(d, n), "rb") as f:
                    listed.append("%s  %s\n" % (hashlib.sha256(f.read()).hexdigest(),
                                                 os.path.relpath(os.path.join(d, n), self.copy)))
        with open(os.path.join(self.copy, "tools", "accepted.sha256"), "w") as f:
            f.writelines(sorted(listed, key=lambda x: x.split("  ", 1)[1]))
        self.rig, self.printed = None, {}

    def fill(self, cmd):
        cmd = cmd.replace("$RUN", self.run_dir)
        for k, v in FILL.items():
            cmd = cmd.replace(k, v)
        self.assertNotIn("{", cmd.replace("{print", ""), "a placeholder the test does not fill: " + cmd)
        return cmd

    def write_list(self):
        """The owner's input (not a command): 500 lines would be the list; 50 do here, so the pilot's every-50th
        line picks one."""
        with open(os.path.join(self.run_dir, "list.txt"), "w") as f:
            f.write("\n".join(LIST) + "\n")

    def tool(self, cmd):
        """A python3 exposure-scanner/<tool> command as its own process runs it: (exit code, stderr, net counts)."""
        words = shlex.split(cmd)
        i = next(i for i, w in enumerate(words) if w.endswith(".py"))
        name, argv = os.path.basename(words[i]), [str(s12b.BLOCK) if w in ("N", "P") else w for w in words[i + 1:]]
        if name == "r2run.py":
            return self.driver(argv)
        x3.SERVE.clear()
        node = MainNode(CONTRACTS)
        x3.SERVE.update({h: other_node(c) for h, c in OTHER.items()})
        x3.SERVE.update({h: node.serve for h in MAIN_HOSTS})
        fresh = {"EXTRA_HANDLERS": [x3.Fake], "LOG": None, "_live": False, "_sent": collections.Counter(),
                 "_stopped": None, "_limited": set(), "_dropped": {}, "MAX_TOTAL": 200, "MAX_PER_HOST": 100}
        err = io.StringIO()
        with contextlib.ExitStack() as st:
            for k, v in fresh.items():
                st.enter_context(mock.patch.object(net, k, v))
            st.enter_context(mock.patch.object(rpc, "OPERATORS", None))
            st.enter_context(mock.patch.object(rpc.time, "sleep", lambda s: None))
            st.enter_context(mock.patch.object(r2, "SUM_TREE", (self.copy, "exposure-scanner")))
            st.enter_context(contextlib.redirect_stdout(err))       # scan.py prints its refusals on stdout
            st.enter_context(contextlib.redirect_stderr(err))
            try:
                code = {"scan.py": lambda: scan.main(argv), "r2.py": lambda: r2.main(argv)}[name]()
            except SystemExit as exc:                 # argparse: the command line was refused
                code = exc.code
            counts = net.counts()
        return code, err.getvalue(), counts

    def harness(self):
        """test_GROUPS's world, clock and run_child seam, one per test, made on first use."""
        import test_GROUPS as gr                   # here: test_GROUPS imports this module
        if self.rig is None:
            world, clock = gr.World(), gr.Clock()
            self.rig = (gr, world, clock, gr.Seam(clock, world))
        return self.rig

    def driver(self, argv):
        """The driver as its own process runs it, from the project copy: (exit code, what it printed, None). Its
        `size` mode (F2-c) reads the pilot's files only: no harness."""
        if argv[:1] == ["size"]:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = r2run.main(argv)
            self.printed["size"] = out.getvalue()
            return code, out.getvalue(), None
        gr, world, clock, seam = self.harness()
        gr.serve(world)
        out = io.StringIO()
        cwd = os.getcwd()
        os.chdir(self.copy)                        # --accepted and --scanner-dir are relative to the project folder
        try:
            with contextlib.ExitStack() as st:
                for k, v in gr.FRESH().items():
                    st.enter_context(mock.patch.object(net, k, v))
                for obj, k, v in ((rpc, "OPERATORS", None), (r2run, "_clock", clock), (r2run, "_sleep", clock.sleep),
                                  (r2run, "run_child", seam), (r2run, "_utc", lambda: (     # F2-c: journal times
                                      datetime.datetime(2026, 1, 1) + datetime.timedelta(seconds=clock())   # on the
                                  ).strftime("%Y-%m-%dT%H:%M:%SZ")),                                         # same clock
                                  (r2run, "HERE", os.path.join(self.copy, "exposure-scanner"))):
                    st.enter_context(mock.patch.object(obj, k, v))
                st.enter_context(contextlib.redirect_stdout(out))
                code = r2run.main(argv)
        finally:
            os.chdir(cwd)
        self.printed[argv[argv.index("--run") + 1]] = out.getvalue()
        return code, out.getvalue(), None

    def do(self, cmd):
        """-> (exit code, stderr, net counts or None). Any command the test cannot run fails the test."""
        if self.runnable(cmd) == "shell":
            self.assertFalse(re.search(r"[;&|`]|\$\(", cmd), "one plain command per line: " + cmd)
            p = subprocess.run(cmd, shell=True, cwd=self.copy, capture_output=True, text=True, stdin=subprocess.DEVNULL)
            return p.returncode, p.stderr, None
        self.assertEqual(self.runnable(cmd), "tool", "a command in the plan that is neither run here nor marked not "
                                                     "run: " + cmd)
        return self.tool(cmd)

    @staticmethod
    def runnable(cmd):
        if cmd.split()[0] in SHELL and not re.search(r"[;&|`]|\$\(", cmd):
            return "shell"
        if re.match(r"python3 exposure-scanner/(scan|r2)\.py ", cmd) or \
                re.match(FLAGGED + r"exposure-scanner/(r2run\.py |r2\.py sum )", cmd):
            return "tool"
        return None

    def sends(self, log):
        with open(log) as f:
            return sum(1 for ln in f if "send" in ln.split()[1:3])

    def summary(self, folder):
        with open(os.path.join(folder, "summary.json")) as f:
            return json.load(f)

    def static_checks(self, text):
        """What the plan must say before anything runs: only the allowed lines marked "not run", every other command
        one this test runs, each compare a reading against that reading's own replay, and no names or claims."""
        self.assertNotIn("```", text, "commands go in inline backticks, where this test finds them")
        cmds = plan_commands(text)
        self.assertEqual([c for c, m in cmds if m], NOT_RUN, "only these lines may be marked not run")
        for c, m in cmds:
            if not m:
                self.assertTrue(self.runnable(c), "a command this test cannot run: " + c)
        hosts = {net.host(u) for _, _, us in rpc.CHAINS.values() for u in us} | set(OTHER) | MAIN_HOSTS
        named = [h for h in hosts | {rpc.operator("https://" + h) for h in hosts} if h in text]
        self.assertEqual(named, [], "the plan names no host or operator")
        for word in ("safe", "secure", "compliant"):
            self.assertNotRegex(text.lower(), r"\b%s\b" % word)
        scans = [shlex.split(c) for c, m in cmds if not m and c.startswith("python3 exposure-scanner/scan.py")]
        live = {a[a.index("--out") + 1]: a[a.index("--record") + 1] for a in scans if "--live" in a}
        replays = {a[a.index("--out") + 1]: a[a.index("--replay") + 1] for a in scans if "--replay" in a}
        compared = []
        for c, m in cmds:
            a = shlex.split(c)
            if not m and a[2:3] == ["compare"]:
                x, y = a[3:5]
                self.assertIn(x, live, "compare names a live reading first: " + c)
                self.assertEqual((y, replays.get(y)), (x + "-replay", live[x]),
                                 "compare's second folder is that reading's replay of its own recording: " + c)
                compared.append(x)
        self.assertEqual(sorted(compared), sorted(x for x in live if "pilot" not in x), "each full reading compared")
        runs, summed = {}, set()                  # short readings: each driver run summed from its own journal
        for c, m in cmds:
            if m or not re.search(r"exposure-scanner/(r2run\.py |r2\.py sum )", c):
                continue
            self.assertRegex(c, "^" + FLAGGED, "the driver and the sum start with -E -s -X pycache_prefix: " + c)
            a = shlex.split(c)[6:]                # after python3, its four options and the script
            if a[0] == "size":                    # F2-c: the full run's numbers, from a driver run's own journal
                self.assertIn(os.path.dirname(a[1]), runs, "size reads a journal no driver run before it wrote: " + c)
                continue
            if a[0] == "sum":
                self.assertIn(os.path.dirname(a[2]), runs, "a sum of a journal no driver run before it wrote: " + c)
                self.assertEqual(runs[os.path.dirname(a[2])], a[1], "a sum of another row file than its run's: " + c)
                summed.add(os.path.dirname(a[2]))
            else:
                runs[a[a.index("--run") + 1]] = a[0]
        self.assertEqual(sorted(summed), sorted(runs), "each driver run is summed from its own journal")
        return cmds

    def walk(self, text, upto_live=False):
        """Run every unmarked command in order; -> (commands run, {--out: (command, summary or None)})."""
        ran, done, checked = [], {}, False
        for cmd, marked in plan_commands(text):
            if marked:
                continue
            cmd = self.fill(cmd)
            argv = shlex.split(cmd)
            if ("--live" in argv or "exposure-scanner/r2run.py" in argv) and not checked:   # before the first live read
                with open(os.path.join(self.run_dir, "scanner-version.txt")) as f, \
                        open(os.path.join(self.copy, "tools", "accepted.sha256"), "rb") as g:
                    self.assertEqual(f.read().split()[:1], [hashlib.sha256(g.read()).hexdigest()],
                                     "scanner-version.txt is the sha256 of tools/accepted.sha256")
                self.assertIn(FROZEN_CHECK, ran, "the method note is checked against its frozen hash before the "
                                                 "first live read")
                if upto_live:
                    return ran, done
                checked = True
            code, err, counts = self.do(cmd)
            self.assertEqual(code, 0, "%s\n%s" % (cmd, err))
            ran.append(cmd)
            if cmd.startswith("mkdir"):
                self.write_list()
            if "--live" in argv:                       # a send line per counted request, within the ceilings
                s = self.summary(argv[argv.index("--out") + 1])
                self.assertEqual(self.sends(argv[argv.index("--live") + 1]), s["http_total"])
                self.assertIsNone(counts["stopped"])
                self.assertLessEqual(max(s["http_requests"].values()), int(argv[argv.index("--max-per-host") + 1]))
                self.assertEqual((s["replay"], s["logs"]), (False, "rpc"))
                done[argv[argv.index("--out") + 1]] = (cmd, s)
            if "--replay" in argv:
                self.assertEqual(counts["http_total"], 0)
                done[argv[argv.index("--out") + 1]] = (cmd, None)
            if argv[2:3] == ["agree"] or argv[6:7] == ["sum"]:
                done[argv[argv.index("--out") + 1]] = (cmd, None)
            if "exposure-scanner/r2run.py" in argv and "--run" in argv:
                done[argv[argv.index("--run") + 1]] = (cmd, None)
        return ran, done

    def shape_cost(self, name):
        """Main-host requests of one reading of one contract of this shape, read alone (counts only)."""
        t = next(x for x in LIST if SHAPE_OF[x] == name)
        d = os.path.join(self.tmp, "alone-" + name)
        os.makedirs(d)
        with open(os.path.join(d, "rows.json"), "w") as f:
            json.dump([{"row_id": "r001", "target": "eip155:1:" + t}], f)
        code, err, c = self.do(("python3 exposure-scanner/scan.py %s/rows.json --rules control-1 --block N --logs rpc "
                                "--operators %s --out %s/r --record %s/fx --records %s/rec --overrides %s/none --live "
                                "%s/log --max-requests 20000 --max-per-host 20000") % ((d, FILL["{OPS_A}"]) + (d,) * 5))
        self.assertEqual(code, 0, err)
        return sum(n for h, n in c["http_requests"].items() if h in MAIN_HOSTS)

    def canary_hosts(self, gr):
        """A seam hook: before each live reading, fresh F2 canary nodes for the evidence chains' hosts; in the full
        run's groups named in CASES, one chain's host does what the case says."""
        def h(argv, args):
            if "--live" not in args:
                return args
            out = args[args.index("--out") + 1]
            case = CASES.get(int(os.path.basename(out)[1:4]), {}) \
                if os.path.basename(os.path.dirname(out)) == "full" else {}
            nodes = {}
            for cid in set(gr.EVIDENCE.values()):
                kind = case.get(cid)
                nodes[cid] = gr.Evidence(cid, txs=(lambda b: ["0x" + "ab" * 32]) if kind == "transaction hashes only"
                                         else None, nonces={xb.K: "0x5"} if cid == SIGNED_ON else None)
                if kind == "stuck head":
                    nodes[cid].ts0 = s12b.BLOCK_TS - 10 ** 6         # its newest block is older than the main one
                nodes[cid].short = kind == "short history"          # the oldest read block gone at the end
            x3.SERVE.update({host: nodes[cid] for host, cid in gr.EVIDENCE.items()})
            return args
        return h

    @staticmethod
    def planted_ceiling(argv, args):
        """A seam hook: group 2 of the full run fails. Both its readings, on both attempts, get a request ceiling of
        12, reached before any row (a test's fault, not the plan's)."""
        out = args[args.index("--out") + 1] if "--out" in args else ""
        if "--live" in args and os.path.basename(os.path.dirname(out)) == "full" \
                and os.path.basename(out).startswith("g002-"):
            args[args.index("--max-requests") + 1] = "12"
        return args

    def test_plan_runs_as_written(self):
        text = plan_text()
        cmds = self.static_checks(text)
        gr, world, clock, seam = self.harness()
        seam.before += [self.canary_hosts(gr), self.planted_ceiling]
        ran, done = self.walk(text)
        self.assertEqual(len(ran), sum(1 for _, m in cmds if not m), "every unmarked command was run")
        R = self.run_dir + "/"
        self.assertEqual(sorted(k[len(R):] for k in done), ["full", "pilot", "pilot-totals", "totals"])
        with open(R + "scanner-version.txt") as f:
            version = f.read().split()[0]
        jr, after = {}, {}
        for run in ("pilot", "full"):
            with open(R + run + "/journal.jsonl") as f:
                jr[run] = [json.loads(x) for x in f]
            self.assertEqual(jr[run][0]["scanner_version"], version, "the driver ran the version the plan wrote down")
            after[run] = [x for x in jr[run] if x["kind"] == "after"]
        self.assertEqual([len(g["rows"]) for g in jr["full"][0]["groups"]], [17, 17, 16])
        self.assertEqual([(a["group"], a["attempt"], a["verdict"].split(":")[0]) for a in after["full"]],
                         [(1, 1, "read"), (2, 1, "failed"), (2, 2, "failed"), (3, 1, "read")])
        self.assertEqual([(a["group"], a["verdict"]) for a in after["pilot"]], [(1, "read")])
        for a in after["full"][1:3]:                                  # group 2: the planted ceiling, before any row
            self.assertEqual(a["wrote_rows"], {"a": False, "b": False})
            self.assertTrue(all(v.startswith("request ceiling reached") for v in a["stopped"].values()), a["stopped"])
        for a in after["pilot"] + [after["full"][0], after["full"][3]]:
            self.assertEqual((a["log_check"], a["replay"]), ({"a": "ok", "b": "ok"}, {"a": "equal", "b": "equal"}))

        # The canary report: clean in the pilot; each of the cases in the journal and the printed report.
        clean = re.compile(r"  reading [ab]: evidence chain eip155:\d+: full-transaction block served: yes; canary "
                           r"source: 2 blocks before N; canary checks: \d+; hosts dropped: none; oldest read block "
                           r"readable at the end: "
                           r"yes; rows in doubt: 0$", re.M)
        self.assertEqual(after["pilot"][0]["canary_clean"], {"a": True, "b": True})
        self.assertEqual(len(clean.findall(self.printed[R + "pilot"])), 2 * len(set(gr.EVIDENCE.values())))
        full = self.printed[R + "full"]
        g1, g3 = after["full"][0], after["full"][3]
        for x in "ab":
            with self.subTest(case="short history", reading=x):
                c = g1["evidence_canary"][x]["eip155:8453"]
                self.assertEqual((c["end_readable"], c["full_tx_block"], c["doubt"], c["rows_in_doubt"]),
                                 (False, True, None, 0))
                self.assertFalse(g1["canary_clean"][x])
                self.assertRegex(full, r"reading %s: evidence chain eip155:8453: full-transaction block served: yes; "
                                       r"canary source: 2 blocks before N; canary checks: \d+; hosts dropped: "
                                       r"none; oldest read block readable at the end: no; rows in doubt: 0" % x)
            for cid, served, why in ((42161, "no", "no canary, no ordinary signed transaction"),
                                     (10, "not reported", "is older than the main block")):
                with self.subTest(case=CASES[3][cid], reading=x):
                    c = g3["evidence_canary"][x]["eip155:%d" % cid]
                    self.assertIn(why, c["doubt"])
                    self.assertEqual(c["full_tx_block"], {"no": False, "not reported": None}[served])
                    self.assertGreater(c["rows_in_doubt"], 0)
                    self.assertFalse(g3["canary_clean"][x])
                    self.assertIn("reading %s: evidence chain eip155:%d: full-transaction block served: %s;"
                                  % (x, cid, served), full)
                    self.assertIn("reading %s: all %d rows in doubt: evidence chain eip155:%d had no usable host"
                                  % (x, c["rows_in_doubt"], cid), full)

        # Each group's readings asked disjoint operators and cost no more than their rows read alone (counts only).
        cost = {n: self.shape_cost(n) for n in SHAPES}               # each shape read alone, once
        rows_of = {"pilot": {1: LIST[49:]}, "full": {1: LIST[:17], 3: LIST[34:]}}
        for run, groups in rows_of.items():
            for g, rows in groups.items():
                s = {x: self.summary("%s%s/g%03d-1-%s" % (R, run, g, x)) for x in "ab"}
                ops = [{rpc.operator("https://" + h) for h, n in s[x]["http_requests"].items() if n} for x in "ab"]
                self.assertFalse(ops[0] & ops[1])
                for x in "ab":
                    main = sum(n for h, n in s[x]["http_requests"].items() if h in MAIN_HOSTS)
                    self.assertLessEqual(main, sum(cost[SHAPE_OF[t]] for t in rows),
                                         "a reading costs more than its rows read alone: %s %d" % (run, g))

        # The sum: group 2 is could not be checked; groups 1 and 3 land where their shapes do, both readings agreeing.
        # The timelock rows land on line E "a route may exist, none could be stated": its proposer is found only from
        # RoleGranted logs, this local node answers no logs, and an rpc log source gives no deployment block, so the
        # role holders are never complete. Pinned as it is today.
        counted = LIST[:17] + LIST[34:]
        n = {k: sum(1 for t in counted if SHAPE_OF[t] == k) for k in SHAPES}
        with open(R + "totals.json") as f:
            doc = json.load(f)
        self.assertEqual([(g["group"], g["verdict"]) for g in doc["groups"]], [(1, "read"), (2, "failed"), (3, "read")])
        self.assertEqual((doc["rows"], doc["readings"]["differed"]), (50, []))
        f = doc["floor"]
        self.assertEqual({r: {c: v for c, v in cols.items() if v} for r, cols in f["table_a"].items() if any(cols.values())},
                         {"1 key": {"0 s": n["plain"]}, "2 keys": {"0 s": n["multisig"]}})
        self.assertEqual({k: v for k, v in f["lines"].items() if v},
                         {"a route may exist, none could be stated": n["timelock"], r2.UNCHECKED: 17})
        # The ruling on review F1, pinned: group 3's evidence chains are in doubt (the key's chain among them), so
        # each of its rows whose route names a key (plain, multisig) is counted with a failed read (line R); its
        # timelock rows name no key (their proposer is not found here) and get none, and none is could not be checked
        # for it (17 there: group 2's rows only, above). F2b (review 09, finding 2): line B is X of the Y routes in
        # Table A whose reads all succeeded, so group 3's key rows are in Table A and in neither X nor Y; only group
        # 1's rows are in Y, and its plain rows, whose key was seen on that chain, in X. The method note's sentence on
        # line B is written from this printed line, and these lines test it.
        self.assertEqual(f["failed_read"], sum(1 for t in LIST[34:] if SHAPE_OF[t] != "timelock"))
        x = sum(1 for t in LIST[:17] if SHAPE_OF[t] == "plain")
        y = sum(1 for t in LIST[:17] if SHAPE_OF[t] != "timelock")
        self.assertEqual((f["exposed_all_read"], f["table_a_all_read"]), (x, y))
        self.assertEqual(sum(sum(c.values()) for c in f["table_a"].values()) - f["failed_read"], y)
        with open(R + "totals.md") as fh:
            line_b = [ln for ln in fh.read().splitlines() if ln.startswith("On at least")]
        self.assertEqual(line_b, ["On at least %d of the %d routes in Table A whose reads all succeeded, every key is "
                                  "exposed (seen on a chain read). A key not seen may still be exposed on a chain not "
                                  "read." % (x, y)])
        self.assertIn("On %d further routes every key was seen exposed, but not by both readings; they are not "
                      "counted." % f["exposed_one_reading"], self.totals_md(R))          # F2-c (H3): both readings
        with open(os.path.join(ROOT, "docs", "release", "release-two-method.md")) as fh:     # its rehearsal figures
            self.assertIn("In the offline rehearsal on made-up data (`tests/test_live_run_plan.py`: local fake nodes "
                          "and made-up contracts, no chain read), where one group's other chains had no usable host, "
                          "line R counted %d contracts with a failed read and line B read \"On at least %d of the %d "
                          "routes in Table A whose reads all succeeded, every key is exposed\". These two figures come "
                          "from that rehearsal, not from any chain." % (f["failed_read"], x, y), fh.read())
        # Item B (i), the three share tables: those same group 3 rows are could not be checked there (28 = group 2's 17
        # and group 3's 11), and its timelock rows stay "not known" with group 1's.
        for k, rowsd in doc["dimensions"].items():
            with self.subTest(share_table=k):
                got = {x["bucket"]: x["rows"] for x in rowsd}
                self.assertEqual((got[r2.UNCHECKED], got["not known"]), (17 + f["failed_read"], n["timelock"]))
        # The go rule (plan section 4, item C1): each check it names, on the pilot's own outputs; check 4, the hand
        # comparison, is marked not run (done by people). The pilot totals print Table A.
        with open(R + "pilot-totals.json") as f:
            doc = json.load(f)
        self.assertEqual((doc["rows"], doc["floor"]["table_a"]["1 key"]["0 s"]), (1, 1))     # the pilot's plain row
        self.assertTrue(all(next(x["rows"] for x in rowsd if x["bucket"] == r2.UNCHECKED) == 0
                            for rowsd in doc["dimensions"].values()), "go rule 1")
        self.assertEqual(doc["readings"]["differed"], [], "go rule 2")
        # go rule 3 (F2-c, ruling A): the plan's `size` command, run above on the pilot's own files, printed a group
        # size; the request figures it prints carry no pass or fail
        self.assertRegex(self.printed["size"], r"(?m)^GROUP_SIZE (10|5|2)$", "go rule 3")
        # ruling B's three outcomes, on copies of this pilot with a planted time (its plan: 1 row, so s <= 39.2: 10;
        # <= 78.4: 5; above 196: not asked for), through the plan's own `size` command
        size = [c for c, m in plan_commands(text) if not m and " size " in c]
        self.assertEqual(len(size), 1, "the plan runs size once")
        for s, code, g, gs in ((39.2, 0, 10, 1176), (39.201, 0, 5, 589), (196.001, 1, None, None)):
            with self.subTest(pilot_time=s):
                got, out = self.size_case(R, size[0], s)
                self.assertEqual(got, code, out)
                if g is None:
                    self.assertRegex(out, r"\nGROUP_SIZE not asked for: 3 x dur x 2 / 1 = 1177 s, more than 1176 s\n$")
                    continue
                fig = {ln.split()[0]: int(ln.split()[1]) for ln in out.splitlines()[1:]}
                sm = [self.summary(R + "pilot/g001-1-" + x) for x in "ab"]
                h, t = max(max(x["http_requests"].values()) for x in sm), max(x["http_total"] for x in sm)
                hosts = sum(len(v) for v in jr["pilot"][0]["hosts"].values())
                n, w = 50 // g, math.ceil(s) + 61
                win = n * (2 * (gs + 130) + 2 * 30 + math.ceil(round(3 * (w - s), 6))) + \
                    (4 * hosts + 2 * hosts * math.ceil(n / 40)) * 90 + gs + 120
                self.assertEqual(fig, {"GROUP_SIZE": g, "GROUP_SECONDS": gs, "CEIL_HOST": 3 * h * g,
                                       "CEIL_TOTAL": 3 * t * g, "CEIL_RUN": n * (4 * 3 * t * g + 100), "WINDOW": win})
        self.assertIn("(not run: done by people)", text)
        with open(R + "pilot-totals.md") as f:
            self.assertRegex(f.read(), r"Table A\. Fewest keys for a full power, by delay read\n\n.*\n.*\n\| 1 key \| 1 \| 0 \| 0 \| 0 \|")

    def totals_md(self, R):
        with open(R + "totals.md") as fh:
            return fh.read()

    def size_case(self, R, cmd, s):
        """A copy of the pilot's run folder whose last after line says the longer reading took s seconds and whose end
        line is ceil(s) + 60 s after the plan line; the plan's size command run on it. -> (exit code, printed)."""
        case = os.path.join(self.tmp, "pilot-%s" % s)
        shutil.copytree(R + "pilot", case)
        with open(os.path.join(case, "journal.jsonl")) as f:
            lines = [json.loads(x) for x in f]
        after = [x for x in lines if x["kind"] == "after"][-1]
        after["seconds"] = {"a": s, "b": 0.5}
        t0 = datetime.datetime.strptime(lines[0]["time"], "%Y-%m-%dT%H:%M:%SZ")
        lines[-1]["time"] = (t0 + datetime.timedelta(seconds=math.ceil(s) + 60)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with open(os.path.join(case, "journal.jsonl"), "w") as f:
            f.write("".join(json.dumps(x, sort_keys=True) + "\n" for x in lines))
        argv = shlex.split(self.fill(cmd).replace(R + "pilot/", case + "/"))
        return self.driver(argv[argv.index("size"):])[:2]

    def altered(self, old, new):
        text = plan_text()
        self.assertEqual(text.count(old), 1, old)
        return text.replace(old, new)

    def test_the_test_fails_on_a_command_wrongly_marked_not_run(self):            # review M1
        c = "`%s`" % SUM_FULL
        text = self.altered(c, c + " (not run: x)")
        with self.assertRaisesRegex(AssertionError, "only these lines may be marked not run"):
            self.static_checks(text)

    def test_the_test_fails_on_a_scanner_version_of_the_wrong_file(self):         # review M2
        text = self.altered("`shasum -a 256 tools/accepted.sha256 > $RUN/scanner-version.txt`",
                            "`shasum -a 256 docs/release/release-two-method.md > $RUN/scanner-version.txt`")
        self.static_checks(text)                      # the plan reads well; only running it shows the wrong value
        with self.assertRaisesRegex(AssertionError, "scanner-version.txt is the sha256"):
            self.walk(text, upto_live=True)

    def test_the_test_fails_on_an_unmarked_command_with_a_variable_setting(self):  # review M3
        c = "`%s`" % SUM_FULL
        text = self.altered(c, c + "\n- `PYTHONPATH=x python3 exposure-scanner/scan.py --bogus`")
        with self.assertRaisesRegex(AssertionError, "a command this test cannot run"):
            self.static_checks(text)

    def test_the_test_fails_on_a_reading_compared_with_itself(self):             # review M5 (SR2 review F8 (b))
        """The plan has no compare line now (the driver compares); one is appended, after a live reading and its
        replay, so the check that a compare names that reading's own replay stays exercised."""
        text = plan_text() + "".join("\n- `python3 exposure-scanner/%s`" % c for c in (
            "scan.py $RUN/rows.json --rules control-1 --block N --logs rpc --operators {OPS_A} --out $RUN/x --record "
            "$RUN/x-fx --records $RUN/records-x --overrides $RUN/none --live $RUN/x.log --max-requests 1 "
            "--max-per-host 1",
            "scan.py $RUN/rows.json --rules control-1 --block N --logs rpc --replay $RUN/x-fx --out $RUN/x-replay "
            "--records $RUN/records-x-replay --overrides $RUN/none",
            "r2.py compare $RUN/x $RUN/x"))
        with self.assertRaisesRegex(AssertionError, "that reading's replay"):
            self.static_checks(text)

    def test_the_test_fails_on_a_sum_of_another_runs_journal(self):              # short readings
        text = self.altered("r2.py sum $RUN/rows-pilot.json $RUN/pilot/journal.jsonl",
                            "r2.py sum $RUN/rows-pilot.json $RUN/full/journal.jsonl")
        with self.assertRaisesRegex(AssertionError, "no driver run before it wrote"):
            self.static_checks(text)

    def test_the_test_fails_on_a_sum_started_without_the_flags(self):            # short readings (13 F8, F20)
        text = self.altered(SUM_FULL, SUM_FULL.replace("-E -s -X pycache_prefix=$RUN/pycache ", ""))
        with self.assertRaisesRegex(AssertionError, "start with -E -s -X"):
            self.static_checks(text)

    def test_the_test_fails_when_the_frozen_check_is_removed(self):               # review A3-1 (a)
        text = self.altered("`%s`" % FROZEN_CHECK, "the frozen hash")
        self.static_checks(text)
        with self.assertRaisesRegex(AssertionError, "checked against its frozen hash"):
            self.walk(text, upto_live=True)

    def test_the_test_fails_when_the_note_changes_after_the_freeze(self):        # review A3-1 (b)
        with open(os.path.join(self.copy, "docs/release/release-two-method.md"), "a") as f:
            f.write("\nA line added after the freeze.\n")
        with self.assertRaisesRegex(AssertionError, FROZEN_CHECK):
            self.walk(plan_text(), upto_live=True)

    def test_the_plan_passes_the_checks_before_the_first_live_read(self):
        self.static_checks(plan_text())
        self.walk(plan_text(), upto_live=True)

    def test_an_unmarked_command_the_test_cannot_run_fails(self):
        cmds = plan_commands("x\n- `curl https://example.org`\n- `shasum -a 256 -c tools/accepted.sha256` (not run: x)\n")
        self.assertEqual(cmds, [("curl https://example.org", False), ("shasum -a 256 -c tools/accepted.sha256", True)])
        with self.assertRaises(AssertionError):
            self.do(cmds[0][0])

    def test_each_driver_run_has_its_own_folder(self):
        """No reading is started by hand; the pilot and the full run are two driver runs in two folders, each with
        the two operator sets (the driver names each reading's folder, recording and log: test_GROUPS)."""
        cmds = [c for c, m in plan_commands(plan_text()) if not m]
        self.assertEqual([c for c in cmds if "--live" in c], [])
        runs = [shlex.split(c)[6:] for c in cmds if "exposure-scanner/r2run.py" in c and "--run" in c]
        self.assertEqual(len(runs), 2)
        self.assertEqual(len({a[a.index("--run") + 1] for a in runs}), 2)
        for a in runs:
            self.assertEqual((a[a.index("--ops-a") + 1], a[a.index("--ops-b") + 1]), ("{OPS_A}", "{OPS_B}"))


if __name__ == "__main__":
    unittest.main()
