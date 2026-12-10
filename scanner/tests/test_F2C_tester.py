# SPDX-License-Identifier: Apache-2.0
"""F2-c tester: line B and the share tables on two readings (the rulings on review findings 1 and 2: "every key
exposed" is judged on the LOW merge; a row every-exposed on the high merge only is "with a note"), the sum check of
`_merge`, `r2run.py size` (rulings A and B), and the ceilings paragraph shared by the note and the plan. Fixtures
from the builder's test_r2_floor.py and test_r2.py; expected values from the rulings, not from the builder's tests."""
import contextlib
import datetime
import io
import json
import math
import os
import sys
import tempfile
import unittest
from decimal import Decimal
from fractions import Fraction

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import r2  # noqa: E402
import r2run  # noqa: E402
from test_r2 import power, result  # noqa: E402
from test_r2_floor import Floor, entry, fig, graph  # noqa: E402

EVERY = r2.EXPOSED[0]
RF = {"move-funds": power("not-resolved", reasons=["read-failed"])}


def tied(seen_p):
    """Two one-key no-delay routes: p (upgrade, k0) and q (move-funds, k1); the reading sees only one key."""
    return {"upgrade": fig(1, 0, v=int(seen_p)), "move-funds": fig(1, 0, v=int(not seen_p), ids=["k1"], edges=("e2",))}


def one(keys, v, pv=0, delay=0):
    return {"upgrade": fig(keys, delay, v=v, pv=pv)}


class Readings(Floor):
    def setUp(self):
        super().setUp()
        self.rows = self.rows[:3]
        self.rows_path = self.path("rows3.json", json.dumps(self.rows))
        self.rec_b = self.path("b.jsonl", '{"made": "up-b"}\n')

    def docs(self, by_row):
        out = {}
        for r in self.rows:
            d = result(r, power())
            d["powers"].update(by_row.get(r["row_id"], {}))
            out[r["row_id"]] = d
        return out

    def agree(self, a, b):
        """-> (floor, exposed buckets, doc) of `agree` over readings A and B ({row: {power: result}})."""
        gs = {r["row_id"]: graph(r["target"], extra_edges=[{"id": "e2", "from": "k1", "to": r["target"]}])
              for r in self.rows}
        ra = self.mkrun("A", self.docs(a), graphs=gs)
        rb = self.mkrun("B", self.docs(b), run_id="run-b", graphs=gs, http_requests={"b.zq.example": 4},
                        host_operators={"b.zq.example": "zq.example"})
        out = os.path.join(self.d, "agree")
        code, err = self.main("agree", ra, rb, self.rows_path, "--recording", self.rec, "--recording", self.rec_b,
                              "--out", out)
        self.assertEqual(code, 0, err)
        with open(out + ".json") as f:
            doc = json.load(f)
        return doc["floor"], {x["bucket"]: x["rows"] for x in doc["dimensions"]["exposed"]}, doc

    def xuy(self, a, b):
        f = self.agree(a, b)[0]
        return f["exposed_all_read"], f["exposed_one_reading"], f["table_a_all_read"]

    def test_tied_routes_not_in_x_counted_in_u_with_a_note(self):
        for p in (True, False):
            with self.subTest(a_sees_p=p):
                f, ex, doc = self.agree({"r001": tied(p)}, {"r001": tied(not p)})
                self.assertEqual((f["exposed_all_read"], f["exposed_one_reading"], f["table_a_all_read"]), (0, 1, 1))
                self.assertEqual((ex.get(EVERY, 0), ex.get("some keys exposed", 0), ex.get("with a note", 0)), (0, 0, 1))
                self.assertEqual(doc["readings"]["differed"], [])
        f, ex, _ = self.agree({"r001": tied(True)}, {"r001": tied(True)})
        self.assertEqual((f["exposed_all_read"], f["exposed_one_reading"], ex.get(EVERY, 0)), (1, 0, 1))

    def test_every_on_high_merge_only_is_with_a_note_never_some_keys(self):
        for other in (one(2, 1), one(2, 0, pv=2), one(2, 1, pv=1)):
            for a, b in ((one(2, 2), other), (other, one(2, 2))):
                with self.subTest(a=a, b=b):
                    f, ex, _ = self.agree({"r002": a}, {"r002": b})
                    self.assertEqual((ex.get(EVERY, 0), ex.get("some keys exposed", 0), ex.get("keys probably exposed", 0),
                                      ex.get("with a note", 0)), (0, 0, 0, 1))
                    self.assertEqual((f["exposed_all_read"], f["exposed_one_reading"]), (0, 1))

    def test_failed_read_row_in_neither_x_y_nor_u(self):
        for a, b in ((one(1, 1), one(1, 0)), (one(1, 0), one(1, 1)), (one(1, 1), one(1, 1))):
            with self.subTest(a=a["upgrade"]["visible"], b=b["upgrade"]["visible"]):
                f = self.agree({"r001": dict(a, **RF)}, {"r001": dict(b, **RF)})[0]
                self.assertEqual(f["table_a"]["1 key"][r2.A_COLS[0]], 1)
                self.assertEqual((f["exposed_all_read"], f["exposed_one_reading"], f["table_a_all_read"]), (0, 0, 0))

    def test_x_within_each_reading_alone_and_x_plus_u_within_y(self):
        cases = [
            ({"r001": tied(True), "r002": one(2, 2), "r003": one(1, 1)},
             {"r001": tied(False), "r002": one(2, 1, pv=1), "r003": one(1, 1)}, (1, 2, 3)),
            ({"r001": one(3, 3), "r002": one(2, 0, pv=2), "r003": dict(one(1, 1), **RF)},
             {"r001": one(3, 3), "r002": one(2, 2), "r003": dict(one(1, 0), **RF)}, (1, 1, 2)),
            ({"r001": tied(True), "r002": one(2, 0), "r003": one(1, 0, delay=3600)},
             {"r001": tied(True), "r002": one(2, 2), "r003": one(1, 1, delay=3600)}, (1, 2, 3)),
            ({"r001": one(1, 0), "r002": one(2, 0), "r003": one(3, 1, pv=2)},
             {"r001": one(1, 0), "r002": one(2, 0, pv=1), "r003": one(3, 2)}, (0, 0, 3)),
        ]
        for a, b, want in cases:
            alone = min(self.xuy(a, a)[0], self.xuy(b, b)[0])
            for x, y in ((a, b), (b, a)):
                with self.subTest(want=want, order=x is a):
                    got = self.xuy(x, y)
                    self.assertEqual(got, want)
                    self.assertLessEqual(got[0], alone)
                    self.assertLessEqual(got[0] + got[1], got[2])

    def test_malformed_triple_in_one_reading_is_differed(self):
        def bad(p, **counts):
            p = dict(p["upgrade"], **counts)
            return {"upgrade": p}
        marked_ok = {"upgrade": fig(1, 0, v=1, marked=[entry(["tv"])])}
        marked_bad = {"upgrade": fig(1, 0, v=1, marked=[dict(entry(["tv"]), visible=1)])}
        for good, wrong in ((one(2, 2), bad(one(2, 1), not_seen=2)),     # sum 3 of 2 keys, ranked lower
                            (one(2, 1), bad(one(2, 2), not_seen=1)),     # sum 3 of 2 keys, ranked higher
                            (bad(one(2, 2), not_seen=1), bad(one(2, 0), not_seen=0)),  # sums 3 and 0
                            (marked_ok, marked_bad)):                    # in a `marked` entry
            for a, b in ((good, wrong), (wrong, good)):
                with self.subTest(a=a, b=b):
                    f, ex, doc = self.agree({"r001": one(1, 1), "r002": a}, {"r001": one(1, 1), "r002": b})
                    self.assertEqual((doc["readings"]["differed"], f["two_readings_differed"]), (["r002"], 1))
                    self.assertEqual((f["exposed_all_read"], f["table_a_all_read"], f["lines"][r2.UNCHECKED]), (1, 1, 1))
                    self.assertEqual(ex.get(r2.UNCHECKED, 0), 1)

    def test_non_int_triple_in_one_reading_is_never_hidden(self):
        for v in (True, "2", -1, 2.0):
            for order in (0, 1):
                with self.subTest(v=v, order=order):
                    pair = [one(2, 2), {"upgrade": dict(one(2, 2)["upgrade"], visible=v)}]
                    a, b = pair[order], pair[1 - order]
                    f, ex, _ = self.agree({"r002": a}, {"r002": b})
                    self.assertEqual((f["exposed_all_read"], f["exposed_one_reading"], f["table_a_all_read"]), (0, 0, 0))
                    self.assertEqual((f["lines"][r2.UNCHECKED], ex.get(EVERY, 0), ex.get(r2.UNCHECKED, 0)), (1, 0, 1))


T0 = datetime.datetime(2026, 12, 9)


def stamp(sec):
    return (T0 + datetime.timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ")


def want_g(secs, planned, lag):
    """The ruling: s (dur in the note's ceilings paragraph) = the longer reading of the last attempt, rounded UP to the
    ms; G = the largest of 10, 5, 2 with ceil(3 x s x G / planned) <= (100 - lag) x 12; None when none fits."""
    s = Fraction(max(math.ceil(Decimal(repr(v)) * 1000) for v in secs)) / 1000
    return next((g for g in (10, 5, 2) if math.ceil(3 * s * g / planned) <= (100 - lag) * 12), None), s


class Size(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name
        lst = os.path.join(self.d, "list.txt")
        with open(lst, "w") as f:
            f.write("".join("0x%040x\n" % (i + 1) for i in range(500)))
        self.rows = os.path.join(self.d, "rows.json")
        r2.rows(lst, self.rows)

    def pilot(self, attempts, planned=10, lag=2):
        """attempts: [(seconds a, seconds b)], the last one read, the others failed. -> journal path."""
        run = os.path.join(self.d, "p%d" % len(os.listdir(self.d)))
        os.makedirs(run)
        k = len(attempts)
        plan = {"kind": "plan", "schema": r2.JOURNAL_SCHEMA, "group_size": planned, "scanner_version": "v",
                "groups": [{"group": 1, "rows": ["r%03d" % i for i in range(1, planned + 1)], "file": "rows-g001.json",
                            "sha256": "0" * 64}],
                "hosts": {"a": ["https://a1.zq.example/"], "b": ["https://b1.zq.example/"]},
                "lag": lag, "limits": {"rate_wait": 30}, "time": stamp(0)}
        lines = [plan]
        for i, (sa, sb) in enumerate(attempts, 1):
            lines += [{"kind": "before", "group": 1, "attempt": i, "block": 100 + i, "scanner_version": "v",
                       "time": stamp(0)},
                      {"kind": "after", "group": 1, "attempt": i, "verdict": "read" if i == k else "failed: x",
                       "wrote_rows": {"a": False, "b": False}, "seconds": {"a": sa, "b": sb}, "time": stamp(0)}]
        lines.append({"kind": "end", "why": "all groups", "finality": [],
                      "time": stamp(math.ceil(max(max(x) for x in attempts)) + 60)})
        for x in "ab":
            os.makedirs(os.path.join(run, "g001-%d-%s" % (k, x)))
            with open(os.path.join(run, "g001-%d-%s" % (k, x), "summary.json"), "w") as f:
                json.dump({"http_requests": {"%s1.zq.example" % x: 50}, "http_total": 60}, f)
        path = os.path.join(run, "journal.jsonl")
        with open(path, "w") as f:
            f.write("".join(json.dumps(x) + "\n" for x in lines))
        return path

    def size(self, journal):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = r2run.main(["size", journal, self.rows])
        figs = {ln.split()[0]: int(ln.split()[1]) for ln in out.getvalue().splitlines()
                if len(ln.split()) == 2 and ln.split()[1].isdigit()}
        return code, figs

    def check(self, attempts, planned=10, lag=2):
        g, s = want_g(attempts[-1], planned, lag)
        code, figs = self.size(self.pilot(attempts, planned, lag))
        if g is None:
            self.assertEqual((code, figs), (1, {}))
        else:
            self.assertEqual((code, figs["GROUP_SIZE"], figs["GROUP_SECONDS"]), (0, g, math.ceil(3 * s * g / planned)))
        return g

    def test_group_size_from_the_rule(self):
        got = set()
        for secs, planned, lag in (((100.0, 274.4), 7, 2), ((274.4001, 1.0), 7, 2), ((548.8, 3.5), 7, 2),
                                   ((548.80001, 3.5), 7, 2), ((0.5, 1372.0), 7, 2), ((1372.0001, 0.5), 7, 2),
                                   ((1960.0, 12.0), 10, 2), ((12.0, 1960.0004), 10, 2), ((360.0, 0.0), 10, 10),
                                   ((360.001, 0.0), 10, 10), ((57.6, 57.6), 2, 4), ((115.2001, 9.0), 2, 4),
                                   ((0.001, 0.0), 1, 0), ((480.0, 480.001), 1, 0), ((391.9999, 392.0), 10, 2)):
            with self.subTest(secs=secs, planned=planned, lag=lag):
                got.add(self.check([secs], planned, lag))
        self.assertEqual(got, {10, 5, 2, None})

    def test_last_attempt_longer_reading(self):
        self.assertEqual(self.check([(1.0, 2.0), (700.0, 1100.0)]), 2)
        self.assertEqual(self.check([(1.0, 2.0), (1960.001, 3.0)]), None)
        self.assertEqual(self.check([(5000.0, 9000.0), (392.0, 10.0)]), 10)

    def test_none_fits_prints_no_figure(self):
        for secs in ((1960.0001, 0.0), (0.0, 99999.0)):
            with self.subTest(secs=secs):
                self.assertEqual(self.size(self.pilot([secs])), (1, {}))


class Ceilings(unittest.TestCase):
    START = b"The full run's group size and ceilings come from the pilot by a rule fixed before it."
    END = b"because the ceilings are derived from them."

    def para(self, name):
        with open(os.path.join(ROOT, "docs", "release", name), "rb") as f:
            raw = f.read()
        self.assertEqual((raw.count(self.START), raw.count(self.END)), (1, 1), name)
        i = raw.index(self.START)
        j = raw.index(self.END, i) + len(self.END)
        return raw[i:j]

    def test_paragraph_byte_equal_in_note_and_plan(self):
        note, plan = self.para("release-two-method.md"), self.para("first-live-run-plan.md")
        self.assertGreater(len(note), 1000)
        self.assertEqual(note, plan)


if __name__ == "__main__":
    unittest.main()
