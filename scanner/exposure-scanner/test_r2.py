# SPDX-License-Identifier: Apache-2.0
"""r2.py on small made-up runs. The result shape is routes.results() plus the fields scan.py main_control1 adds
(row_id, target, block, rules, count_default, scan_run), written by hand from routes.py `_figure` and `results`."""
import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest

import r2

BLOCK = 1000
ADDRS = ["0x" + c * 40 for c in "1234567"]


def power(status="none-found", keys=None, delay=None, flags=(), reasons=(), also=(), alternatives=(), v=0, pv=0, ns=0,
          marked=()):
    return {"power": "x", "status": status, "keys": keys, "delay_seconds": delay, "key_ids": [], "reasons": list(reasons),
            "flags": list(flags), "alternatives": list(alternatives), "marked": list(marked),
            "also_unresolved": list(also), "bounds": [],
            "candidate": None, "gate": None, "visible": v, "probably_visible": pv, "not_seen": ns,
            "display": "", "display_also": None, "route_edges": [], "vetoable_by": []}


def result(row, head=None, run="run-a", **over):
    powers = {p: power() for p in r2.FULL + ("pause", "freeze", "veto", "rate-limit", "parameter", "other-limited")}
    if head is not None:
        powers["upgrade"] = head
    doc = {"powers": powers, "headline_full": "upgrade", "headline_limited": "pause", "row_id": row["row_id"],
           "target": row["target"], "block": BLOCK, "rules": "control-1", "count_default": False, "scan_run": run}
    doc.update(over)
    return doc


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = d.name
        self.rows = [{"row_id": "r%03d" % (i + 1), "target": "eip155:1:" + a} for i, a in enumerate(ADDRS)]
        self.rows_path = self.path("rows.json", json.dumps(self.rows))
        self.rec = self.path("calls.jsonl", '{"made": "up"}\n')

    def path(self, name, text):
        p = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
        return p

    def agg(self, run, rows=None, out=None):
        out = out or os.path.join(self.d, "agg")
        code, err = self.main("aggregate", run, rows or self.rows_path, "--recording", self.rec, "--out", out)
        if code:
            return code, err, None
        with open(out + ".json") as f:
            doc = json.load(f)
        return code, err, (doc, {k: {x["bucket"]: x["rows"] for x in v if x["rows"]}
                                 for k, v in doc["dimensions"].items()})

    def run_dir(self, name, docs, states=None):
        run = os.path.join(self.d, name)
        os.makedirs(os.path.join(run, "results"))
        for rid, doc in docs.items():
            self.path(os.path.join(name, "results", rid + ".json"), json.dumps(doc) if not isinstance(doc, str) else doc)
        states = states or {}
        self.path(os.path.join(name, "summary.json"), json.dumps(
            {"rules": "control-1", "block": BLOCK, "run_id": "run-a", "rows": [{"row_id": r["row_id"], "state": states.get(r["row_id"],
                                                                                                         "scanned")}
                                                            for r in self.rows]}))
        return run

    def main(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            code = r2.main(list(argv))
        return code, err.getvalue()


class Rows(Base):
    def test_plain_list_and_csv(self):
        src = self.path("in.txt", "# list\n\n%s\n%s,12.5,x\n" % (ADDRS[0].upper().replace("0X", "0x"), ADDRS[1]))
        out = os.path.join(self.d, "out.json")
        self.assertEqual(self.main("rows", src, out)[0], 0)
        with open(out) as f:
            self.assertEqual(json.load(f), [{"row_id": "r001", "target": "eip155:1:" + ADDRS[0]},
                                            {"row_id": "r002", "target": "eip155:1:" + ADDRS[1]}])

    def test_refusals_write_nothing(self):
        for name, text in (("bad", "0x1234\n"), ("dup", "%s\n%s\n" % (ADDRS[0], ADDRS[0].upper().replace("0X", "0x"))),
                           ("empty", "# nothing\n\n"), ("long", ADDRS[0] + "0\n")):
            with self.subTest(name):
                out = os.path.join(self.d, name + ".json")
                code, err = self.main("rows", self.path(name + ".txt", text), out)
                self.assertEqual(code, 2)
                self.assertIn("refused", err)
                self.assertFalse(os.path.exists(out))
        self.assertEqual(self.main("rows", os.path.join(self.d, "none.txt"), os.path.join(self.d, "x.json"))[0], 2)


class Aggregate(Base):
    def full_run(self):
        R = self.rows
        docs = {
            R[0]["row_id"]: result(R[0], power("count", 1, 0, v=1)),                         # 1 key, none, exposed
            R[1]["row_id"]: result(R[1], power("count", 2, 2 * 86400, ns=2)),               # 2 keys, 1 day+, not seen
            R[2]["row_id"]: result(R[2], power("at-most", 1, 3600, reasons=["unknown-interface"], pv=1)),  # qualifier
            R[3]["row_id"]: result(R[3], power("count", 3, 0, reasons=[], v=1, ns=2),
                                   powers=None),                                             # unparsable shape
            R[4]["row_id"]: result(R[4], power("not-resolved", reasons=["read-failed"])),     # read-failed
            # R[5]: no result file
            R[6]["row_id"]: result(R[6], power("count", 1, 0, v=1)),                         # failed in summary
        }
        return self.run_dir("run", docs, {R[6]["row_id"]: "failed"})

    def tally(self, out):
        with open(out + ".json") as f:
            doc = json.load(f)
        return doc, {k: {x["bucket"]: x["rows"] for x in v if x["rows"]} for k, v in doc["dimensions"].items()}

    def test_buckets_and_sum(self):
        run = self.full_run()
        out = os.path.join(self.d, "agg")
        self.assertEqual(self.main("aggregate", run, self.rows_path, "--recording", self.rec, "--out", out)[0], 0)
        doc, t = self.tally(out)
        self.assertEqual(t["keys"], {"1": 1, "2": 1, "at most 1": 1, r2.UNCHECKED: 4})
        self.assertEqual(t["delay"], {"none": 1, "1 day or longer": 1, "under 1 day with a note": 1,
                                      r2.UNCHECKED: 4})
        self.assertEqual(t["exposed"], {"a route with every key exposed": 1, r2.NOT_SEEN: 1, "with a note": 1,
                                        r2.UNCHECKED: 4})
        for k in t:
            self.assertEqual(sum(t[k].values()), len(self.rows))
        self.assertEqual((doc["block"], doc["rows"], doc["rules"]), (BLOCK, 7, "control-1"))
        self.assertAlmostEqual(doc["unchecked_share"]["keys"], 4 / 7)

    def test_unknown_value_and_qualifiers(self):
        R = self.rows
        docs = {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in R}
        docs["r001"] = result(R[0], power("count", 1, 0, flags=["some new flag"], v=1))
        docs["r002"] = result(R[1], dict(power("count", 1, 0, v=1), status="quantum"))
        docs["r003"] = result(R[2], power("count", 1, 0, flags=["rests on the auditor"], v=1))
        docs["r004"] = result(R[3], power("count", 2, 0, also=["guard-not-analysed"], v=2))
        docs["r005"] = result(R[4], power("count", 1, 0, v=1), block=BLOCK + 1)        # another block
        docs["r006"] = "{not json"
        out = os.path.join(self.d, "agg")
        self.assertEqual(self.main("aggregate", self.run_dir("run", docs), self.rows_path, "--recording", self.rec,
                                   "--out", out)[0], 0)
        _, t = self.tally(out)
        self.assertEqual(t["keys"], {"1": 1, "1 with a note": 1, "at most 2": 1, r2.UNCHECKED: 4})
        self.assertEqual(t["exposed"], {"a route with every key exposed": 1, "with a note": 2, r2.UNCHECKED: 4})

    def test_shorter_delay_on_another_power_or_alternative(self):
        R = self.rows
        docs = {r["row_id"]: result(r, power("count", 1, 7 * 86400, v=1)) for r in R}
        docs["r001"]["powers"]["mint"] = power("count", 3, 0, ns=3)                    # more keys, no delay
        docs["r002"]["powers"]["upgrade"]["alternatives"] = [{"keys": 2, "delay_seconds": 60, "key_ids": []}]
        docs["r003"]["powers"]["mint"] = power("not-resolved", reasons=["unknown-interface"])
        out = os.path.join(self.d, "agg")
        self.main("aggregate", self.run_dir("run", docs), self.rows_path, "--recording", self.rec, "--out", out)
        _, t = self.tally(out)
        self.assertEqual(t["delay"], {"none": 1, "under 1 day": 1, "1 day or longer with a note": 1,
                                      "1 day or longer": 4})

    def test_sum_rule_refuses(self):
        run = self.full_run()
        out = os.path.join(self.d, "agg")
        orig = r2.classify
        self.addCleanup(setattr, r2, "classify", orig)
        r2.classify = lambda *a: ("1", "none", "a bucket this file does not have")    # one dimension loses rows
        code, err = self.main("aggregate", run, self.rows_path, "--recording", self.rec, "--out", out)
        self.assertEqual(code, 2)
        self.assertIn("exposed does not sum to the 7 rows", err)
        self.assertFalse(os.path.exists(out + ".json") or os.path.exists(out + ".md"))
        r2.classify = orig
        self.path("rows8.json", json.dumps(self.rows + [{"row_id": "r999", "target": "eip155:1:" + "9" * 40}]))
        doc = r2.aggregate(run, os.path.join(self.d, "rows8.json"), self.rec)       # a row with no result: unchecked
        self.assertEqual([sum(x["rows"] for x in v) for v in doc["dimensions"].values()], [8, 8, 8])

    def test_refusals(self):
        run = self.full_run()
        out = os.path.join(self.d, "agg")
        no_results = os.path.join(self.d, "empty-run")
        os.makedirs(no_results)
        self.path("empty-run/summary.json", json.dumps({"rules": "control-1", "block": BLOCK, "rows": []}))
        for argv in ((no_results, self.rows_path, self.rec), (run, os.path.join(self.d, "nope.json"), self.rec),
                     (run, self.rows_path, os.path.join(self.d, "nope.jsonl")),
                     (run, self.path("bad.json", "{}"), self.rec)):
            with self.subTest(argv=argv):
                code, err = self.main("aggregate", argv[0], argv[1], "--recording", argv[2], "--out", out)
                self.assertEqual(code, 2)
                self.assertFalse(os.path.exists(out + ".json") or os.path.exists(out + ".md"))

    def test_no_address_row_id_or_hash_in_output(self):
        run = self.full_run()
        out = os.path.join(self.d, "agg")
        self.main("aggregate", run, self.rows_path, "--recording", self.rec, "--out", out)
        for ext in (".json", ".md"):
            with open(out + ext) as f:
                text = f.read().lower()
            for a in ADDRS:
                self.assertNotIn(a[2:], text)
            for r in self.rows:
                self.assertNotIn(r["row_id"], text)
            self.assertNotIn("run-a", text)


class Compare(Base):
    def test_equal_differs_cannot(self):
        R = self.rows
        a = self.run_dir("a", {r["row_id"]: result(r, power("count", 1, 0, v=1), run="run-a") for r in R})
        b = self.run_dir("b", {r["row_id"]: result(r, power("count", 1, 0, v=1), run="run-b") for r in R})
        with contextlib.redirect_stdout(io.StringIO()) as o:
            self.assertEqual(r2.main(["compare", a, b]), 0)             # scan_run left out
        self.assertIn("equal: 7 rows compared", o.getvalue())
        c = self.run_dir("c", {r["row_id"]: result(r, power("count", 1 if r["row_id"] != "r003" else 2, 0, v=1))
                               for r in R[:-1]})
        with contextlib.redirect_stdout(io.StringIO()) as o:
            self.assertEqual(r2.main(["compare", a, c]), 1)
        self.assertIn("differ: 2 of 7 rows; first: r003, r007", o.getvalue())
        self.assertEqual(self.main("compare", a, os.path.join(self.d, "nope"))[0], 2)
        self.path("d/results/r001.json", "{broken")
        self.assertEqual(self.main("compare", a, os.path.join(self.d, "d"))[0], 2)



class Rulings(Base):
    """Fix round, points 1 to 6."""

    def test_1_no_route_found_needs_every_full_power_clean(self):
        R = self.rows
        docs = {r["row_id"]: result(r) for r in R}                                   # every power none-found
        docs["r002"]["powers"]["mint"]["also_unresolved"] = ["search-cap"]
        docs["r003"]["powers"]["acts-as"]["flags"] = ["hatch"]
        docs["r004"]["powers"]["mint"] = power("not-resolved", reasons=["unknown-interface"])
        _, _, (_, t) = self.agg(self.run_dir("run", docs))
        for k in ("keys", "delay", "exposed"):
            self.assertEqual(t[k], {r2.NONE: 4, "not known": 3}, k)
        self.assertEqual(r2.NONE, "no route found by these rules")

    def test_2_row_counts_only_if_listed_as_scanned(self):
        R = self.rows
        docs = {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in R}
        run = self.run_dir("run", docs)
        with open(os.path.join(run, "summary.json")) as f:
            summary = json.load(f)
        summary["rows"] = summary["rows"][2:]                                          # r001, r002 not listed
        self.path("run/summary.json", json.dumps(summary))
        _, _, (_, t) = self.agg(run)
        self.assertEqual(t["keys"], {"1": 5, r2.UNCHECKED: 2})
        summary["rows"] = {"r003": "scanned"}                                          # not a list
        self.path("run/summary.json", json.dumps(summary))
        _, _, (_, t) = self.agg(run)
        self.assertEqual(t["keys"], {r2.UNCHECKED: 7})

    def test_3_rows_refuses_repeats_and_unsafe_ids(self):
        run = self.run_dir("run", {})
        t = "eip155:1:" + ADDRS[0]
        for name, rws in (("dup-id", [{"row_id": "r001", "target": t}, {"row_id": "r001", "target": t[:-1] + "9"}]),
                          ("dup-target", [{"row_id": "r001", "target": t},
                                          {"row_id": "r002", "target": t.upper()}]),
                          ("path", [{"row_id": "../r001", "target": t}]), ("empty-id", [{"row_id": "", "target": t}])):
            with self.subTest(name):
                code, err, _ = self.agg(run, self.path(name + ".json", json.dumps(rws)))
                self.assertEqual(code, 2)
                self.assertIn("refused", err)

    def test_4_compare_refuses_runs_without_results(self):
        a = self.run_dir("a", {})
        b = self.run_dir("b", {})
        self.assertEqual(self.main("compare", a, b)[0], 2)                        # zero against zero is not equal
        c = self.run_dir("c", {r["row_id"]: result(r) for r in self.rows})
        self.assertEqual(self.main("compare", a, c)[0], 2)
        self.assertEqual(self.main("compare", c, a)[0], 2)

    def test_5_recording_claims_refused_else_noted(self):
        run = self.run_dir("run", {r["row_id"]: result(r) for r in self.rows})
        self.path("format.json", json.dumps({"reverts": "rpc.code-3-hex-data", "version": 1}))
        code, _, (doc, _) = self.agg(run)
        self.assertEqual((code, doc["recording_checked"]), (0, False))
        self.assertIn("Recording file as given by the operator, not checked against the run.", doc["notes"])
        self.path("format.json", json.dumps({"reverts": "x", "version": 1, "sha256": "0" * 64}))
        self.assertEqual(self.agg(run)[0], 2)
        self.path("format.json", "{bad")
        self.assertEqual(self.agg(run)[0], 2)
        os.remove(os.path.join(self.d, "format.json"))
        with open(os.path.join(run, "summary.json")) as f:
            summary = json.load(f)
        summary["recording_sha256"] = "0" * 64
        self.path("run/summary.json", json.dumps(summary))
        code, err, _ = self.agg(run)
        self.assertEqual(code, 2)
        self.assertIn("recording_sha256", err)

    def test_6_fixed_notes_in_json_and_markdown(self):
        out = os.path.join(self.d, "agg")
        _, _, (doc, _) = self.agg(self.full_run_for_notes(), out=out)
        self.assertEqual(doc["notes"], r2.notes(BLOCK, r2.chains_read(os.path.join(self.d, "run"), [r["row_id"] for r in self.rows])))
        with open(out + ".md") as f:
            md = f.read()
        for line in doc["notes"]:
            self.assertIn("- " + line, md)
        self.assertIn("**Fewest elliptic-curve keys that can act**", md)
        self.assertNotIn("safe", md.lower())
        text = " ".join(doc["notes"])
        for needle in ("block %d" % BLOCK, "cheaper route may exist", "chains read", "ends the moment a key "
                       "signs", "each kind of full control, worst case", "elliptic-curve cryptography is broken",
                       "token-vote or hash-based routes it leaves out", "not counted in the fewest elliptic-curve keys",
                       "the shortest-delay column does count them"):
            self.assertIn(needle, text)

    def full_run_for_notes(self):
        return self.run_dir("run", {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in self.rows})



class Review(Base):
    """Second fix round: review findings F1 to F4 and the chains read."""

    def run_of(self, heads):
        docs = {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in self.rows}
        for rid, powers in heads.items():
            docs[rid]["powers"].update(powers)
        _, _, (_, t) = self.agg(self.run_dir("run", docs))
        return t

    def test_f1_doubtful_power_beside_plain_headline(self):
        t = self.run_of({"r001": {"upgrade": power("count", 3, 0, ns=3),
                                  "mint": power("not-resolved", reasons=["unknown-interface"])},
                         "r002": {"upgrade": power("count", 3, 0, ns=3),
                                  "mint": power("at-most", 4, 0, reasons=["members-not-enumerable"], ns=4)},
                         "r003": {"upgrade": power("count", 3, 0, ns=3), "mint": power("token-vote", delay=0)},
                         "r004": {"upgrade": power("count", 3, 0, ns=3), "mint": power("count", 5, 0, ns=5,
                                                                                         flags=["hatch"])}})
        self.assertEqual(t["keys"], {"at most N (N is 3 or more)": 2, "3 or more with a note": 2, "1": 3})
        self.assertEqual(t["exposed"], {"with a note": 4, "a route with every key exposed": 3})

    def test_f1_least_keys_power_is_not_the_headline(self):
        t = self.run_of({"r001": {"upgrade": power("count", 3, 0, ns=3), "mint": power("count", 2, 9 * 86400, ns=2)}})
        self.assertEqual(t["keys"], {"2": 1, "1": 6})                 # headline says upgrade; mint has fewer keys

    def test_f1_worst_case_exposure_across_count_powers(self):
        t = self.run_of({"r001": {"upgrade": power("count", 2, 0, ns=2), "mint": power("count", 3, 0, v=3)},
                         "r002": {"upgrade": power("count", 2, 0, ns=2), "mint": power("count", 3, 0, v=1, ns=2)},
                         "r003": {"upgrade": power("count", 2, 0, ns=2), "mint": power("count", 3, 0, pv=1, ns=2)},
                         "r004": {"upgrade": power("count", 2, 0, ns=2), "mint": power("count", 3, 0, ns=2)}})
        self.assertEqual(t["exposed"], {"a route with every key exposed": 4, "some keys exposed": 1,
                                        "keys probably exposed": 1, r2.UNCHECKED: 1})      # r004 does not sum

    def test_f2_interim_no_plain_delay_above_none(self):
        strip = lambda r: {k: v for k, v in r.items() if k != "marked"}      # results from before `marked`
        docs = {r["row_id"]: result(r, strip(power("count", 1, 0, v=1))) for r in self.rows}
        for d in docs.values():
            d["powers"] = {k: strip(v) for k, v in d["powers"].items()}
        docs["r001"]["powers"]["upgrade"]["delay_seconds"] = 60
        docs["r002"]["powers"]["upgrade"]["delay_seconds"] = 2 * 86400
        _, _, (_, t) = self.agg(self.run_dir("run", docs))
        self.assertEqual(t["delay"], {"under 1 day with a note": 1, "1 day or longer with a note": 1, "none": 5})
        self.assertNotIn("under 1 day", t["delay"])
        self.assertNotIn("1 day or longer", t["delay"])

    def test_f3_result_from_another_run_is_unchecked(self):
        docs = {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in self.rows}
        docs["r001"]["scan_run"] = "run-b"
        del docs["r002"]["scan_run"]
        _, _, (_, t) = self.agg(self.run_dir("run", docs))
        self.assertEqual(t["keys"], {"1": 5, r2.UNCHECKED: 2})
        run = self.run_dir("run2", docs)
        with open(os.path.join(run, "summary.json")) as f:
            summary = json.load(f)
        del summary["run_id"]
        self.path("run2/summary.json", json.dumps(summary))
        self.assertEqual(self.agg(run)[0], 2)

    def test_chains_read_named_only_when_one_set(self):
        run = self.run_dir("run", {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in self.rows})
        acct = lambda *c: {"class": "visible", "chains_read": [{"chain": x} for x in c]}
        for r in self.rows:
            self.path("run/annotations/%s.json" % r["row_id"], json.dumps({"n": acct("eip155:1", "eip155:10")}))
        self.assertIn("The chains read were: eip155:1, eip155:10.", " ".join(self.agg(run)[2][0]["notes"]))
        self.path("run/annotations/r004.json", json.dumps({"n": acct("eip155:1")}))
        self.assertIn("not one set", " ".join(self.agg(run)[2][0]["notes"]))
        os.remove(os.path.join(run, "annotations", "r004.json"))
        self.assertIn("could not be read", " ".join(self.agg(run)[2][0]["notes"]))



class Tester(Base):
    """Third round: the tester's T3 to T6 and the rulings on delay and on rows with no count route."""

    def run_of(self, heads, docs=None):
        docs = docs or {r["row_id"]: result(r) for r in self.rows}
        for rid, powers in heads.items():
            docs[rid]["powers"].update(powers)
        _, _, (_, t) = self.agg(self.run_dir("run", docs))
        return t

    def test_t3_none_found_with_reasons_or_candidate_is_not_clean(self):
        nf = power()
        t = self.run_of({"r001": {"mint": dict(nf, reasons=["unknown-interface"])},
                         "r002": {"mint": dict(nf, candidate={"keys": 1, "delay_seconds": 0, "key_ids": [],
                                                              "marks": []})}})
        for k in ("keys", "delay", "exposed"):
            self.assertEqual(t[k], {"not known": 2, r2.NONE: 5}, k)

    def test_t4_numbers_must_be_int(self):
        docs = {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in self.rows}
        docs["r001"]["block"] = float(BLOCK)
        docs["r002"]["powers"]["upgrade"]["keys"] = 1.0
        docs["r003"]["powers"]["mint"] = power("token-vote", delay=0.0)
        docs["r004"]["powers"]["upgrade"]["alternatives"] = [{"keys": 2, "delay_seconds": True, "key_ids": []}]
        docs["r005"]["powers"]["mint"] = dict(power("not-resolved", reasons=["unknown-interface"]),
                                              candidate={"keys": 1, "delay_seconds": 0.0, "key_ids": [], "marks": []})
        _, _, (_, t) = self.agg(self.run_dir("run", docs))
        self.assertEqual(t["keys"], {"1": 2, r2.UNCHECKED: 5})

    def test_t5_unwritable_output_leaves_nothing(self):
        run = self.run_dir("run", {r["row_id"]: result(r) for r in self.rows})
        os.makedirs(os.path.join(self.d, "w", "out.md"))
        code, err, _ = self.agg(run, out=os.path.join(self.d, "w", "out"))
        self.assertEqual(code, 2)
        self.assertEqual(os.listdir(os.path.join(self.d, "w")), ["out.md"])
        code, err, _ = self.agg(run, out=os.path.join(self.d, "missing", "out"))
        self.assertEqual(code, 2)
        self.assertIn("refused", err)

    def test_t6_compare_sees_type_only_differences(self):
        docs = {r["row_id"]: result(r) for r in self.rows}
        a = self.run_dir("a", docs)
        for name, field, value in (("b", "count_default", 0), ("c", "block", float(BLOCK))):
            other = json.loads(json.dumps(docs))
            other["r001"][field] = value
            self.assertEqual(self.main("compare", a, self.run_dir(name, other))[0], 1, field)

    def test_delay_takes_every_stated_route(self):
        base = {r["row_id"]: result(r, power("count", 1, 9 * 86400, v=1)) for r in self.rows}
        t = self.run_of({"r001": {"mint": power("token-vote", delay=0)},
                         "r002": {"mint": power("hash-based", 0, 3600)},
                         "r003": {"mint": dict(power("not-resolved", reasons=["unknown-interface"]),
                                               candidate={"keys": 1, "delay_seconds": 0, "key_ids": [],
                                                          "marks": []})}}, base)
        self.assertEqual(t["delay"], {"none with a note": 2, "under 1 day with a note": 1,
                                      "1 day or longer": 4})                 # a candidate's delay counts

    def test_rows_with_no_count_route(self):
        tv, hb = power("token-vote", delay=0), power("hash-based", 0, 0)
        nr = power("not-resolved", reasons=["unknown-interface"])
        t = self.run_of({"r001": {"upgrade": tv}, "r002": {"upgrade": hb}, "r003": {"upgrade": nr},
                         "r004": {"upgrade": tv, "mint": nr}, "r005": {"upgrade": hb, "mint": dict(hb, flags=["hatch"])},
                         "r006": {"upgrade": tv, "mint": hb}})
        self.assertEqual(t["keys"], {"token vote": 1, "hash-based signatures": 1, "not known": 4, r2.NONE: 1})
        self.assertEqual(t["exposed"], {"no keys counted": 2, "not known": 4, r2.NONE: 1})



def entry(marks, keys=0, delay=0, **kw):
    e = {"marks": marks, "keys": keys, "delay_seconds": delay, "key_ids": ["k%d" % i for i in range(int(keys))], "flags": [],
         "bounds": [], "visible": 0, "probably_visible": 0, "not_seen": keys}
    e.update(kw)
    return e


class Marked(Base):
    """Round 4: results with and without CS 4.6 `marked` (R1, R2, entry checks)."""

    def run_of(self, heads, strip=False):
        docs = {r["row_id"]: result(r, power("count", 2, 2 * 86400, ns=2)) for r in self.rows}
        for rid, powers in heads.items():
            docs[rid]["powers"].update(powers)
        if strip:                                         # results from before the change
            for d in docs.values():
                for p in d["powers"].values():
                    del p["marked"]
        self.n = getattr(self, "n", 0) + 1
        _, _, (_, t) = self.agg(self.run_dir("run%d" % self.n, docs))
        return t

    def test_without_marked_only_unfavourable_ends_stay_plain(self):
        t = self.run_of({"r001": {"upgrade": power("count", 1, 0, v=1)},
                         "r002": {"upgrade": power("count", 3, 0, v=3)},
                         "r003": {"upgrade": power("count", 3, 0, v=1, ns=2)}}, strip=True)
        self.assertEqual(t["keys"], {"1": 1, "2 with a note": 4, "3 or more with a note": 2})
        self.assertEqual(t["exposed"], {"a route with every key exposed": 2, "with a note": 5})
        self.assertEqual(t["delay"], {"none": 3, "1 day or longer with a note": 4})

    def test_with_marked_plain_buckets_return_and_marked_delay_counts(self):
        t = self.run_of({"r001": {"upgrade": power("count", 2, 2 * 86400, ns=2, marked=[entry(["hb"], 3, 60)])},
                         "r002": {"mint": power("count", 2, 2 * 86400, ns=2, marked=[entry(["tv"], 0, 0)])}})
        self.assertEqual(t["keys"], {"2": 6, "2 with a note": 1})                     # a tv entry: a note; hb: none
        self.assertEqual(t["exposed"], {r2.NOT_SEEN: 6, "with a note": 1})
        self.assertEqual(t["delay"], {"1 day or longer": 5, "under 1 day": 1, "none": 1})

    def test_bad_entries_are_unchecked(self):
        bad = [entry([], 0), entry(["xx"]), entry(["tv", "hb"]), entry(["tv"], 1.0), entry(["hb"], 1, 0.0),
               entry(["hb"], 2, not_seen=1), entry(["hb"], flags=["new"]), "x"]
        t = self.run_of({"r%03d" % (i + 1): {"mint": power("count", 2, 2 * 86400, ns=2, marked=[e])}
                         for i, e in enumerate(bad[:6])})
        self.assertEqual(t["keys"], {r2.UNCHECKED: 6, "2": 1})
        t = self.run_of({"r001": {"mint": power("count", 2, 0, ns=2, marked=[bad[6]])},
                         "r002": {"mint": power("count", 2, 0, ns=2, marked=[bad[7]])},
                         "r003": {"mint": dict(power("count", 2, 0, ns=2), marked={"not": "a list"})}})
        self.assertEqual(t["keys"], {r2.UNCHECKED: 3, "2": 4})

    def test_r2_vote_or_hash_candidate_is_not_at_most(self):
        cand = lambda marks: dict(power("not-resolved", reasons=["unknown-interface"]),
                                  candidate={"keys": 0, "delay_seconds": 0, "key_ids": [], "marks": marks})
        t = self.run_of({"r001": {"mint": cand(["tv"])}, "r002": {"mint": cand(["hb"])}, "r003": {"mint": cand([])},
                         "r004": {"mint": cand(["zz"])}})
        self.assertEqual(t["keys"], {"2 with a note": 2, "at most 2": 1, r2.UNCHECKED: 1, "2": 3})


class Stopped(Base):
    """R2-STOP: a run that stopped (X-NET-3 summary fields `stopped`, `limited_hosts`; the recording's stop line)."""
    WHY = "request ceiling reached at node.example (200 of 200 in all, 3 of 100 for this host)"
    SHOWN = "request ceiling reached"

    def stopped_run(self, name="run", read=3, stop=WHY, fields=True, rec_stop=True, docs=None):
        R = self.rows
        docs = docs if docs is not None else {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in R[:read]}
        run = self.run_dir(name, docs, {r["row_id"]: "not-reached" for r in R[read:]})
        with open(os.path.join(run, "summary.json")) as f:
            summary = json.load(f)
        if fields:
            summary.update(stopped=stop, limited_hosts=["slow.example"])
        self.path(os.path.join(name, "summary.json"), json.dumps(summary))
        self.rec = self.path("calls.jsonl", '{"made": "up"}\n' + (json.dumps({"stop": self.WHY}) + "\n" if rec_stop else ""))
        return run

    def test_1_2_stopped_run_says_so_and_counts_unread_rows_apart(self):
        out = os.path.join(self.d, "agg")
        self.assertEqual(self.agg(self.stopped_run(), out=out)[0], 0)
        with open(out + ".json") as f:
            doc = json.load(f)
        self.assertEqual((doc["stopped"], doc["stop_reason"], doc["limited_hosts"]), (True, self.WHY, ["slow.example"]))
        self.assertEqual((doc["rows"], doc["not_read"], doc["rows_read"]), (7, 4, 3))
        for k, v in doc["dimensions"].items():
            self.assertEqual(sum(x["rows"] for x in v), 3, k)                       # unread rows in no table
            self.assertNotIn(r2.NOT_READ, [x["bucket"] for x in v])
            self.assertEqual({x["bucket"]: x["rows"] for x in v}[r2.UNCHECKED], 0)    # never "could not be checked"
        with open(out + ".md") as f:
            md = f.read()
        self.assertTrue(md.startswith(r2.STOPPED % self.SHOWN + "\n"), md[:200])    # before any figure
        self.assertIn("Control-1 rules, block %d, 7 contracts: 3 read, 4 not read (run stopped)." % BLOCK, md)
        self.assertLess(md.index("not read (run stopped)"), md.index("**"))

    def test_r2_5_unread_rows_mean_counts_only(self):
        out = os.path.join(self.d, "agg")
        R = self.rows
        docs = {R[0]["row_id"]: result(R[0], power("count", 1, 0, v=1)), R[1]["row_id"]: result(R[1], None)}
        self.agg(self.stopped_run(docs=docs), out=out)
        with open(out + ".json") as f:
            doc = json.load(f)
        self.assertEqual(doc["unchecked_share"], {"keys": None, "delay": None, "exposed": None})
        self.assertEqual({x["share_of_all_rows"] for v in doc["dimensions"].values() for x in v}, {None})
        with open(out + ".md") as f:
            md = f.read()
        self.assertNotIn("%", md)
        self.assertIn("(could not be checked: 1 of the 3 contracts read)", md)
        self.assertIn("| | contracts read |\n|---|---|\n", md)
        self.assertNotIn("share", md)

    def test_r2_5_complete_run_bytes_unchanged(self):
        """The accepted r2 (project sha256 cce432e2...) renders Aggregate.full_run to these bytes."""
        out = os.path.join(self.d, "agg")
        self.assertEqual(self.agg(Aggregate.full_run(self), out=out)[0], 0)
        with open(out + ".md", "rb") as f:
            md = f.read()
        # R2-FLOOR: the routes-found section sits above today's tables, which keep their accepted bytes
        head, rest = md.split(b"**Routes found**\n\n", 1)
        rest = rest.split(b"**Complete answers (every route resolved)**\n\n", 1)[1]
        self.assertEqual(hashlib.sha256(head + rest).hexdigest(),
                         "2f85d70631b77f3ea77488d629a0eb303abfbf7202286a8b1c8930364858b8c0")

    def test_r3_a_each_real_reason_shows_its_kind(self):
        for why, kind in (
                ("request ceiling reached at node.example (200 of 200 in all, 3 of 100 for this host)",
                 "request ceiling reached"),
                ("request ceiling reached at node.example (57 of 200 in all, 100 of 100 for this host)",
                 "per-host request ceiling reached"),
                ("rate-limited: no main-chain host left that is not limited", "rate limited, no host left"),
                ("replayed: rate-limited: no main-chain host left that is not limited",
                 "replayed: rate limited, no host left"),
                ("replayed: request ceiling reached at a.example (9 of 9 in all, 1 of 5 for this host)",
                 "replayed: request ceiling reached")):
            with self.subTest(why):
                self.assertEqual(r2._shown(why), kind)

    def test_r3_a_anything_else_shows_reason_not_shown(self):
        R = self.rows
        full = self.run_dir("full", {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in R})
        for n, why in enumerate((
                "disk full on the operator's machine",
                "request ceiling reached at node.example (5 of 200 in all, 3 of 100 for this host)",  # no ceiling
                "rate-limited by node.example",
                "request ceiling reached at fe80::1%en0 now",
                "stopped at [2001:db8::7]:8545",
                "replayed: fetch https://user:s3cr3t-token@rpc.example/v1?key=abc123 failed",
                "plainhost said no",
                "request ceiling reached at node.example (200 of 200 in all, 3 of 100 for this host) extra")):
            with self.subTest(why):
                self.WHY = why
                run = self.stopped_run("u%d" % n, stop=why)
                out = os.path.join(self.d, "u%d" % n)
                self.assertEqual(self.agg(run, out=out)[0], 0)
                code, lines = self.cmp(full, run)
                with open(out + ".md") as f:
                    md = f.read()
                self.assertTrue(md.startswith(r2.STOPPED % r2.REASON_NOT_SHOWN), md[:120])
                self.assertEqual(lines[0], "run u%d stopped early (%s)" % (n, r2.REASON_NOT_SHOWN))
                text = md + "\n".join(lines)
                self.assertNotIn(why, text)
                for token in ("node.example", "fe80", "2001:db8", "8545", "s3cr3t", "rpc.example", "abc123",
                              "plainhost", "disk", "operator's machine", "extra", "en0"):
                    self.assertNotIn(token, text)
                with open(out + ".json") as f:
                    self.assertEqual(json.load(f)["stop_reason"], why)                  # kept in full internally

    def test_3_refusals(self):
        for name, kw in (("summary without stop fields, recording stops", dict(fields=False)),
                         ("summary says not stopped, recording stops", dict(stop=None)),
                         ("summary stopped, recording does not", dict(rec_stop=False)),
                         ("stopped empty", dict(stop="")), ("stopped not a string", dict(stop=1)),
                         ("F1 other reason", dict(stop="rate-limited: every host")),
                         ("F1 replayed other reason", dict(stop="replayed: rate-limited: every host")),
                         ("F4 no row read", dict(read=0, docs={}))):
            with self.subTest(name):
                out = os.path.join(self.d, "x")
                code, err, _ = self.agg(self.stopped_run(name.replace(" ", "-").replace(",", ""), **kw), out=out)
                self.assertEqual(code, 2)
                self.assertIn("refused", err)
                self.assertFalse(os.path.exists(out + ".json"))
        run = self.stopped_run("replay", stop="replayed: " + self.WHY)       # F1: a replay's reason agrees
        self.assertEqual(self.agg(run)[0], 0)
        for name, rec in (("null", {"stop": None}), ("empty", {"stop": ""}), ("number", {"stop": 3})):   # F3
            with self.subTest(name):
                run = self.stopped_run("bad-" + name)
                self.rec = self.path("calls.jsonl", '{"made": "up"}\n' + json.dumps(rec) + "\n")
                self.assertEqual(self.agg(run)[0], 2)
        for name, tail in (("not last", ['{"stop": "%s"}' % self.WHY, '{"k": 2}']),              # ruling 9 (T-4)
                           ("then torn", ['{"stop": "%s"}' % self.WHY, '{"k":']),
                           ("two", ['{"stop": "%s"}' % self.WHY] * 2),
                           ("extra key", ['{"stop": "%s", "k": 1}' % self.WHY])):
            for kw in (dict(), dict(fields=False), dict(stop=None)):
                with self.subTest(name, **{k: str(v) for k, v in kw.items()}):
                    run = self.stopped_run("t4-%s-%d" % (name.replace(" ", "-"), len(kw) and 1 + ("fields" in kw)),
                                           **kw)
                    self.rec = self.path("calls.jsonl", "\n".join(['{"made": "up"}'] + tail) + "\n")
                    out = os.path.join(self.d, "t4")
                    self.assertEqual(self.agg(run, out=out)[0], 2)
                    self.assertFalse(os.path.exists(out + ".json") or os.path.exists(out + ".md"))
        run = self.stopped_run("hostsonly", fields=False, rec_stop=False)                       # F3
        with open(os.path.join(run, "summary.json")) as f:
            summary = json.load(f)
        self.path(os.path.join("hostsonly", "summary.json"), json.dumps(dict(summary, limited_hosts=[])))
        self.assertEqual(self.agg(run)[0], 2)
        run = self.stopped_run("nosummary")
        os.remove(os.path.join(run, "summary.json"))
        self.assertEqual(self.agg(run)[0], 2)

    def test_3_old_summary_with_no_stop_line_is_complete(self):
        out = os.path.join(self.d, "agg")
        self.assertEqual(self.agg(self.stopped_run(fields=False, rec_stop=False), out=out)[0], 0)
        with open(out + ".json") as f:
            doc = json.load(f)
        self.assertEqual((doc["stopped"], doc["not_read"]), (False, 0))

    def cmp(self, a, b):
        with contextlib.redirect_stdout(io.StringIO()) as o, contextlib.redirect_stderr(io.StringIO()):
            code = r2.main(["compare", a, b])
        return code, o.getvalue().splitlines()

    def test_4_compare_leaves_unread_rows_out(self):
        R = self.rows
        full = self.run_dir("full", {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in R})
        part = self.stopped_run("part")
        code, lines = self.cmp(full, part)
        self.assertEqual(lines[0], "run part stopped early (%s)" % self.SHOWN)        # said first
        self.assertIn("left out, not read (run stopped) in a run: 4 rows", lines)
        self.assertIn("equal: 3 rows compared (left out: scan_run)", lines)
        self.assertEqual(code, 1)                                                     # never "equal" for the whole
        changed = self.run_dir("changed", {r["row_id"]: result(r, power("count", 2 if r["row_id"] == "r005" else 1, 0,
                                                                         v=1)) for r in R})
        code, lines = self.cmp(changed, part)                                         # r005 differs but was not read
        self.assertIn("equal: 3 rows compared (left out: scan_run)", lines)
        self.assertEqual(code, 1)
        both = self.stopped_run("none", read=0, docs={})
        self.assertEqual(self.cmp(full, both)[0], 2)                                  # results folder empty: refused

    def test_4_compare_stop_with_every_row_read(self):
        R = self.rows
        full = self.run_dir("full", {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in R})
        late = self.stopped_run("late", read=7)                                       # a stop after the rows
        code, lines = self.cmp(full, late)
        self.assertEqual(lines[0], "run late stopped early (%s)" % self.SHOWN)
        self.assertIn("left out, not read (run stopped) in a run: 0 rows", lines)
        self.assertEqual(code, 0)

    def test_r2_10_compare_requires_summary_in_both(self):
        R = self.rows
        a, b = self.stopped_run("a"), self.stopped_run("b")
        os.remove(os.path.join(a, "summary.json"))
        self.assertEqual(self.cmp(a, b)[0], 2)
        self.assertEqual(self.cmp(b, a)[0], 2)
        os.remove(os.path.join(b, "summary.json"))
        self.assertEqual(self.cmp(a, b)[0], 2)                  # two stopped runs, summaries gone: never "equal"

    def summary_states(self, run, states):
        with open(os.path.join(run, "summary.json")) as f:
            summary = json.load(f)
        summary["rows"] = [r for r in summary["rows"] if r["row_id"] not in states] + [
            {"row_id": k, "state": v} for k, v in states.items() if v is not None]
        self.path(os.path.join(os.path.basename(run), "summary.json"), json.dumps(summary))

    def test_r3_b_no_result_in_either_run(self):
        R = self.rows
        docs = {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in R[:5]}      # r006, r007: no result
        for name, sa, sb, code in (("same state", {"r006": "failed", "r007": "failed"},
                                    {"r006": "failed", "r007": "failed"}, 0),
                                   ("different state", {"r006": "failed"}, {"r006": "scanned"}, 1),
                                   ("no state in one", {"r006": "failed"}, {"r006": None}, 1)):
            with self.subTest(name):
                a, b = self.run_dir("a-" + name, docs), self.run_dir("b-" + name, docs)
                self.summary_states(a, sa)
                self.summary_states(b, sb)
                got, lines = self.cmp(a, b)
                self.assertEqual(got, code)
                self.assertIn("not compared, no result in either run: 2 rows", lines)
                if code == 0:
                    self.assertEqual(lines[-2:], ["equal: 5 rows compared (left out: scan_run)",
                                                  "not compared, no result in either run: 2 rows"])
                else:
                    self.assertFalse(any(x.startswith("equal") for x in lines), lines)

    def test_r3_b_stop_fields_removed(self):
        """A stopped run whose summary lost its stop fields: its unread rows are not compared, never a bare equal."""
        part = self.stopped_run("part")
        for name, other_states, code in (("both not-reached", None, 0), ("other failed", "failed", 1)):
            with self.subTest(name):
                a, b = self.stopped_run("a-" + name), self.stopped_run("b-" + name)
                for run in (a, b):
                    with open(os.path.join(run, "summary.json")) as f:
                        summary = json.load(f)
                    del summary["stopped"], summary["limited_hosts"]
                    self.path(os.path.join(os.path.basename(run), "summary.json"), json.dumps(summary))
                if other_states:
                    self.summary_states(b, {r["row_id"]: other_states for r in self.rows[3:]})
                got, lines = self.cmp(a, b)
                self.assertEqual(got, code)
                self.assertIn("not compared, no result in either run: 4 rows", lines)
                self.assertFalse("stopped early" in " ".join(lines))
                if code == 0:
                    self.assertEqual(lines[-1], "not compared, no result in either run: 4 rows")
        self.assertEqual(self.cmp(part, part)[0], 1)            # stop fields kept: left out, exit 1 as built

    def test_r3b_f11_malformed_summary_rows_and_the_top_level_guard(self):
        full = self.run_dir("full", {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in self.rows})
        for n, (field, value) in enumerate((("row_id", ["r001"]), ("state", ["scanned"]), ("state", {"s": 1}),
                                            ("row_id", 7))):
            with self.subTest(field=field, value=value):
                run = self.stopped_run("f11-%d" % n, stop=None, rec_stop=False)
                with open(os.path.join(run, "summary.json")) as f:
                    summary = json.load(f)
                summary["rows"][0][field] = value
                self.path(os.path.join("f11-%d" % n, "summary.json"), json.dumps(summary))
                out = os.path.join(self.d, "f11")
                code, err, _ = self.agg(run, out=out)
                self.assertEqual(code, 2)
                self.assertIn("not a string", err)
                self.assertFalse(os.path.exists(out + ".json") or os.path.exists(out + ".md"))
                for argv in (["compare", full, run], ["compare", run, full]):
                    e = io.StringIO()
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(e):
                        self.assertEqual(r2.main(argv), 2)
                    self.assertNotIn("Traceback", e.getvalue())
        # the top-level guard: a summary.json nested too deep for the json module raises RecursionError, which no
        # reader catches; it ends as a refusal with exit 2 and no traceback, in aggregate and in compare
        deep = self.stopped_run("deep", stop=None, rec_stop=False)
        self.path(os.path.join("deep", "summary.json"), "[" * 200000 + "]" * 200000)
        out = os.path.join(self.d, "deep-out")
        for argv in (["aggregate", deep, self.rows_path, "--recording", self.rec, "--out", out],
                     ["compare", full, deep]):
            e = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(e):
                self.assertEqual(r2.main(argv), 2)
            self.assertEqual(e.getvalue(), "refused: unreadable input (RecursionError)\n")
        self.assertEqual(os.listdir(self.d).count("deep-out.json") + os.listdir(self.d).count("deep-out.md"), 0)

    def test_r3b_f11_write_failure_of_any_kind_leaves_nothing(self):
        out = os.path.join(self.d, "w")
        with self.assertRaises(r2.Refused):
            r2._write({out + ".json": "ok", out + ".md": "\ud800"})          # UnicodeEncodeError, not OSError
        self.assertEqual([x for x in os.listdir(self.d) if x.startswith(("w.", ".r2-"))], [])

    def test_r2_4_compare_summary_not_an_object(self):                                 # F5
        full = self.run_dir("full", {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in self.rows})
        for name, text in (("list", "[1]"), ("not-json", "{nope"), ("string", '"x"')):
            with self.subTest(name):
                other = self.run_dir(name, {r["row_id"]: result(r, power("count", 1, 0, v=1)) for r in self.rows})
                self.path(os.path.join(name, "summary.json"), text)
                self.assertEqual(self.cmp(full, other)[0], 2)


if __name__ == "__main__":
    unittest.main()
