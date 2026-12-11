# SPDX-License-Identifier: Apache-2.0
"""The routes-found table of r2.py (package R2-FLOOR): its F6 closure and Q2 graph check, the keyless count, the canary
phrases, and `agree` over two readings. Toy run folders carry the run fields r2.py reads: evidence
`scan_run`/`graph_sha256`, annotation `keyless`, summary `logs`, `endpoints_sha256`, `block_hash`, `chain`,
`http_requests`, `host_operators`."""
import copy
import hashlib
import json
import os
import shutil
import unittest
from unittest import mock

import r2
from test_r2 import BLOCK, Base, power, result

A0, A1, A2, A3 = r2.A_COLS
E_Q, E_NONE = r2.FLOOR_LINES[1], r2.FLOOR_LINES[2]


def fig(keys=1, delay=0, v=None, pv=0, flags=(), reasons=(), also=(), alternatives=(), marked=(), status="count",
        ids=None, edges=("e0",)):
    """A figure whose route is edge e0 from key k0 to the target (graph() below)."""
    ids = list(ids or ["k%d" % i for i in range(keys)])
    v = keys if v is None else v
    p = power(status, keys, delay, flags=flags, reasons=reasons, also=also, alternatives=alternatives, v=v, pv=pv,
              ns=keys - v - pv, marked=marked)
    p.update(key_ids=ids, route_edges=list(edges))
    return p


def entry(marks, keys=1, delay=0):
    return {"marks": marks, "keys": keys, "delay_seconds": delay, "key_ids": ["k%d" % i for i in range(keys)],
            "flags": [], "bounds": [], "visible": 0, "probably_visible": 0, "not_seen": keys}


def graph(target, extra_nodes=(), extra_edges=(), via=None):
    """k0 --e0--> target, or k0 --e0--> via --e1--> target."""
    nodes = [{"id": target, "kind": "contract", "status": "resolved"}] + [
        {"id": "k%d" % i, "kind": "eoa", "status": "resolved"} for i in range(6)]
    edges = [{"id": "e0", "from": "k0", "to": via or target}] + ([{"id": "e1", "from": via, "to": target}] if via else [])
    return {"nodes": nodes + list(extra_nodes), "edges": edges + list(extra_edges)}


def doubted_node(nid, kind="quorum", code="rule-not-established", **fields):
    return dict({"id": nid, "kind": kind, "status": "not-resolved", "reasons": [{"code": code}]}, **fields)


def summary(row_list, run_id, states=None, **over):
    s = {"rules": "control-1", "block": BLOCK, "run_id": run_id, "chain": "eip155:1", "block_hash": "0xabc",
         "logs": "rpc", "endpoints_sha256": "e" * 64, "replay": False,
         "http_requests": {"a.one.example": 5}, "host_operators": {"a.one.example": "one.example"},
         "rows": [{"row_id": r["row_id"], "state": (states or {}).get(r["row_id"], "scanned")} for r in row_list]}
    s.update(over)
    return s


class Floor(Base):
    def write(self, rel, obj):
        return self.path(rel, obj if isinstance(obj, str) else json.dumps(obj))

    def mkrun(self, name, docs, run_id="run-a", states=None, graphs=None, annotations=None, evidence_over=None,
            **summary_over):
        """rows: {row_id: result doc}. A graph is written for every row (graph() by default) and tied to the result
        by an evidence file, unless graphs[row] is None."""
        shutil.rmtree(os.path.join(self.d, name), ignore_errors=True)
        os.makedirs(os.path.join(self.d, name, "results"))
        for r in self.rows:
            rid = r["row_id"]
            if rid in docs:
                self.write(os.path.join(name, "results", rid + ".json"), dict(docs[rid], scan_run=run_id))
            g = (graphs or {}).get(rid, graph(r["target"]))
            if g is not None:
                raw = json.dumps(g)
                self.write(os.path.join(name, "graphs", rid + ".json"), raw)
                ev = {"row_id": rid, "target": r["target"], "block": BLOCK, "scan_run": run_id,
                      "graph_sha256": hashlib.sha256(raw.encode()).hexdigest()}
                ev.update((evidence_over or {}).get(rid, {}))
                self.write(os.path.join(name, "evidence", rid + ".json"), ev)
            self.write(os.path.join(name, "annotations", rid + ".json"),
                       (annotations or {}).get(rid, {"0x1": {"chains_read": [{"chain": "eip155:1"}]}}))
        self.write(os.path.join(name, "summary.json"), summary(self.rows, run_id, states, **summary_over))
        return os.path.join(self.d, name)

    def floor(self, docs, **kw):
        """aggregate over a run of these {row: upgrade power} (other full powers none-found) -> (doc, md)."""
        rows ={k: (result(self.row(k), v) if "powers" not in v else v) for k, v in docs.items()}
        out = os.path.join(self.d, "out")
        code, err = self.main("aggregate", self.mkrun("run", rows, **kw), self.rows_path, "--recording", self.rec,
                              "--out", out)
        self.assertEqual(code, 0, err)
        with open(out + ".json") as f, open(out + ".md") as g:
            return json.load(f), g.read()

    def row(self, rid):
        return next(r for r in self.rows if r["row_id"] == rid)

    def line_of(self, p, **kw):
        """The floor line, column and counts of row r001 alone (other rows none-found)."""
        doc, _ = self.floor(dict({"r001": p}, **{r["row_id"]: power() for r in self.rows[1:]}), **kw)
        return doc["floor"]


class TableA(Floor):
    def where(self, f):
        cells = [(r, c) for r in r2.A_ROWS for c in r2.A_COLS if f["table_a"][r][c]]
        lines = {k: v for k, v in f["lines"].items() if v and k != E_NONE}
        return cells, lines

    def test_good_row_exact_table(self):
        """End to end: one good row, the exact Table A and lines rendered."""
        doc, md = self.floor(dict({"r001": fig(1, 0)}, **{r["row_id"]: power() for r in self.rows[1:]}))
        self.assertIn("| | 0 s | 1 s to 86 399 s | 86 400 s or more | delay is a floor (D or longer) |\n"
                      "|---|---|---|---|---|\n"
                      "| 1 key | 1 | 0 | 0 | 0 |\n| 2 keys | 0 | 0 | 0 | 0 |\n| 3 or more keys | 0 | 0 | 0 | 0 |\n", md)
        for s in ("For at least 1 of the 7 contracts we found a route",
                  "On at least 1 of the 1 routes in Table A whose reads all succeeded, every key is exposed",   # F2b
                  "For at least 1 contracts the route in Table A needs no delay.",
                  "A route needing a token vote was found for 0 contracts; one needing hash-based signatures for 0.",
                  "For 0 contracts only routes that need more than keys were found.",
                  "For 0 contracts a route may exist but none could be stated. For 6 contracts no route was found "
                  "by these rules. Of these 6 contracts, 0 name a burn or zero address as a holder.",
                  "0 of the contracts in Table A and in the line above had a failed read",
                  "Could not be checked: 0 contracts (0.0% of all rows)."):
            self.assertIn(s, md)
        self.assertLess(md.index("**Routes found**"), md.index("**Complete answers (every route resolved)**"))
        self.assertLess(md.index("**Complete answers (every route resolved)**"),
                        md.index("**Fewest elliptic-curve keys that can act**"))

    def test_t1_at_most_with_unknown_interface_is_A(self):
        self.assertEqual(self.where(self.line_of(fig(1, 0, status="at-most", reasons=["unknown-interface"]))),
                         ([("1 key", A0)], {}))

    def test_t2_figure_on_doubted_quorum_is_E(self):
        for code in r2.DOUBT_CODES:
            with self.subTest(code):
                g = graph(self.rows[0]["target"], [doubted_node("q", code=code)], via="q")
                f = self.line_of(fig(1, 0, edges=("e0", "e1")), graphs={"r001": g})
                self.assertEqual(self.where(f), ([], {E_Q: 1}))

    def test_doubt_needs_a_field_kind_and_a_doubt_code(self):
        """Dropping either half of the doubted-node rule moves these rows to E."""
        t = self.rows[0]["target"]
        for n in (doubted_node("q", kind="contract"), doubted_node("q", code="search-cap"),
                  dict(doubted_node("q"), status="resolved")):
            with self.subTest(n):
                f = self.line_of(fig(1, 0, edges=("e0", "e1")), graphs={"r001": graph(t, [n], via="q")})
                self.assertEqual(self.where(f), ([("1 key", A0)], {}))

    def test_t3_doubt_found_only_through_a_position_field(self):
        t = self.rows[0]["target"]
        for field in r2.POSITIONS:
            with self.subTest(field):
                m = {"id": "m", "kind": "multisig", "status": "resolved", field: ["k0", "q"]}
                g = graph(t, [m, doubted_node("q")], via="m")
                self.assertEqual(self.where(self.line_of(fig(1, 0, edges=("e0", "e1")), graphs={"r001": g})),
                                 ([], {E_Q: 1}))
        g = graph(t, [{"id": "gate", "kind": "pq-gate", "status": "resolved", "classical": "q"}, doubted_node("q")],
                  via="gate")
        self.assertEqual(self.where(self.line_of(fig(1, 0, edges=("e0", "e1")), graphs={"r001": g})), ([], {E_Q: 1}))
        # the target's own field (a target asked about itself) is closed over too
        g = graph(t, [doubted_node("q")])
        g["nodes"][0]["admins"] = ["q"]
        self.assertEqual(self.where(self.line_of(fig(1, 0), graphs={"r001": g})), ([], {E_Q: 1}))

    def test_t4_no_route_edges_or_no_tied_graph_is_E(self):
        p = fig(1, 0)
        del p["route_edges"]
        self.assertEqual(self.where(self.line_of(p)), ([], {E_Q: 1}))
        self.assertEqual(self.where(self.line_of(fig(1, 0, edges=("nope",)))), ([], {E_Q: 1}))
        self.assertEqual(self.where(self.line_of(fig(1, 0), graphs={"r001": None})), ([], {E_Q: 1}))

    def test_q2_graph_must_match_result_block_and_run(self):
        for over in ({"graph_sha256": "0" * 64}, {"scan_run": "run-b"}, {"block": BLOCK + 1}, {"row_id": "r002"},
                     {"target": self.rows[1]["target"]}):
            with self.subTest(over):
                f = self.line_of(fig(1, 0), evidence_over={"r001": over})
                self.assertEqual(self.where(f), ([], {E_Q: 1}))

    def test_t5_floor_column_and_bounds(self):
        for p, cell in ((fig(1, 0, flags=["delay is a floor"]), ("1 key", A3)), (fig(1, 1), ("1 key", A1)),
                        (fig(1, 86399), ("1 key", A1)), (fig(1, 86400), ("1 key", A2)),
                        (fig(2, 0), ("2 keys", A0)), (fig(3, 0), ("3 or more keys", A0)),
                        (fig(5, 0), ("3 or more keys", A0))):
            with self.subTest(cell):
                self.assertEqual(self.where(self.line_of(p))[0], [cell])

    def test_t6_candidate_unused(self):
        p = power("not-resolved", reasons=["unknown-interface"])
        p["candidate"] = {"keys": 1, "delay_seconds": 0, "marks": []}
        f = self.line_of(p)
        self.assertEqual(self.where(f), ([], {E_Q: 1}))
        self.assertEqual(f["no_delay"], 0)

    def test_t7_exposed_only_when_every_key_visible(self):
        self.assertEqual(self.line_of(fig(2, 0, v=2))["exposed_all_read"], 1)       # F2b: X of line B
        self.assertEqual(self.line_of(fig(2, 0, v=1))["exposed_all_read"], 0)
        self.assertEqual(self.line_of(fig(1, 0, v=0, pv=1))["exposed_all_read"], 0)

    def test_t8_alternative_and_floor_are_not_no_delay(self):
        f = self.line_of(fig(1, 3600, alternatives=[{"keys": 2, "delay_seconds": 0}]))
        self.assertEqual((self.where(f)[0], f["no_delay"]), ([("1 key", A1)], 0))
        self.assertEqual(self.line_of(fig(1, 0, flags=["delay is a floor"]))["no_delay"], 0)
        self.assertEqual(self.line_of(fig(1, 0))["no_delay"], 1)

    def test_fewest_keys_over_every_full_power(self):
        docs = {r["row_id"]: power() for r in self.rows[1:]}
        doc = result(self.rows[0], fig(2, 0))
        doc["powers"]["mint"] = fig(1, 86400)
        f = self.floor(dict(docs, r001=doc))[0]["floor"]
        self.assertEqual(self.where(f)[0], [("1 key", A2)])

    def test_t9_line_D(self):
        f = self.line_of(power("count", 2, 0, ns=2, marked=[entry(["tv"])]) | {"key_ids": ["a"]})
        self.assertEqual((f["token_vote"], f["lines"][r2.FLOOR_LINES[0]]), (0, 0))   # bad figure: unchecked
        f = self.line_of(power("none-found", marked=[entry(["tv"])]))
        self.assertEqual((f["token_vote"], f["lines"][r2.FLOOR_LINES[0]]), (1, 1))
        f = self.line_of(power("token-vote", reasons=[]))
        self.assertEqual((f["token_vote"], f["lines"][r2.FLOOR_LINES[0]]), (1, 1))
        f = self.line_of(power("hash-based"))
        self.assertEqual((f["hash_based"], f["lines"][r2.FLOOR_LINES[0]]), (1, 1))
        # D may overlap A
        f = self.line_of(fig(1, 0, marked=[entry(["hb"])]))
        self.assertEqual((self.where(f)[0], f["hash_based"]), ([("1 key", A0)], 1))
        # a marked entry has no route record: not counted when the graph has a doubted node
        g = graph(self.rows[0]["target"], [doubted_node("q")])
        f = self.line_of(power("none-found", marked=[entry(["tv"])]), graphs={"r001": g})
        self.assertEqual((f["token_vote"], f["lines"][r2.FLOOR_LINES[0]]), (0, 0))

    def test_t10_keyless_counted_on_E_only(self):
        kl = {"0x1": {"keyless": [{"read": "owner()", "address": "0x" + "0" * 40}]}}
        f = self.line_of(power(), annotations={"r001": kl})
        self.assertEqual((f["keyless"], f["lines"][E_NONE]), (1, 7))
        f = self.line_of(fig(1, 0), annotations={"r001": kl})
        self.assertEqual(f["keyless"], 0)
        f = self.line_of(power(), annotations={"r001": {"0x1": {"keyless": []}}})
        self.assertEqual(f["keyless"], 0)

    def test_t10b_clone_counted_on_line_E_may_exist_only(self):
        """A row whose own node carries `clone_of` is counted, in "none could be stated" only; the sentence reads
        for 0, 1 and 2, and is left out when that line is 0."""
        e = power("not-resolved", reasons=["unknown-interface"])
        t = [r["target"] for r in self.rows]
        clone = {"clone_of": "eip155:1:0x" + "ab" * 20}

        def run(heads, ann):
            doc, md = self.floor(dict({r["row_id"]: power() for r in self.rows}, **heads), annotations=ann)
            return doc["floor"]["clone"], md
        for heads, ann, n, said in (
                ({"r001": e}, {"r001": {t[0]: clone}}, 1,
                 "For 1 contracts a route may exist but none could be stated; 1 of them is a minimal proxy (EIP-1167) "
                 "of another contract's code. For 6 contracts"),
                ({"r001": e, "r002": e}, {"r001": {t[0]: clone}, "r002": {t[1]: clone}}, 2,
                 "For 2 contracts a route may exist but none could be stated; 2 of them are minimal proxies "
                 "(EIP-1167) of other contracts' code. For 5 contracts"),
                ({"r001": e}, {}, 0, "For 1 contracts a route may exist but none could be stated; none of them is a "
                                     "minimal proxy (EIP-1167) of another contract's code. For 6 contracts"),
                ({"r001": e}, {"r001": {"0x1": clone}}, 0, "none of them is a minimal proxy"),   # another node's
                ({"r001": fig(1, 0)}, {"r001": {t[0]: clone}}, 0,                                # a stated route
                 "For 0 contracts a route may exist but none could be stated. For 6 contracts"),
                ({}, {"r001": {t[0]: clone}}, 0,                                                 # no route found
                 "For 0 contracts a route may exist but none could be stated. For 7 contracts")):
            with self.subTest(said=said):
                got, md = run(heads, ann)
                self.assertEqual(got, n)
                self.assertIn(said, md)

    def test_t11_vetoes_not_counted(self):
        p = fig(1, 0)
        p["vetoable_by"] = ["k9"]
        doc, md = self.floor(dict({"r001": p}, **{r["row_id"]: power() for r in self.rows[1:]}))
        self.assertNotIn("veto", json.dumps({k: v for k, v in doc["floor"].items() if k != "notes"}))
        self.assertIn("- Vetoes are not counted", md)
        self.assertEqual(self.where(doc["floor"])[0], [("1 key", A0)])

    def test_t12_failed_read_on_A_and_E(self):
        self.assertEqual(self.line_of(fig(1, 0, also=["read-failed"]))["failed_read"], 1)
        f = self.line_of(power(reasons=["read-failed"]))
        self.assertEqual((f["failed_read"], f["lines"][E_Q]), (1, 1))
        f = self.line_of(power(reasons=["read-failed"]), graphs={"r001": None})   # still E: no figure needed
        self.assertEqual(f["failed_read"], 1)
        # not on line D, not on could-not-be-checked
        self.assertEqual(self.line_of(power("token-vote", reasons=["read-failed"]))["failed_read"], 0)
        self.assertEqual(self.line_of(dict(fig(1, 0, also=["read-failed"]), status="bogus"))["failed_read"], 0)

    def test_fix1_reason_forms_other_than_a_known_code_are_doubt(self):
        t = self.rows[0]["target"]
        for reasons in (["rule-not-established"], ["disputed"], [{"why": "x"}], [{"code": 7}], [3], [], None, "x"):
            with self.subTest(reasons):
                n = dict(doubted_node("q"), reasons=reasons)
                f = self.line_of(fig(1, 0, edges=("e0", "e1")), graphs={"r001": graph(t, [n], via="q")})
                self.assertEqual(self.where(f), ([], {E_Q: 1}))
        n = dict(doubted_node("q"), reasons=["search-cap", {"code": "unknown-interface"}])     # known, sound codes
        f = self.line_of(fig(1, 0, edges=("e0", "e1")), graphs={"r001": graph(t, [n], via="q")})
        self.assertEqual(self.where(f)[0], [("1 key", A0)])

    def test_fix2_node_reached_but_not_listed_is_E(self):
        t = self.rows[0]["target"]
        self.assertEqual(self.where(self.line_of(fig(1, 0, edges=("e0", "e1")), graphs={"r001": graph(t, via="ghost")})),
                         ([], {E_Q: 1}))
        m = {"id": "m", "kind": "multisig", "status": "resolved", "members": ["k0", "ghost"]}
        f = self.line_of(fig(1, 0, edges=("e0", "e1")), graphs={"r001": graph(t, [m], via="m")})
        self.assertEqual(self.where(f), ([], {E_Q: 1}))
        f = self.line_of(fig(1, 0, ids=["k9"]))                            # a key id the graph does not list
        self.assertEqual(self.where(f), ([], {E_Q: 1}))

    def test_keyless_key_id_is_E_and_counted(self):
        t = self.rows[0]["target"]
        for dead in ("eip155:1:0x000000000000000000000000000000000000dEaD", "0x" + "0" * 39 + "1"):
            with self.subTest(dead):
                g = graph(t, [{"id": dead, "kind": "eoa", "status": "resolved"}],
                          extra_edges=[{"id": "e9", "from": dead, "to": t}])
                f = self.line_of(fig(1, 0, ids=[dead], edges=("e9",)), graphs={"r001": g})
                self.assertEqual((self.where(f), f["keyless"]), (([], {E_Q: 1}), 1))

    def test_b1_auditor_figure_is_not_found(self):
        f = self.line_of(fig(1, 0, flags=[r2.AUDITOR]))
        self.assertEqual((self.where(f), f["no_delay"], f["exposed_all_read"]), (([], {E_Q: 1}), 0, 0))
        f = self.line_of(power("token-vote", flags=[r2.AUDITOR]))
        self.assertEqual((f["token_vote"], f["lines"][r2.FLOOR_LINES[0]], f["lines"][E_Q]), (0, 0, 1))

    def test_d6_marked_entry_of_an_auditor_figure_is_not_D(self):
        f = self.line_of(fig(1, 0, flags=[r2.AUDITOR], marked=[entry(["tv"])]))
        self.assertEqual((f["token_vote"], f["lines"][r2.FLOOR_LINES[0]]), (0, 0))

    def test_d6_marked_entry_of_a_keyless_figure_is_not_D(self):
        t = self.rows[0]["target"]
        dead = "eip155:1:0x000000000000000000000000000000000000dead"
        g = graph(t, [{"id": dead, "kind": "eoa", "status": "resolved"}],
                  extra_edges=[{"id": "e9", "from": dead, "to": t}])
        f = self.line_of(fig(1, 0, ids=[dead], edges=("e9",), marked=[entry(["hb"])]), graphs={"r001": g})
        self.assertEqual((f["hash_based"], f["lines"][r2.FLOOR_LINES[0]]), (0, 0))

    def test_d6_marked_entry_of_a_clean_figure_is_D(self):
        f = self.line_of(fig(1, 0, marked=[entry(["tv"])]))
        self.assertEqual(f["token_vote"], 1)

    def test_d6_marked_entry_own_auditor_flag_is_not_D(self):
        f = self.line_of(power("none-found", marked=[dict(entry(["tv"]), flags=[r2.AUDITOR])]))
        self.assertEqual((f["token_vote"], f["lines"][r2.FLOOR_LINES[0]]), (0, 0))

    def test_d6_marked_entry_own_keyless_id_is_not_D(self):
        e = dict(entry(["hb"]), key_ids=["eip155:1:0x000000000000000000000000000000000000dEaD"])
        f = self.line_of(power("none-found", marked=[e]))
        self.assertEqual((f["hash_based"], f["lines"][r2.FLOOR_LINES[0]]), (0, 0))

    def test_d6_clean_entry_beside_a_bad_entry_still_counts(self):
        bad = dict(entry(["hb"]), flags=[r2.AUDITOR])
        f = self.line_of(power("none-found", marked=[bad, entry(["tv"])]))
        self.assertEqual((f["token_vote"], f["hash_based"], f["lines"][r2.FLOOR_LINES[0]]), (1, 0, 1))

    def test_d6_vote_figure_with_keyless_id_is_E_and_counted(self):
        dead = "eip155:1:0x000000000000000000000000000000000000dEaD"
        for status, key in (("hash-based", "hash_based"), ("token-vote", "token_vote")):
            with self.subTest(status):
                p = dict(power(status), key_ids=[dead])
                f = self.line_of(p)
                self.assertEqual((f[key], f["lines"][r2.FLOOR_LINES[0]], f["lines"][E_Q], f["keyless"]),
                                 (0, 0, 1, 1))

    def test_d6_clean_vote_figure_is_D(self):
        f = self.line_of(dict(power("hash-based"), key_ids=["k0"]))
        self.assertEqual((f["hash_based"], f["lines"][r2.FLOOR_LINES[0]], f["keyless"]), (1, 1, 0))

    def test_b5_vote_beside_an_unresolved_power_is_E_not_D_only(self):
        docs = {r["row_id"]: power() for r in self.rows[1:]}
        doc = result(self.rows[0], power("token-vote"))
        doc["powers"]["mint"] = power("not-resolved", reasons=["unknown-interface"])
        f = self.floor(dict(docs, r001=doc))[0]["floor"]
        self.assertEqual((f["token_vote"], f["lines"][r2.FLOOR_LINES[0]], f["lines"][E_Q]), (1, 0, 1))
        f = self.line_of(power("token-vote", also=["unknown-interface"]))
        self.assertEqual((f["lines"][r2.FLOOR_LINES[0]], f["lines"][E_Q]), (0, 1))

    def test_t14_every_category_sums_to_the_rows(self):
        R = self.rows
        docs = {"r001": fig(1, 0), "r002": power("token-vote"), "r003": power(reasons=["unknown-interface"]),
                "r004": power(), "r005": dict(fig(1, 0), status="bogus")}       # r006, r007: no result
        doc, _ = self.floor(docs, states={"r007": "failed"})
        f = doc["floor"]
        self.assertEqual(sum(sum(v.values()) for v in f["table_a"].values()) + sum(f["lines"].values()), len(R))
        self.assertEqual(f["lines"][r2.UNCHECKED], 3)
        with self.assertRaises(r2.Refused):
            r2.floor_tally([{"line": r2.UNCHECKED}], 2, 0)


class CandidateDelay(Floor):
    """Today's tables print the shorter of a candidate's and the stated routes' delays; a candidate with no stated
    route prints "none" (the missing delay is the doubtful side, 0 s; ruling of fix round 1)."""
    def delay_of(self, cand_delay, upgrade):
        doc = result(self.rows[0], upgrade)
        nr = power("not-resolved", reasons=["unknown-interface"])
        nr["candidate"] = {"keys": 1, "delay_seconds": cand_delay, "key_ids": [], "marks": []}
        doc["powers"]["mint"] = nr
        d = self.floor(dict({r["row_id"]: power() for r in self.rows[1:]}, r001=doc))[0]
        return {x["bucket"] for x in d["dimensions"]["delay"] if x["rows"]} - {r2.NONE}

    def test_candidate_longer_than_the_figure_prints_the_figure(self):
        self.assertEqual(self.delay_of(9 * 86400, fig(1, 3600)), {"under 1 day with a note"})

    def test_candidate_shorter_prints_the_candidate(self):
        self.assertEqual(self.delay_of(0, fig(1, 9 * 86400)), {"none with a note"})

    def test_candidate_alone_prints_none(self):
        self.assertEqual(self.delay_of(9 * 86400, power()), {"none with a note"})


class RunLevel(Floor):
    def test_t13_canary_phrases(self):
        for why, kind in ((r2._CANARY, r2._CANARY), ("canary refused: host x.example answered wrong", "canary refused"),
                          ("replayed: " + r2._CANARY, "replayed: " + r2._CANARY),
                          ("replayed: canary refused: y", "replayed: canary refused"),
                          ("canary refused: ", r2.REASON_NOT_SHOWN), ("canary: other", r2.REASON_NOT_SHOWN)):
            with self.subTest(why):
                self.assertEqual(r2._shown(why), kind)

    def test_dropped_hosts_shown_as_a_count(self):
        doc, md = self.floor({r["row_id"]: power() for r in self.rows},
                             dropped_hosts={"bad.example": "canary"}, limited_hosts=["slow.example", "x.example"],
                             stopped=None)
        self.assertEqual((doc["dropped_hosts"], doc["limited_hosts"]), (["bad.example"], ["slow.example", "x.example"]))
        self.assertIn("During the run 1 hosts were dropped and 2 were limited; they are not named.", md)
        self.assertNotIn(".example", md)

    def test_refused_at_start(self):
        run = self.mkrun("run", {}, states={r["row_id"]: "not-reached" for r in self.rows}, error="refused: canary")
        self.assertEqual(self.main("aggregate", run, self.rows_path, "--recording", self.rec, "--out",
                                   os.path.join(self.d, "o"))[0], 2)
        self.assertFalse(os.path.exists(os.path.join(self.d, "o.json")))

    def test_wording(self):
        docs = {"r001": fig(1, 0), "r002": power("token-vote"), "r003": power(reasons=["unknown-interface"])}
        _, md = self.floor(docs, dropped_hosts=["bad.example"])
        low = md.lower()
        for w in ("safe", "secure", "no key exposed", ".example", "run-a", "r001", "0x"):
            self.assertNotIn(w, low)


class Agree(Floor):
    def setUp(self):
        super().setUp()
        self.rows = self.rows[:3]
        self.rows_path = self.path("rows3.json", json.dumps(self.rows))
        self.rec_b = self.path("b.jsonl", '{"made": "up-b"}\n')
        self.good = {"r001": result(self.rows[0], fig(1, 0)), "r002": result(self.rows[1], fig(2, 86400, v=0)),
                     "r003": result(self.rows[2], power())}

    def pair(self, a=None, b=None, ka=None, kb=None):
        ka, kb = ka or {}, kb or {}
        kb.setdefault("run_id", "run-b")
        kb.setdefault("http_requests", {"b.two.example": 4})
        kb.setdefault("host_operators", {"b.two.example": "two.example"})
        return self.mkrun("A", a or self.good, **ka), self.mkrun("B", b or self.good, **kb)

    def agree(self, a=None, b=None, ka=None, kb=None, rec_b=None):
        ra, rb = self.pair(a, b, ka, kb)
        out = os.path.join(self.d, "agree")
        code, err = self.main("agree", ra, rb, self.rows_path, "--recording", self.rec, "--recording",
                              rec_b or self.rec_b,
                              "--out", out)
        if code:
            return code, err, None, None
        with open(out + ".json") as f, open(out + ".md") as g:
            return code, err, json.load(f), g.read()

    def changed(self, rid, fn):
        b = copy.deepcopy(self.good)
        fn(b[rid]["powers"]["upgrade"])
        return b

    def test_1_equal_counted(self):
        code, err, doc, md = self.agree()
        self.assertEqual(code, 0, err)
        f = doc["floor"]
        self.assertEqual((f["table_a"]["1 key"][A0], f["table_a"]["2 keys"][A2], f["lines"][E_NONE],
                          f["two_readings_differed"]), (1, 1, 1, 0))
        self.assertEqual(doc["readings"]["differed"], [])
        self.assertIn("each read twice", md)
        self.assertIn("Every contract was read twice at block %d" % BLOCK, md)
        self.assertIn("Could not be checked: 0 contracts (0.0% of all rows), 0 because the two readings differed.", md)

    def test_1b_clone_counted_only_when_both_readings_say_so(self):
        """`clone_of` is a counted fact like `keyless`: one reading alone makes the row could not be checked."""
        e = dict(self.good, r003=result(self.rows[2], power("not-resolved", reasons=["unknown-interface"])))
        ann = {"annotations": {"r003": {self.rows[2]["target"]: {"clone_of": "eip155:1:0x" + "ab" * 20}}}}
        for ka, kb, clone, differed in ((ann, copy.deepcopy(ann), 1, []), (ann, None, 0, ["r003"]),
                                        (None, ann, 0, ["r003"])):
            with self.subTest(a=bool(ka), b=bool(kb)):
                code, err, doc, _ = self.agree(e, e, copy.deepcopy(ka), copy.deepcopy(kb))
                self.assertEqual(code, 0, err)
                self.assertEqual((doc["floor"]["clone"], doc["readings"]["differed"]), (clone, differed))

    def test_2_keys_differ(self):
        code, _, doc, md = self.agree(b=self.changed("r001", lambda p: p.update(keys=2, key_ids=["k0", "k1"],
                                                                                 visible=2)))
        self.assertEqual((doc["readings"]["differed"], doc["floor"]["two_readings_differed"]), (["r001"], 1))
        self.assertEqual(doc["floor"]["lines"][r2.UNCHECKED], 1)
        self.assertIn("1 because the two readings differed", md)
        self.assertNotIn("r001", md)

    def test_3_only_visible_differs_counted_on_both_readings_only(self):
        """F2-c (H3): a route seen all exposed by one reading only is not in line B; it is in the further count."""
        a = copy.deepcopy(self.good)
        a["r002"]["powers"]["upgrade"].update(visible=0, not_seen=2)
        b = self.changed("r002", lambda p: p.update(visible=2, not_seen=0))
        for x, y in ((a, b), (b, a)):
            _, _, doc, md = self.agree(x, y)
            f = doc["floor"]
            self.assertEqual((f["exposed_all_read"], f["exposed_one_reading"], f["two_readings_differed"]), (1, 1, 0))
            self.assertIn("On 1 further routes every key was seen exposed, but not by both readings; they are not "
                          "counted.", md)

    def test_3b_share_tables_every_on_both_readings_no_key_seen_on_neither(self):
        """F2-c (M7, review finding 2): "a route with every key exposed" needs both readings (else "with a note"); a
        key seen by either reading keeps the row out of "no key seen"."""
        def ex(doc):
            return {x["bucket"]: x["rows"] for x in doc["dimensions"]["exposed"]}
        none = copy.deepcopy(self.good)
        none["r002"]["powers"]["upgrade"].update(visible=0, probably_visible=0, not_seen=2)
        every = self.changed("r002", lambda p: p.update(visible=2, probably_visible=0, not_seen=0))
        both_every, both_none = ex(self.agree(every, every)[2]), ex(self.agree(none, none)[2])
        for x, y in ((none, every), (every, none)):
            got = ex(self.agree(x, y)[2])
            self.assertEqual((got[r2.EXPOSED[0]], got["with a note"]),
                             (both_every[r2.EXPOSED[0]] - 1, both_every["with a note"] + 1))
            self.assertEqual(got[r2.NOT_SEEN], both_none[r2.NOT_SEEN] - 1)

    def test_3c_every_on_one_reading_beside_a_note_on_the_other_is_with_a_note(self):
        """F2-c (M7): where the other reading's row carries a note (a token vote beside the route), the row goes to
        "with a note", not to "some keys exposed"."""
        real = r2.classify

        def noted(doc, row, block, run_id):
            k, d, e = real(doc, row, block, run_id)
            return k, d, "with a note" if row["row_id"] == "r002" and e != r2.EXPOSED[0] else e
        none = copy.deepcopy(self.good)
        none["r002"]["powers"]["upgrade"].update(visible=0, probably_visible=0, not_seen=2)
        every = self.changed("r002", lambda p: p.update(visible=2, probably_visible=0, not_seen=0))
        with mock.patch.object(r2, "classify", noted):
            base = {x["bucket"]: x["rows"] for x in self.agree(every, every)[2]["dimensions"]["exposed"]}
            got = {x["bucket"]: x["rows"] for x in self.agree(none, every)[2]["dimensions"]["exposed"]}
        self.assertEqual((got[r2.EXPOSED[0]], got["with a note"]), (base[r2.EXPOSED[0]] - 1, base["with a note"] + 1))

    def test_3d_tied_routes_each_seen_by_one_reading_only_are_not_every_key_exposed(self):
        """F2-c (review finding 1): two routes of one key each, no delay; A saw route p's key and not q's, B the
        reverse. Each reading alone has a route with every key exposed, but no route has every key seen by both."""
        def tied(seen_p):
            doc = copy.deepcopy(self.good)
            doc["r001"]["powers"]["move-funds"] = fig(1, 0, v=0 if seen_p else 1, ids=["k1"], edges=("e2",))
            doc["r001"]["powers"]["upgrade"] = fig(1, 0, v=1 if seen_p else 0)
            return doc
        g = graph(self.rows[0]["target"], extra_edges=[{"id": "e2", "from": "k1", "to": self.rows[0]["target"]}])
        ra = self.mkrun("A", tied(True), graphs={"r001": g})
        rb = self.mkrun("B", tied(False), run_id="run-b", graphs={"r001": g}, http_requests={"b.two.example": 4},
                        host_operators={"b.two.example": "two.example"})
        out = os.path.join(self.d, "agree")
        code, err = self.main("agree", ra, rb, self.rows_path, "--recording", self.rec, "--recording", self.rec_b,
                              "--out", out)
        self.assertEqual(code, 0, err)
        with open(out + ".json") as fh:
            doc = json.load(fh)
        f, ex = doc["floor"], {x["bucket"]: x["rows"] for x in doc["dimensions"]["exposed"]}
        both = {x["bucket"]: x["rows"] for x in self.agree()[2]["dimensions"]["exposed"]}
        self.assertEqual((f["exposed_all_read"], f["exposed_one_reading"], f["two_readings_differed"]), (0, 1, 0))
        self.assertEqual((ex[r2.EXPOSED[0]], ex["with a note"]), (both[r2.EXPOSED[0]] - 1, both["with a note"] + 1))

    def test_3e_a_failed_read_is_never_in_the_further_count(self):
        """F2-c (review finding 5): a Table A row with a failed read, seen all exposed by one reading only: U = 0."""
        a, b = copy.deepcopy(self.good), copy.deepcopy(self.good)
        a["r001"]["powers"]["upgrade"] = fig(1, 0, v=1, also=["read-failed"])
        b["r001"]["powers"]["upgrade"] = fig(1, 0, v=0, also=["read-failed"])
        f = self.agree(a, b)[2]["floor"]
        self.assertEqual((f["exposed_one_reading"], f["failed_read"], f["two_readings_differed"]), (0, 1, 0))

    def test_4_key_ids_reordered_differ(self):
        a = self.changed("r002", lambda p: p.update(key_ids=["k0", "k1"]))
        b = self.changed("r002", lambda p: p.update(key_ids=["k1", "k0"]))
        self.assertEqual(self.agree(a, b)[2]["readings"]["differed"], ["r002"])

    def test_5_doubted_node_in_one_graph_only(self):
        t = self.rows[0]["target"]
        g = graph(t, [doubted_node("q")])
        g["nodes"][0]["admins"] = ["q"]
        doc = self.agree(kb={"graphs": {"r001": g}})[2]
        self.assertEqual(doc["readings"]["differed"], ["r001"])

    def test_6_scan_run_only_differs_counted(self):
        self.assertEqual(self.agree()[2]["floor"]["two_readings_differed"], 0)   # run() stamps run-a and run-b

    def test_7_b_stopped(self):
        stop = '{"stop": "%s"}\n' % r2._CANARY
        with open(self.rec_b, "a") as f:
            f.write(stop)
        code, err, doc, md = self.agree(kb={"states": {"r003": "not-reached"}, "stopped": r2._CANARY,
                                            "limited_hosts": []})
        self.assertEqual(code, 0, err)
        self.assertEqual((doc["not_read"], doc["floor"]["unchecked_share"], doc["stopped"]), (1, None, True))
        self.assertEqual(doc["readings"]["stop_reasons"], [None, r2._CANARY])
        self.assertNotIn("%", md)
        self.assertIn("Not read because a run stopped: 1 contracts.", md)

    def test_8_b_refused_at_start(self):
        code, err, _, _ = self.agree(kb={"states": {r["row_id"]: "not-reached" for r in self.rows},
                                         "error": "refused: canary"})
        self.assertEqual(code, 2)
        self.assertIn("refused at start", err)

    def test_9_setup_refusals(self):
        for kb, why in (({"block_hash": "0xdef"}, "one block"), ({"chain": "eip155:56"}, "one block"),
                        ({"logs": "explorer"}, "log source"), ({"endpoints_sha256": "f" * 64}, "endpoint lists"),
                        ({"endpoints_sha256": None}, "endpoints_sha256"),
                        ({"states": {"r003": "scanned"}, "rows": []}, "same rows")):
            with self.subTest(kb):
                code, err, _, _ = self.agree(kb=dict(kb))
                self.assertEqual(code, 2)
                self.assertIn(why, err)
        ra, rb = self.pair()
        s = json.load(open(os.path.join(rb, "summary.json")))
        s["block"] = BLOCK + 1
        self.write(os.path.join("B", "summary.json"), s)
        self.assertEqual(self.main("agree", ra, rb, self.rows_path, "--recording", self.rec, "--recording",
                                   self.rec_b, "--out", os.path.join(self.d, "x"))[0], 2)

    def test_10_shared_operator(self):
        for kb, why in (({"http_requests": {"c.one.example": 1}, "host_operators": {"c.one.example": "one.example"}},
                         "both runs"),
                        ({"http_requests": {"b.two.example": 1, "z.other": 2},
                          "host_operators": {"b.two.example": "two.example"}}, "no known operator"),
                        ({"http_requests": None}, "http_requests"), ({"host_operators": None}, "host_operators")):
            with self.subTest(kb):
                code, err, _, _ = self.agree(kb=dict(kb))
                self.assertEqual(code, 2)
                self.assertIn(why, err)
        # a host with no requests in one run is no overlap
        kb = {"http_requests": {"b.two.example": 4, "c.one.example": 0},
              "host_operators": {"b.two.example": "two.example", "c.one.example": "one.example"}}
        self.assertEqual(self.agree(kb=kb)[0], 0)

    def test_11_failed_in_b_not_differed(self):
        doc = self.agree(kb={"states": {"r001": "failed"}})[2]
        self.assertEqual((doc["floor"]["lines"][r2.UNCHECKED], doc["floor"]["two_readings_differed"]), (1, 0))
        b = copy.deepcopy(self.good)
        b["r001"]["powers"] = None
        doc = self.agree(b=b)[2]
        self.assertEqual((doc["floor"]["lines"][r2.UNCHECKED], doc["floor"]["two_readings_differed"]), (1, 0))

    def test_12_sums(self):
        b = self.changed("r001", lambda p: p.update(keys=2, key_ids=["k0", "k1"], visible=2))
        for kb in ({}, {"states": {"r002": "failed"}}):
            doc = self.agree(b=b, kb=kb)[2]
            f = doc["floor"]
            self.assertEqual(sum(sum(v.values()) for v in f["table_a"].values()) + sum(f["lines"].values())
                             + doc["not_read"], len(self.rows))
            for v in doc["dimensions"].values():
                self.assertEqual(sum(x["rows"] for x in v) + doc["not_read"], len(self.rows))

    def test_fix3_operator_from_the_host_name(self):
        for ka, kb, why in (
                ({}, {"http_requests": {"a.one.example": 1}, "host_operators": {"a.one.example": "two.example"}},
                 "both runs"),                                              # one host, mapped two ways
                ({}, {"http_requests": {"b.two.example": 1}, "host_operators": {"b.two.example": "other.example"}},
                 "other than its name"),
                ({}, {"http_requests": {"c.one.example": 1}, "host_operators": {"c.one.example": "one.example"}},
                 "both runs")):                                             # two hosts, one operator
            with self.subTest(kb):
                code, err, _, _ = self.agree(ka=ka, kb=kb)
                self.assertEqual(code, 2)
                self.assertIn(why, err)

    def test_fix4_required_field_missing_in_both_runs(self):
        for k in ("chain", "block", "block_hash", "rules", "logs", "endpoints_sha256", "host_operators",
                  "http_requests", "rows", "replay"):
            with self.subTest(k):
                code, err, _, _ = self.agree(ka={k: None}, kb={k: None})
                self.assertEqual(code, 2, k)
                self.assertIn("refused", err)

    def test_b6_chain_must_be_ethereum(self):
        code, err, _, _ = self.agree(ka={"chain": "eip155:56"}, kb={"chain": "eip155:56"})
        self.assertEqual(code, 2)
        self.assertIn("eip155:1", err)

    def test_b2_replay_no_request_same_recording(self):
        for kb, why in (({"replay": True}, "replay"), ({"http_requests": {}}, "no request"),
                        ({"http_requests": {"b.two.example": 0}}, "no request")):
            with self.subTest(kb):
                code, err, _, _ = self.agree(kb=dict(kb))
                self.assertEqual(code, 2)
                self.assertIn(why, err)

    def test_b2_equal_bytes_in_two_files_are_counted(self):
        with open(self.rec_b, "w") as f:                       # two honest runs write identical recordings
            f.write('{"made": "up"}\n')
        code, err, doc, _ = self.agree()
        self.assertEqual(code, 0, err)
        self.assertEqual((doc["floor"]["table_a"]["1 key"][A0], doc["floor"]["two_readings_differed"]), (1, 0))

    def test_copied_run_with_renamed_hosts_is_refused(self):
        code, err, _, _ = self.agree(kb={"run_id": "run-a"})      # B: a copy of A, its summary naming other hosts
        self.assertEqual(code, 2)
        self.assertIn("same run id (the output folder's name): give the two runs differently named output folders",
                      err)

    def test_runs_in_folders_a_and_b_agree(self):
        code, err, doc, _ = self.agree(ka={"run_id": "a"}, kb={"run_id": "b"})
        self.assertEqual(code, 0, err)
        self.assertEqual(doc["floor"]["two_readings_differed"], 0)

    def test_b2_one_file_given_twice_is_refused(self):
        link = os.path.join(self.d, "link.jsonl")
        os.symlink(self.rec, link)
        for rec_b in (self.rec, link, os.path.join(self.d, ".", os.path.basename(self.rec))):
            with self.subTest(rec_b):
                code, err, _, _ = self.agree(rec_b=rec_b)
                self.assertEqual(code, 2)
                self.assertIn("same recording", err)

    def test_merge_never_more_favourable(self):
        x = {"keys": 2, "visible": 1, "probably_visible": 0, "not_seen": 1}
        y = {"keys": 2, "visible": 0, "probably_visible": 2, "not_seen": 0}
        self.assertEqual(r2._merge(x, y), x)
        self.assertEqual(r2._merge(y, x), x)
        with self.assertRaises(r2._Differ):
            r2._merge(dict(x, keys=3), y)


if __name__ == "__main__":
    unittest.main()
