# SPDX-License-Identifier: Apache-2.0
"""The direction of every figure in r2.py's routes-found floor (package R2-FLOOR, tier A; independent tester).

Nothing may read better than the truth. Helpers come from test_r2_floor.py and test_r2.py (imported, not edited). A test
marked expectedFailure states what must hold and does not hold in r2.py today: it is a finding of the first round; the
fix round (r2.py 353efa37) fixed all four, so they are plain tests now."""
import copy
import json
import os
import re
import shutil
import unittest

import r2
from test_r2 import BLOCK, power, result
from test_r2_floor import Floor, doubted_node, entry, fig, graph

A0, A1, A2, A3 = r2.A_COLS
D_ONLY, E_Q, E_NONE = r2.FLOOR_LINES[0], r2.FLOOR_LINES[1], r2.FLOOR_LINES[2]
HOSTS = ("zq-host-one.invalid", "zq-host-two.invalid", "zq-dropped.invalid", "zq-limited.invalid")
OPS = ("zq-operator-one", "zq-operator-two")
BANNED = ("safe", "secure", "no key exposed", "no more than", "no admin", "no one can")


def cells(f):
    return [(r, c) for r in r2.A_ROWS for c in r2.A_COLS if f["table_a"][r][c]]


def total(doc):
    f = doc["floor"]
    return sum(sum(v.values()) for v in f["table_a"].values()) + sum(f["lines"].values()) + doc["not_read"]


class Direction(Floor):
    def r1(self, p, **kw):
        """Row r001 alone carries `p` as its upgrade power; the others are clean none-found. -> (floor, md)."""
        doc, md = self.floor(dict({"r001": p}, **{r["row_id"]: power() for r in self.rows[1:]}), **kw)
        self.assertEqual(total(doc), len(self.rows))
        return doc["floor"], md

    def t(self):
        return self.rows[0]["target"]

    # ---------------------------------------------------------------- doubted nodes take the row out of A
    def test_every_doubt_code_on_every_field_kind_leaves_A(self):
        for kind in r2.FIELD_KINDS:
            for code in ("rule-not-established", "disputed"):
                with self.subTest(kind=kind, code=code):
                    g = graph(self.t(), [doubted_node("q", kind=kind, code=code)], via="q")
                    f, _ = self.r1(fig(1, 0, edges=("e0", "e1")), graphs={"r001": g})
                    self.assertEqual((cells(f), f["lines"][E_Q]), ([], 1))

    def test_doubt_beside_other_reasons_still_doubt(self):
        n = doubted_node("q")
        n["reasons"] = [{"code": "members-not-enumerable"}, {"code": "disputed"}]
        f, _ = self.r1(fig(1, 0, edges=("e0", "e1")), graphs={"r001": graph(self.t(), [n], via="q")})
        self.assertEqual(cells(f), [])

    def test_doubt_two_field_hops_away(self):
        """target.admins -> m1 (multisig).members -> m2 .proposers -> q (doubted): the closure follows every hop."""
        g = graph(self.t(), [{"id": "m1", "kind": "multisig", "status": "resolved", "members": ["k0", "m2"]},
                             {"id": "m2", "kind": "timelock", "status": "resolved", "proposers": ["q"]},
                             doubted_node("q")])
        g["nodes"][0]["admins"] = ["m1"]
        f, _ = self.r1(fig(1, 0), graphs={"r001": g})
        self.assertEqual((cells(f), f["lines"][E_Q]), ([], 1))

    def test_doubt_through_a_key_id_or_the_edge_end(self):
        """The key itself or the far end of a route edge is the doubted node."""
        g = graph(self.t(), [doubted_node("k1", kind="multisig")])
        f, _ = self.r1(fig(2, 0, ids=["k0", "k1"]), graphs={"r001": g})
        self.assertEqual(cells(f), [])
        g = graph(self.t(), [doubted_node("q", kind="timelock")], via="q")
        f, _ = self.r1(fig(1, 0, edges=("e1",)), graphs={"r001": g})       # only q -> target named
        self.assertEqual(cells(f), [])

    def test_a_doubted_figure_never_falls_back_to_a_cheaper_or_faster_reading(self):
        """Fewest-key figure doubted, a 2-key figure on another power stands: the row reads 2 keys, never 1."""
        g = graph(self.t(), [doubted_node("q"), {"id": "k1", "kind": "eoa", "status": "resolved"}],
                  extra_edges=[{"id": "e2", "from": "q", "to": self.t()}, {"id": "e3", "from": "k1", "to": self.t()}])
        doc = result(self.rows[0], fig(1, 0, ids=["q"], edges=("e2",)))
        doc["powers"]["mint"] = fig(2, 3600, ids=["k0", "k1"], edges=("e0", "e3"))
        d, _ = self.floor(dict({"r001": doc}, **{r["row_id"]: power() for r in self.rows[1:]}), graphs={"r001": g})
        self.assertEqual(cells(d["floor"]), [("2 keys", A1)])
        self.assertEqual(d["floor"]["no_delay"], 0)

    def test_fixed_reason_as_a_bare_string_is_doubt(self):
        """Round-1 finding: a reason as a bare string, or of any form r2 does not know, or no reasons at all, on a
        not-resolved field kind is doubt (E), never no doubt."""
        for reasons in (["rule-not-established"], ["disputed"], [7], [{"kode": "x"}], [], None, "disputed"):
            with self.subTest(reasons=reasons):
                n = doubted_node("q")
                n["reasons"] = reasons
                f, _ = self.r1(fig(1, 0, edges=("e0", "e1")), graphs={"r001": graph(self.t(), [n], via="q")})
                self.assertEqual((cells(f), f["lines"][E_Q]), ([], 1))
        n = doubted_node("q")                         # a known code that is no doubt stays in A
        n["reasons"] = ["members-not-enumerable"]
        f, _ = self.r1(fig(1, 0, edges=("e0", "e1")), graphs={"r001": graph(self.t(), [n], via="q")})
        self.assertEqual(cells(f), [("1 key", A0)])

    def test_fixed_route_through_a_node_the_graph_does_not_list(self):
        """Round-1 finding: an unlisted node on the route, as an edge end, a key, the target or a position-field
        member, sends the row to line E."""
        g = graph(self.t(), via="ghost")                   # e0 k0 -> ghost, e1 ghost -> target; ghost not listed
        f, _ = self.r1(fig(1, 0, edges=("e0", "e1")), graphs={"r001": g})
        self.assertEqual((cells(f), f["lines"][E_Q]), ([], 1))
        f, _ = self.r1(fig(2, 0, ids=["k0", "ghost"]))
        self.assertEqual(cells(f), [])
        g = graph(self.t())
        g["nodes"][0]["admins"] = ["ghost"]
        f, _ = self.r1(fig(1, 0), graphs={"r001": g})
        self.assertEqual(cells(f), [])
        g = graph(self.t())
        g["nodes"] = g["nodes"][1:]                         # the target itself not listed
        f, _ = self.r1(fig(1, 0), graphs={"r001": g})
        self.assertEqual(cells(f), [])

    def test_known_limit_guard_and_cancellers_left_out_of_the_closure(self):
        """Known limit (design 1, by choice): a doubted node named only in a multisig's `guard` or a timelock's
        `cancellers` is not followed. These toys print the route as a fact in Table A. A canceller only stops a
        route (vetoes are not counted, N2); a guard is a doubted route only if the scanner can emit a resolved
        multisig with an analysed guard that is itself a doubted field kind (Q3 keeps guard-not-analysed)."""
        for node in ({"id": "m", "kind": "multisig", "status": "resolved", "members": ["k0"], "guard": "q"},
                     {"id": "m", "kind": "timelock", "status": "resolved", "proposers": ["k0"], "cancellers": ["q"]}):
            with self.subTest(node["kind"]):
                g = graph(self.t(), [node, doubted_node("q")], via="m")
                f, _ = self.r1(fig(1, 0, edges=("e0", "e1")), graphs={"r001": g})
                self.assertEqual(cells(f), [("1 key", A0)])

    # ---------------------------------------------------------------- delay direction
    def test_floor_delay_never_a_ceiling_and_never_no_delay(self):
        for d in (0, 1, 86399, 86400, 10 ** 9):
            with self.subTest(d):
                f, md = self.r1(fig(1, d, flags=[r2.FLOOR_FLAG]))
                self.assertEqual((cells(f), f["no_delay"]), ([("1 key", A3)], 0))
                self.assertNotIn("no more than", md.lower())

    def test_floor_tie_prefers_neither_side_into_a_ceiling(self):
        """Two powers, same keys and delay, one a floor: the row may sit in either column, but a floor with the
        smaller delay is never shown as the ceiling column of the larger."""
        doc = result(self.rows[0], fig(1, 0, flags=[r2.FLOOR_FLAG]))
        doc["powers"]["mint"] = fig(1, 3600)
        d, _ = self.floor(dict({"r001": doc}, **{r["row_id"]: power() for r in self.rows[1:]}))
        self.assertEqual(cells(d["floor"]), [("1 key", A3)])
        self.assertEqual(d["floor"]["no_delay"], 0)

    def test_candidate_and_alternatives_never_shorten(self):
        p = fig(1, 86400, alternatives=[{"keys": 1, "delay_seconds": 0}])
        p["also_unresolved"] = ["unknown-interface"]
        f, _ = self.r1(p)
        self.assertEqual((cells(f), f["no_delay"]), ([("1 key", A2)], 0))
        q = power("not-resolved", reasons=["unknown-interface"])
        q["candidate"] = {"keys": 1, "delay_seconds": 0, "marks": []}
        doc = result(self.rows[0], fig(2, 86400))
        doc["powers"]["mint"] = q
        d, _ = self.floor(dict({"r001": doc}, **{r["row_id"]: power() for r in self.rows[1:]}))
        self.assertEqual((cells(d["floor"]), d["floor"]["no_delay"]), ([("2 keys", A2)], 0))

    # ---------------------------------------------------------------- exposure direction
    def test_probably_visible_never_counts(self):
        for keys, v, pv in ((1, 0, 1), (2, 1, 1), (3, 0, 3), (3, 2, 1)):
            with self.subTest(keys=keys, v=v, pv=pv):
                f, md = self.r1(fig(keys, 0, v=v, pv=pv))
                self.assertEqual((f["exposed_all_read"], f["table_a_all_read"]), (0, 1))      # F2b: X of Y
                self.assertIn("On at least 0 of the 1 routes in Table A whose reads all succeeded, every key is "
                              "exposed", md)

    def test_exposed_only_on_the_chosen_figure(self):
        """Another power's figure (more keys, all seen) does not make the chosen route exposed."""
        doc = result(self.rows[0], fig(1, 0, v=0))
        doc["powers"]["mint"] = fig(2, 0, v=2)
        d, _ = self.floor(dict({"r001": doc}, **{r["row_id"]: power() for r in self.rows[1:]}))
        self.assertEqual((cells(d["floor"]), d["floor"]["exposed_all_read"]), ([("1 key", A0)], 0))

    # ---------------------------------------------------------------- keyless
    def test_keyless_never_a_key_or_no_admin(self):
        kl = {"0x1": {"keyless": [{"read": "owner()", "address": "0x000000000000000000000000000000000000dead"}]}}
        f, md = self.r1(power(), annotations={"r001": kl})
        self.assertEqual((cells(f), f["lines"][E_NONE], f["keyless"]), ([], 7, 1))
        self.assertIn("Of these 7 contracts, 1 name a burn or zero address as a holder.", md)
        f, md = self.r1(power(reasons=["unknown-interface"]), annotations={"r001": kl})
        self.assertEqual((f["lines"][E_Q], f["keyless"]), (1, 1))
        for w in ("no admin", "no one can", "renounced"):
            self.assertNotIn(w, md.lower())

    def test_keyless_on_a_D_only_or_unchecked_row_not_counted(self):
        kl = {"0x1": {"keyless": [{"read": "owner()", "address": "0x" + "0" * 40}]}}
        self.assertEqual(self.r1(power("token-vote"), annotations={"r001": kl})[0]["keyless"], 0)
        self.assertEqual(self.r1(dict(fig(1, 0), status="bogus"), annotations={"r001": kl})[0]["keyless"], 0)

    def test_keyless_key_id_is_no_route(self):
        """Coordinator ruling (fix round 1): a figure with a keyless key id is no route: line E, in the keyless
        count. Any case, the second burn address, and the precompile range; 0x10000 is a key."""
        for a, keyless in (("0x000000000000000000000000000000000000DEAD", True),
                           ("0xdead000000000000000042069420694206942069", True),
                           ("0x" + "0" * 40, True), ("0x" + "0" * 35 + "0ffff", True),
                           ("0x" + "0" * 35 + "10000", False)):
            with self.subTest(a):
                k = "eip155:1:" + a
                g = graph(self.t(), [{"id": k, "kind": "eoa", "status": "resolved"}],
                          extra_edges=[{"id": "e9", "from": k, "to": self.t()}])
                f, md = self.r1(fig(2, 0, ids=["k0", k], edges=("e0", "e9")), graphs={"r001": g})
                if keyless:
                    self.assertEqual((cells(f), f["lines"][E_Q], f["keyless"]), ([], 1, 1))
                    self.assertIn("Of these 7 contracts, 1 name a burn or zero address as a holder.", md)
                else:
                    self.assertEqual((cells(f), f["keyless"]), ([("2 keys", A0)], 0))

    def test_keyless_figure_never_hides_a_cheaper_reading_of_another_power(self):
        """The burnt figure is dropped, another power's sound figure still stands (more keys, never fewer)."""
        dead = "eip155:1:0x000000000000000000000000000000000000dead"
        g = graph(self.t(), [{"id": dead, "kind": "eoa", "status": "resolved"}, {"id": "k1", "kind": "eoa",
                                                                                "status": "resolved"}],
                  extra_edges=[{"id": "e9", "from": dead, "to": self.t()}, {"id": "e3", "from": "k1", "to": self.t()}])
        doc = result(self.rows[0], fig(1, 0, ids=[dead], edges=("e9",)))
        doc["powers"]["mint"] = fig(2, 0, ids=["k0", "k1"], edges=("e0", "e3"))
        d, _ = self.floor(dict({"r001": doc}, **{r["row_id"]: power() for r in self.rows[1:]}), graphs={"r001": g})
        self.assertEqual((cells(d["floor"]), d["floor"]["keyless"]), ([("2 keys", A0)], 0))

    # ---------------------------------------------------------------- build review fixes
    def test_auditor_figure_is_no_found_route(self):
        f, _ = self.r1(fig(1, 0, flags=[r2.AUDITOR]))
        self.assertEqual((cells(f), f["lines"][E_Q]), ([], 1))
        f, _ = self.r1(dict(fig(1, 0, flags=[r2.AUDITOR]), status="token-vote"))
        self.assertEqual((f["token_vote"], f["lines"][D_ONLY]), (0, 0))
        doc = result(self.rows[0], fig(1, 0, flags=[r2.AUDITOR]))   # another power's sound figure stands
        doc["powers"]["mint"] = fig(3, 7)
        d, _ = self.floor(dict({"r001": doc}, **{r["row_id"]: power() for r in self.rows[1:]}))
        self.assertEqual(cells(d["floor"]), [("3 or more keys", A1)])

    # ---------------------------------------------------------------- D6: a `marked` entry counts only on a route
    DEAD = "eip155:1:0x000000000000000000000000000000000000dead"

    def d6(self, powers, **kw):
        doc = result(self.rows[0])
        doc["powers"].update(powers)
        d, _ = self.floor(dict({"r001": doc}, **{r["row_id"]: power() for r in self.rows[1:]}), **kw)
        self.assertEqual(total(d), len(self.rows))
        return d["floor"]

    def dead_graph(self, *ids):
        nodes = [{"id": i, "kind": "eoa", "status": "resolved"} for i in ids]
        return graph(self.t(), nodes, extra_edges=[{"id": "e%d" % (9 + n), "from": i, "to": self.t()}
                                                   for n, i in enumerate(ids)])

    def test_d6_marked_entry_on_a_power_that_is_not_a_figure(self):
        """A not-resolved power (no key_ids, or key_ids not a list) with a marked entry: counted on the vote line,
        and the row stays on line E (B5), never D only and never Table A."""
        for ids in (None, "k0", []):
            with self.subTest(key_ids=ids):
                p = power("not-resolved", reasons=["unknown-interface"], marked=[entry(["tv"])])
                p["key_ids"] = ids
                f = self.d6({"upgrade": p})
                self.assertEqual((f["token_vote"], f["lines"][D_ONLY], f["lines"][E_Q], cells(f)), (1, 0, 1, []))

    def test_d6_one_keyless_and_one_real_key_id(self):
        f = self.d6({"upgrade": fig(2, 0, ids=["k0", self.DEAD], edges=("e0", "e9"), marked=[entry(["hb"])])},
                    graphs={"r001": self.dead_graph(self.DEAD)})
        self.assertEqual((f["hash_based"], cells(f), f["lines"][E_Q], f["keyless"]), (0, [], 1, 1))

    def test_d6_keyless_id_in_upper_case(self):
        up = "eip155:1:0x000000000000000000000000000000000000DEAD"
        f = self.d6({"upgrade": fig(1, 0, ids=[up], edges=("e9",), marked=[entry(["tv"])])},
                    graphs={"r001": self.dead_graph(up)})
        self.assertEqual((f["token_vote"], cells(f), f["keyless"]), (0, [], 1))

    def test_d6_clean_figure_counts_beside_an_auditor_figure(self):
        f = self.d6({"upgrade": fig(1, 0, marked=[entry(["tv"])]),
                     "mint": fig(1, 0, flags=[r2.AUDITOR], marked=[entry(["hb"])])})
        self.assertEqual((f["token_vote"], f["hash_based"], cells(f)), (1, 0, [("1 key", A0)]))
        f = self.d6({"upgrade": fig(1, 0, marked=[entry(["hb"])]),
                     "mint": fig(2, 0, ids=["k0", self.DEAD], edges=("e0", "e9"), marked=[entry(["tv"])])},
                    graphs={"r001": self.dead_graph(self.DEAD)})
        self.assertEqual((f["token_vote"], f["hash_based"], cells(f)), (0, 1, [("1 key", A0)]))

    def test_d6_doubted_graph_clean_figure_marked_not_counted(self):
        g = graph(self.t(), [doubted_node("q")])           # doubted, but not on the figure's route
        f = self.d6({"upgrade": fig(1, 0, marked=[entry(["tv"])])}, graphs={"r001": g})
        self.assertEqual((f["token_vote"], cells(f)), (0, [("1 key", A0)]))

    def test_d6_marked_entry_own_auditor_flag_or_keyless_id(self):
        """Round-1 finding, fixed in round 2: a `marked` entry whose own flags carry the auditor, or whose own
        key_ids hold a keyless address (any case, with or without a real key beside it), is no found route: not
        counted for line D, and the row is not D only."""
        up = "eip155:1:0x000000000000000000000000000000000000DEAD"
        bad = (dict(entry(["tv"]), flags=[r2.AUDITOR]), dict(entry(["tv"]), key_ids=[self.DEAD]),
               dict(entry(["tv"]), key_ids=[up]), dict(entry(["tv"], keys=2), key_ids=["k0", self.DEAD]))
        for e in bad:
            with self.subTest(e=e):
                f = self.d6({"upgrade": power(marked=[e])})
                self.assertEqual((f["token_vote"], f["lines"][D_ONLY], f["lines"][E_NONE]), (0, 0, 7))
                f = self.d6({"upgrade": fig(1, 0, marked=[e])})          # on a sound figure too
                self.assertEqual((f["token_vote"], cells(f)), (0, [("1 key", A0)]))

    def test_d6_clean_entry_beside_a_bad_entry_counts(self):
        """One power, two entries: the bad one drops alone, the clean one still counts, in either order."""
        bad, good = dict(entry(["hb"]), flags=[r2.AUDITOR]), entry(["tv"])
        for marked in ([bad, good], [good, bad]):
            with self.subTest(order=[e["marks"][0] for e in marked]):
                f = self.d6({"upgrade": power(marked=marked)})
                self.assertEqual((f["token_vote"], f["hash_based"], f["lines"][D_ONLY]), (1, 0, 1))
        bad = dict(entry(["tv"], keys=2), key_ids=["k0", self.DEAD])
        f = self.d6({"upgrade": power(marked=[bad, entry(["hb"])])})
        self.assertEqual((f["token_vote"], f["hash_based"]), (0, 1))

    def test_d6_entry_with_a_real_key_named_like_a_burn_address_counts(self):
        """Only the listed addresses are keyless: 0x…10000 and a non-address id are keys."""
        for k in ("eip155:1:0x" + "0" * 35 + "10000", "dead"):
            with self.subTest(k):
                f = self.d6({"upgrade": power(marked=[dict(entry(["tv"]), key_ids=[k])])})
                self.assertEqual(f["token_vote"], 1)

    def test_d6_vote_figure_with_a_keyless_id_is_no_route(self):
        """Round 3: a token-vote or hash-based figure with a keyless key id (alone, beside a real key, any case)
        is no found route: not on the vote line, not D only; line E and the keyless count."""
        up = "eip155:1:0x000000000000000000000000000000000000DEAD"
        for status, line in (("token-vote", "token_vote"), ("hash-based", "hash_based")):
            for ids in ([self.DEAD], ["k0", self.DEAD], [up]):
                with self.subTest(status=status, ids=ids):
                    p = fig(len(ids), 0, ids=ids, edges=("e0", "e9", "e10")[:len(ids)], status=status)
                    f = self.d6({"upgrade": p}, graphs={"r001": self.dead_graph(*[i for i in ids if i != "k0"])})
                    self.assertEqual((f[line], f["lines"][D_ONLY], f["lines"][E_Q], f["keyless"], cells(f)),
                                     (0, 0, 1, 1, []))

    def test_d6_keyless_vote_figure_beside_a_clean_key_figure(self):
        """Table A keeps the clean key figure; the keyless count covers line E only, so this row adds nothing."""
        f = self.d6({"upgrade": fig(1, 0, ids=[self.DEAD], edges=("e9",), status="token-vote"),
                     "mint": fig(2, 3600)}, graphs={"r001": self.dead_graph(self.DEAD)})
        self.assertEqual((cells(f), f["token_vote"], f["keyless"]), ([("2 keys", A1)], 0, 0))

    def test_d6_keyless_key_figure_still_line_E(self):
        f = self.d6({"upgrade": fig(1, 0, ids=[self.DEAD], edges=("e9",))},
                    graphs={"r001": self.dead_graph(self.DEAD)})
        self.assertEqual((cells(f), f["lines"][E_Q], f["keyless"]), ([], 1, 1))

    def test_d6_keyless_looking_ids_on_a_power_that_is_no_figure_set_no_flag(self):
        """A none-found or not-resolved power carries no route; key_ids there (not a field it states) do not
        set the keyless count, which comes from annotations and figures only."""
        for status, line in (("none-found", E_NONE), ("not-resolved", E_Q)):
            with self.subTest(status):
                p = power(status, reasons=["unknown-interface"] if status == "not-resolved" else [])
                p["key_ids"] = [self.DEAD]
                f = self.d6({"upgrade": p})
                self.assertEqual((f["keyless"], f["lines"][line] >= 1), (0, True))

    def test_D_only_needs_every_other_power_closed(self):
        """B5: a vote route beside a not-resolved power is line E (a route of keys may exist), never D only."""
        doc = result(self.rows[0], power("token-vote"))
        doc["powers"]["mint"] = power("not-resolved", reasons=["unknown-interface"])
        d, _ = self.floor(dict({"r001": doc}, **{r["row_id"]: power() for r in self.rows[1:]}))
        self.assertEqual((d["floor"]["lines"][D_ONLY], d["floor"]["lines"][E_Q], d["floor"]["token_vote"]), (0, 1, 1))
        f, _ = self.r1(power("token-vote", also=["unknown-interface"]))
        self.assertEqual((f["lines"][D_ONLY], f["lines"][E_Q]), (0, 1))
        f, _ = self.r1(power("token-vote"))
        self.assertEqual(f["lines"][D_ONLY], 1)

    def test_old_tables_print_the_shorter_of_candidate_and_figure(self):
        """Ruling: the three old tables take the shorter of a candidate's delay and the stated routes'; with a
        candidate and no stated route the missing delay counts as none. Table A never uses the candidate."""
        def run(powers):
            doc = result(self.rows[0])
            doc["powers"].update(powers)
            d, _ = self.floor(dict({"r001": doc}, **{r["row_id"]: power() for r in self.rows[1:]}))
            return {x["bucket"]: x["rows"] for x in d["dimensions"]["delay"] if x["rows"]}, cells(d["floor"])
        cand = power("not-resolved", reasons=["unknown-interface"])
        cand["candidate"] = {"keys": 1, "delay_seconds": 0, "marks": []}
        delay, a = run({"upgrade": fig(2, 3 * 86400), "mint": cand})
        self.assertEqual((delay.get("none with a note"), a), (1, [("2 keys", A2)]))
        late = dict(cand, candidate={"keys": 1, "delay_seconds": 3 * 86400, "marks": []})
        delay, a = run({"upgrade": late})                  # candidate only: the missing route counts as none
        self.assertEqual((delay.get("none with a note"), a), (1, []))
        delay, _ = run({"upgrade": fig(1, 3600), "mint": late})
        self.assertEqual(delay.get("under 1 day with a note"), 1)

    # ---------------------------------------------------------------- missing or mismatched graph -> E
    def test_graph_tie_broken_any_way_is_E(self):
        cases = {"no graph_sha256": dict(evidence_over={"r001": {"graph_sha256": None}}),
                 "block as text": dict(evidence_over={"r001": {"block": str(BLOCK)}}),
                 "block as float": dict(evidence_over={"r001": {"block": float(BLOCK)}}),
                 "sha of other bytes": dict(evidence_over={"r001": {"graph_sha256": "a" * 64}}),
                 "graph not an object": dict(graphs={"r001": [1]}),
                 "nodes not a list": dict(graphs={"r001": {"nodes": {}, "edges": []}}),
                 "a node without id": dict(graphs={"r001": {"nodes": [{"kind": "eoa"}], "edges": []}})}
        for name, kw in cases.items():
            with self.subTest(name):
                f, _ = self.r1(fig(1, 0), **kw)
                self.assertEqual((cells(f), f["lines"][E_Q]), ([], 1))
        # the evidence file missing entirely
        run = self.mkrun("run", {"r001": result(self.rows[0], fig(1, 0))})
        os.remove(os.path.join(run, "evidence", "r001.json"))
        self.assertIsNone(r2._row_graph(run, self.rows[0], BLOCK, "run-a"))

    def test_upper_case_sha_still_ties(self):
        """The hash compares as lower-case hex (hashlib's form); an upper-case one is not the same text: E."""
        import hashlib
        g = graph(self.t())
        sha = hashlib.sha256(json.dumps(g).encode()).hexdigest().upper()
        f, _ = self.r1(fig(1, 0), evidence_over={"r001": {"graph_sha256": sha}})
        self.assertEqual(cells(f), [])

    # ---------------------------------------------------------------- sums and wording
    def test_every_category_sums_to_the_rows_in_mixed_runs(self):
        g = graph(self.t(), [doubted_node("q")], via="q")
        mixes = [
            ({"r001": fig(1, 0), "r002": power("token-vote"), "r003": power(reasons=["read-failed"]),
              "r004": fig(2, 5, flags=[r2.FLOOR_FLAG]), "r005": power("hash-based"),
              "r006": dict(fig(1, 0), status="bogus")}, {"states": {"r007": "failed"}}),
            ({"r001": fig(1, 0, edges=("e0", "e1")), "r002": power(marked=[entry(["tv"])]),
              "r003": fig(3, 0, also=["read-failed"])}, {"graphs": {"r001": g}, "states": {"r004": "not-reached"}}),
        ]
        for docs, kw in mixes:
            with self.subTest(sorted(docs)):
                rows = {k: (result(self.row(k), v)) for k, v in docs.items()}
                d, md = self.floor(rows, **kw)
                self.assertEqual(total(d), len(self.rows))
                for v in d["dimensions"].values():
                    self.assertEqual(sum(x["rows"] for x in v) + d["not_read"], len(self.rows))

    def test_rendered_text_names_no_host_operator_or_banned_word(self):
        reason = "canary refused: %s answered %s" % (HOSTS[0], OPS[0])
        rec = self.rec
        with open(rec, "a") as f:
            f.write(json.dumps({"stop": reason}) + "\n")
        docs = {"r001": fig(1, 0, v=0), "r002": power("token-vote"), "r003": power(),
                "r004": fig(2, 0, flags=[r2.FLOOR_FLAG])}
        rows = {k: result(self.row(k), v) for k, v in docs.items()}
        d, md = self.floor(rows, stopped=reason, limited_hosts=[HOSTS[3]], dropped_hosts={HOSTS[2]: OPS[1]},
                           http_requests={HOSTS[0]: 3, HOSTS[1]: 1},
                           host_operators={HOSTS[0]: OPS[0], HOSTS[1]: OPS[1]},
                           states={"r005": "not-reached", "r006": "not-reached", "r007": "not-reached"})
        self.assertEqual(d["stop_reason"], reason)
        low = md.lower()
        for w in HOSTS + OPS + BANNED:
            self.assertNotIn(w, low)
        self.assertIn("canary refused", low)


class Readings(Floor):
    """agree: a row counts only when both readings agree; exposure-only differences take the more exposed."""

    def setUp(self):
        super().setUp()
        self.rows = self.rows[:3]
        self.rows_path = self.path("rows3.json", json.dumps(self.rows))
        self.rec_b = self.path("b.jsonl", '{"made": "b"}\n')          # B2: the same recording twice is refused
        self.good = {"r001": result(self.rows[0], fig(1, 0, v=0)), "r002": result(self.rows[1], fig(2, 86400, v=0)),
                     "r003": result(self.rows[2], power())}

    def agree(self, a=None, b=None, ka=None, kb=None, rec_b=None):
        ka, kb = dict(ka or {}), dict(kb or {})
        kb.setdefault("run_id", "run-b")
        kb.setdefault("http_requests", {"b.two.example": 4})
        kb.setdefault("host_operators", {"b.two.example": "two.example"})
        ra, rb = self.mkrun("A", a or self.good, **ka), self.mkrun("B", b or self.good, **kb)
        out = os.path.join(self.d, "agree")
        for x in (".json", ".md"):
            if os.path.exists(out + x):
                os.remove(out + x)
        code, err = self.main("agree", ra, rb, self.rows_path, "--recording", self.rec, "--recording",
                              rec_b or self.rec_b, "--out", out)
        if code:
            self.assertFalse(os.path.exists(out + ".json") or os.path.exists(out + ".md"), "written on refusal")
            return code, err, None, None
        with open(out + ".json") as f, open(out + ".md") as g:
            return code, err, json.load(f), g.read()

    def b_with(self, rid, fn, power_name="upgrade"):
        b = copy.deepcopy(self.good)
        fn(b[rid]["powers"][power_name])
        return b

    # ---------------------------------------------------------------- differences that are not exposure
    def test_any_non_exposure_difference_is_differed(self):
        changes = {
            "delay": lambda p: p.update(delay_seconds=1),
            "floor flag": lambda p: p.update(flags=[r2.FLOOR_FLAG]),
            "status": lambda p: p.update(status="at-most"),
            "reason": lambda p: p.update(reasons=["search-cap"]),
            "also_unresolved": lambda p: p.update(also_unresolved=["unknown-interface"]),
            "route edge": lambda p: p.update(route_edges=["e0", "e0"]),
            "vetoable_by": lambda p: p.update(vetoable_by=["k9"]),
            "display": lambda p: p.update(display="x"),
            "bounds": lambda p: p.update(bounds=[1]),
            "alternative": lambda p: p.update(alternatives=[{"keys": 2, "delay_seconds": 0}]),
            "key id": lambda p: p.update(key_ids=["k9"]),
            "int as float": lambda p: p.update(delay_seconds=0.0),
            "extra field": lambda p: p.update(extra=None),
        }
        for name, fn in changes.items():
            with self.subTest(name):
                code, err, doc, md = self.agree(b=self.b_with("r001", fn))
                self.assertEqual(code, 0, err)
                self.assertEqual(doc["readings"]["differed"], ["r001"])
                self.assertEqual(doc["floor"]["lines"][r2.UNCHECKED], 1)
                self.assertEqual(sum(sum(v.values()) for v in doc["floor"]["table_a"].values()), 1)

    def test_top_level_difference_is_differed(self):
        b = copy.deepcopy(self.good)
        b["r001"]["headline_limited"] = "freeze"
        self.assertEqual(self.agree(b=b)[2]["readings"]["differed"], ["r001"])
        b = copy.deepcopy(self.good)
        b["r001"]["powers"]["pause"]["status"] = "count"
        self.assertEqual(self.agree(b=b)[2]["readings"]["differed"], ["r001"])

    def test_exposure_difference_takes_the_more_exposed_both_ways(self):
        a = self.b_with("r002", lambda p: p.update(visible=0, probably_visible=2, not_seen=0))
        b = self.b_with("r002", lambda p: p.update(visible=1, probably_visible=0, not_seen=1))
        for x, y in ((a, b), (b, a)):
            code, err, doc, _ = self.agree(x, y)
            self.assertEqual((code, doc["readings"]["differed"]), (0, []), err)
        # F2-c (H3): all seen in one reading only: line B does not count it, in either order; it is in the further
        # count instead
        a = self.b_with("r001", lambda p: p.update(visible=0, not_seen=1))
        b = self.b_with("r001", lambda p: p.update(visible=1, not_seen=0))
        for x, y in ((a, b), (b, a)):
            f = self.agree(x, y)[2]["floor"]
            self.assertEqual((f["exposed_all_read"], f["exposed_one_reading"]), (0, 1))
        # old tables too (F2-c, M7, review finding 2): the row is "with a note", not "a route with every key exposed"
        d = self.agree(a, b)[2]
        got = {x["bucket"]: x["rows"] for x in d["dimensions"]["exposed"]}
        self.assertEqual((got["a route with every key exposed"], got["with a note"]), (0, 1))

    def test_exposure_counts_with_a_different_sum_is_not_counted(self):
        b = self.b_with("r001", lambda p: p.update(visible=1, not_seen=1))       # keys 1, sum 2
        d = self.agree(b=b)[2]
        self.assertEqual(sum(d["floor"]["table_a"]["1 key"].values()), 0)        # r001 out of A; r002 stays
        self.assertEqual(d["floor"]["lines"][r2.UNCHECKED], 1)

    def test_exposure_difference_beside_another_difference_is_differed(self):
        b = self.b_with("r001", lambda p: p.update(visible=1, not_seen=0, delay_seconds=5))
        self.assertEqual(self.agree(b=b)[2]["readings"]["differed"], ["r001"])

    def test_marked_entry_exposure_merges_too(self):
        a = self.b_with("r001", lambda p: p.update(marked=[entry(["tv"])]))
        b = self.b_with("r001", lambda p: p.update(marked=[dict(entry(["tv"]), visible=1, not_seen=0)]))
        code, err, doc, _ = self.agree(a, b)
        self.assertEqual((code, doc["readings"]["differed"]), (0, []), err)

    def test_doubt_in_one_graph_only_is_differed_either_side(self):
        g = graph(self.rows[0]["target"], [doubted_node("q")])
        g["nodes"][0]["admins"] = ["q"]
        for side in ("ka", "kb"):
            with self.subTest(side):
                d = self.agree(**{side: {"graphs": {"r001": g}}})[2]
                self.assertEqual(d["readings"]["differed"], ["r001"])

    def test_graph_missing_in_one_run_only_is_differed_not_A(self):
        d = self.agree(kb={"graphs": {"r001": None}})[2]
        self.assertEqual((d["readings"]["differed"], cells(d["floor"])), (["r001"], [("2 keys", A2)]))

    # ---------------------------------------------------------------- refusals
    def assertRefused(self, why, **kw):
        """Refused with `why` in the message, nothing written (agree() checks that)."""
        code, err, _, _ = self.agree(**kw)
        self.assertEqual(code, 2, err)
        self.assertIn(why, err)

    def test_refusals_from_either_side(self):
        cases = [({"block_hash": "0xdef"}, "one block"), ({"block_hash": None}, "one block"),
                 ({"chain": "eip155:56"}, "one block"), ({"logs": "blockscout"}, "log source"),
                 ({"logs": None}, "log source"), ({"endpoints_sha256": "f" * 64}, "endpoint lists"),
                 ({"endpoints_sha256": ""}, "endpoints_sha256"), ({"rules": "control-0"}, "control-1"),
                 ({"http_requests": {"b.two.example": "4"}}, "http_requests"),
                 ({"host_operators": {"b.two.example": ""}}, "host_operators"),
                 ({"http_requests": {"b.two.example": 1, "c.one.example": 1},
                   "host_operators": {"b.two.example": "two.example", "c.one.example": "one.example"}}, "both runs"),
                 ({"states": {r["row_id"]: "not-reached" for r in self.rows}, "error": "refused: canary"},
                  "refused at start")]
        for over, why in cases:
            for side in ("ka", "kb"):
                with self.subTest(over=over, side=side):
                    over2 = dict(over)
                    if side == "ka" and "http_requests" in over2:
                        over2 = {"http_requests": {"a.one.example": 1, "b.two.example": 1},
                                 "host_operators": {"a.one.example": "one.example", "b.two.example": "two.example"}} \
                            if why == "both runs" else {k: ({"a.one.example": v} if k == "http_requests" else v)
                                                        for k, v in over2.items()}
                    if side == "ka" and "host_operators" in over2 and why == "host_operators":
                        over2 = {"host_operators": {"a.one.example": ""}}
                    self.assertRefused(why, **{side: over2})

    def test_block_differs_refused(self):
        self.assertRefused("one block", kb={"block": BLOCK + 1})

    def test_fixed_one_host_mapped_to_two_operators_refused(self):
        """Round-1 finding (N4 i): one host in both runs, whatever each map says; two hosts of one operator; a map
        that names another operator than the host's own name."""
        self.assertRefused("both runs", ka={"http_requests": {"h.example": 3}, "host_operators": {"h.example": "one"}},
                           kb={"http_requests": {"h.example": 3}, "host_operators": {"h.example": "two"}})
        self.assertRefused("both runs", kb={"http_requests": {"z.one.example": 1},
                                            "host_operators": {"z.one.example": "one.example"}})
        self.assertRefused("both runs", kb={"http_requests": {"A.ONE.EXAMPLE.": 1},
                                            "host_operators": {"A.ONE.EXAMPLE.": "one.example"}})
        self.assertRefused("other than its name", ka={"host_operators": {"a.one.example": "two.example"}})

    def test_fixed_required_fields_missing_refused(self):
        """Round-1 finding (design 8b): a required field missing in both runs is refused, not equal; chain must be
        eip155:1."""
        for k in ("chain", "block_hash", "rows"):
            with self.subTest(k):
                self.assertRefused("one block", ka={k: None}, kb={k: None})
        self.assertRefused("one block", ka={"chain": "eip155:56"}, kb={"chain": "eip155:56"})

    def test_build_review_refusals(self):
        """B2: a replay (or a run that does not say it is not one), a run with no request, the same recording."""
        self.assertRefused("replay", kb={"replay": True})
        self.assertRefused("replay", ka={"replay": None})
        self.assertRefused("no request", kb={"http_requests": {"b.two.example": 0}})
        self.assertRefused("no request", ka={"http_requests": {}})
        self.assertRefused("same recording", rec_b=self.rec)

    def test_b2_one_file_given_twice_refused_equal_bytes_accepted(self):
        """B2 as ruled after the first scanner end-to-end: one FILE twice is refused (same path, a relative path,
        a hard link, a symlink); another file with the same bytes is the honest case and is accepted."""
        hard, soft = os.path.join(self.d, "hard.jsonl"), os.path.join(self.d, "soft.jsonl")
        os.link(self.rec, hard)
        os.symlink(self.rec, soft)
        for name, rec in (("relative", os.path.relpath(self.rec)), ("hard link", hard), ("symlink", soft)):
            with self.subTest(name):
                self.assertRefused("same recording", rec_b=rec)
        with open(self.rec) as f:
            same = self.path("b2.jsonl", f.read())
        code, err, doc, _ = self.agree(rec_b=same)
        self.assertEqual((code, doc["readings"]["differed"]), (0, []), err)

    def test_b2_recording_missing_or_a_folder_refused_not_traceback(self):
        for name, rec in (("missing", os.path.join(self.d, "nope.jsonl")), ("folder", self.d)):
            with self.subTest(name):
                code, err, _, _ = self.agree(rec_b=rec)
                self.assertEqual(code, 2, err)
                self.assertIn("cannot read an input", err)
                self.assertNotIn("Traceback", err)

    def test_b2_one_run_folder_twice_refused(self):
        """The same run folder given twice, each with its own copy of the recording: its hosts are in both runs."""
        ra = self.mkrun("A", self.good)
        with open(self.rec) as f:
            other = self.path("b2.jsonl", f.read())
        code, err = self.main("agree", ra, ra, self.rows_path, "--recording", self.rec, "--recording", other,
                              "--out", os.path.join(self.d, "agree"))
        self.assertEqual(code, 2, err)
        self.assertIn("both runs", err)

    def test_fixed_a_copied_run_with_its_hosts_renamed_is_refused(self):
        """Former finding: a copy of run A (same run_id, same results) whose summary names other hosts. Refused on
        the run id, with a message that tells an honest operator what to do."""
        self.assertRefused("same run id", kb={"run_id": "run-a"})
        self.assertRefused("differently named output folders", kb={"run_id": "run-a"})

    def test_run_id_missing_none_or_empty_in_both_runs_refused_before_the_check(self):
        for v in ("absent", None, ""):
            with self.subTest(v):
                over = {} if v == "absent" else {"run_id": v}
                ra, rb = self.mkrun("A", self.good, **over), self.mkrun("B", self.good, **over)
                if v == "absent":
                    for r in (ra, rb):
                        p = os.path.join(r, "summary.json")
                        with open(p) as f:
                            sm = json.load(f)
                        sm.pop("run_id")
                        with open(p, "w") as f:
                            json.dump(sm, f)
                code, err = self.main("agree", ra, rb, self.rows_path, "--recording", self.rec, "--recording",
                                      self.rec_b, "--out", os.path.join(self.d, "agree"))
                self.assertEqual(code, 2, err)
                self.assertIn("with a run id", err)

    def test_two_honest_runs_in_folders_a_and_b_agree(self):
        ra = self.mkrun("a", self.good, run_id="a")
        rb = self.mkrun("b", self.good, run_id="b", http_requests={"b.two.example": 4},
                        host_operators={"b.two.example": "two.example"})
        with open(self.rec) as f:
            rec_b = self.path("b2.jsonl", f.read())              # equal bytes: the honest case
        out = os.path.join(self.d, "agree")
        code, err = self.main("agree", ra, rb, self.rows_path, "--recording", self.rec, "--recording", rec_b,
                              "--out", out)
        self.assertEqual(code, 0, err)
        with open(out + ".json") as f:
            self.assertEqual(json.load(f)["readings"]["differed"], [])

    def test_documented_limit_not_detected_full_forgery_with_run_id_and_results_renamed_passes(self):
        """NOT a wish: the method note's stated limit. A copy of run A with the hosts, the run id and every
        result's and evidence file's scan_run renamed is not detectable by agree, and passes."""
        ra = self.mkrun("A", self.good)
        c = os.path.join(self.d, "forged")
        shutil.rmtree(c, ignore_errors=True)
        shutil.copytree(ra, c)
        for sub in ("results", "evidence"):
            for name in os.listdir(os.path.join(c, sub)):
                p = os.path.join(c, sub, name)
                with open(p) as f:
                    doc = json.load(f)
                doc["scan_run"] = "forged"
                with open(p, "w") as f:
                    json.dump(doc, f)
        p = os.path.join(c, "summary.json")
        with open(p) as f:
            sm = json.load(f)
        sm.update(run_id="forged", http_requests={"b.two.example": 4}, host_operators={"b.two.example": "two.example"})
        with open(p, "w") as f:
            json.dump(sm, f)
        with open(self.rec) as f:
            rec_b = self.path("forged.jsonl", f.read())
        code, err = self.main("agree", ra, c, self.rows_path, "--recording", self.rec, "--recording", rec_b,
                              "--out", os.path.join(self.d, "agree"))
        self.assertEqual(code, 0, err)

    def test_rows_list_differs_refused(self):
        self.assertRefused("same rows", kb={"rows": [{"row_id": "r001", "state": "scanned"}]})


if __name__ == "__main__":
    unittest.main()
