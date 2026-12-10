# SPDX-License-Identifier: Apache-2.0
"""Pattern pack F (pattern 38, our gate) and `gate_list` (package S06f). Made-up addresses; a fake chain, no network.
Cases 12 and 13 reuse the made-up graphs of spec/control/cases/, with the gate first found as a plain contract."""
import copy
import importlib.util
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import discover  # noqa: E402
import graph  # noqa: E402
import powertest  # noqa: E402
import routes  # noqa: E402
from classify import sel  # noqa: E402

_spec = importlib.util.spec_from_file_location("pack_f", os.path.join(ROOT, "exposure-scanner", "patterns", "pack_f.py"))
pack_f = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pack_f)
PATTERNS = pack_f.PATTERNS

FIXTURE = os.path.join(ROOT, "tests", "fixtures", "gates-fixture.json")
REAL = graph.load_spec()
SPEC = dict(REAL, gates=pack_f.gate_list(REAL, FIXTURE))
BLOCK, BLOCK_HASH = 1000, "0x" + "ab" * 32
P = "eip155:1:"
GATE = "0x0000000000000000000000000000000000000001"
LOGIC = "000000000000000000000000000000000000ff01"
OTHER_LOGIC = "000000000000000000000000000000000000ff02"
LOGIC_CODE = "0x6080604052" + "fe" * 20          # the reviewed logic's code; its hash is the fixture's logic_code_hash


def clone(logic_hex):
    """EIP-1167 runtime code (45 bytes) delegating to `logic_hex`."""
    return "0x363d3d373d3d3d363d73" + logic_hex + "5af43d82803e903d91602b57fd5bf3"


def w(x):
    return "0x%064x" % x


class FakeChain:
    def __init__(self, code, answers):
        self.code, self.answers = code, answers

    def send(self, items):
        out = []
        for method, params in items:
            assert params[-1] == hex(BLOCK), "every read is pinned to the block"
            if method == "eth_call":
                out.append(self.answers.get((params[0]["to"], params[0]["data"])))
            elif method == "eth_getCode":
                out.append(self.code.get(params[0], "0x"))
            else:
                raise AssertionError(method)
        return out


def gate_chain(classical, threshold, slots, hatch, code=None, at=GATE):
    get = {"classical()": w(int(classical, 16)), "threshold()": w(threshold), "activeSlots()": w(slots),
           "hatchDelay()": w(hatch)}
    return FakeChain({at: code or clone(LOGIC), "0x" + LOGIC: LOGIC_CODE}, {(at, sel(s)): v for s, v in get.items()})


def load_case(n):
    with open(os.path.join(ROOT, "spec", "control", "cases", "case-%02d.json" % n), encoding="utf-8") as fh:
        return json.load(fh)


def stubbed(case):
    """The case graph as discovery holds it before visiting the gate: the gate is a plain contract stub."""
    g = copy.deepcopy(case["graph"])
    g["nodes"] = [n if n["kind"] != "pq-gate" else
                  {"id": n["id"], "kind": "contract", "status": "resolved", "reasons": [], "label": None,
                   "proxy": None} for n in g["nodes"]]
    return g


def ctx(chain, g, spec=SPEC, at=GATE):
    return {"chain": chain, "block": BLOCK, "block_hash": BLOCK_HASH, "node_id": P + at, "address": at,
            "graph": g, "spec": spec, "logs": None, "candidates": [], "powertest": powertest}


def doc(c, em):
    """The emission merged into a graph document (emitted nodes, through discover's merge, replace stubs); must
    validate."""
    nodes = {n["id"]: n for n in c["graph"]["nodes"]}
    edges = {e["id"]: e for e in c["graph"]["edges"]}
    if em:
        nodes.update({n["id"]: discover._merge_nodes(n["id"], [n], c["spec"], []) for n in em["nodes"]})
        edges.update({e["id"]: e for e in em["edges"]})
    g = {"control_spec": "control-1", "nodes": sorted(nodes.values(), key=lambda n: n["id"]),
         "edges": sorted(edges.values(), key=lambda e: e["id"])}
    graph.validate(g, c["spec"])
    if em:
        graph.validate_annotations(em["annotations"], g)
    return g


def node_of(g, nid):
    return next(n for n in g["nodes"] if n["id"] == nid)


class PackF(unittest.TestCase):
    def check_shape(self, em):
        self.assertEqual(sorted(em), ["annotations", "edges", "evidence", "gated_powers", "nodes", "requests"])
        ids = {r["id"] for r in em["evidence"]}
        for rec in em["evidence"]:
            self.assertEqual(rec["argv"][0], "cast")
            self.assertIn("$RPC_1", rec["argv"])
            self.assertIn(str(BLOCK), rec["argv"])
        for fe in em["annotations"].values():
            for rids in fe["field_evidence"].values():
                self.assertTrue(rids and set(rids) <= ids)

    def run_case(self, n, classical):
        case = load_case(n)
        gate = node_of(case["graph"], P + GATE)
        c = ctx(gate_chain(classical, gate["threshold"], 0b11111, gate["hatch_delay_seconds"]), stubbed(case))
        em = PATTERNS[38](c)
        self.check_shape(em)
        self.assertEqual(em["nodes"], [gate])         # the node the case file holds, field for field
        self.assertEqual((em["edges"], em["gated_powers"], em["requests"]), ([], {}, []))
        g = doc(c, em)
        for run in case["runs"]:
            if run["count_default"]:
                continue
            exp = run["expect"]
            res = routes.result(g, run["target"], run["power"], count_default=False, spec=SPEC)
            heads = routes.results(g, run["target"], False, spec=SPEC)
            got = {k: heads[k] if k.startswith("headline_") else res[k] for k in exp}
            self.assertEqual(got, exp)
        return g

    def test_keys(self):
        self.assertEqual(sorted(PATTERNS), [38])

    def test_gate_list(self):
        self.assertIs(pack_f.gate_list(REAL), REAL["gates"])
        self.assertEqual(REAL["gates"]["items"], [])
        self.assertEqual(len(SPEC["gates"]["items"]), 1)
        item = SPEC["gates"]["items"][0]
        self.assertEqual(sorted(item), ["chain", "code_hash", "logic", "logic_code_hash"])
        for broken in ({"chain": "eip155:1", "logic": "0xFF", "code_hash": "0x00"}, {"chain": "eip155:1"},
                       {k: v for k, v in item.items() if k != "logic_code_hash"},
                       dict(item, logic_code_hash="0x" + "ab" * 31), dict(item, logic_code_hash=None),
                       dict(item, logic_code_hash=item["logic_code_hash"][:-1] + "G")):
            with tempfile.TemporaryDirectory() as d, self.subTest(item=broken):
                path = os.path.join(d, "gates.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"control": "control-1", "count": 1, "items": [broken]}, fh)
                with self.assertRaises(ValueError):
                    pack_f.gate_list(REAL, path)

    def test_phase1_case12(self):
        g = self.run_case(12, "0x0000000000000000000000000000000000000002")
        self.assertEqual(routes.result(g, P + "0x0000000000000000000000000000000000000008", "acts-as",
                                       count_default=False, spec=SPEC)["display"], "3 keys after 720 h")

    def test_phase2_case13(self):
        g = self.run_case(13, "0x0")
        self.assertEqual(routes.result(g, P + "0x0000000000000000000000000000000000000002", "acts-as",
                                       count_default=False, spec=SPEC)["display"], "hash-based signatures (3 of 5)")

    def test_threshold_zero_no_ways(self):
        case = load_case(13)
        c = ctx(gate_chain("0x0", 0, 0, 0), stubbed(case))
        em = PATTERNS[38](c)
        self.check_shape(em)
        gate = em["nodes"][0]
        self.assertEqual((gate["kind"], gate["status"], gate["reasons"]), ("pq-gate", "resolved", []))
        self.assertEqual((gate["classical"], gate["threshold"], gate["signers"], gate["hatch_delay_seconds"]),
                         (None, 0, 0, 0))
        fe = em["annotations"][P + GATE]["field_evidence"]
        self.assertEqual(sorted(fe), ["classical", "hatch_delay_seconds", "kind", "logic", "signers", "threshold"])
        g = doc(c, em)
        target = P + "0x0000000000000000000000000000000000000002"
        self.assertEqual(routes.ways(g, target, "acts-as", False, spec=SPEC), [])
        self.assertEqual(routes.result(g, target, "acts-as", count_default=False, spec=SPEC)["display"], "no route found")

    def test_hatch_marker(self):
        g = self.run_case(12, "0x0000000000000000000000000000000000000002")
        ways = routes.ways(g, P + "0x0000000000000000000000000000000000000008", "acts-as", False, spec=SPEC)
        hatch = [x for x in ways if P + GATE + "#hatch" in x["passed"]]
        hb = [x for x in ways if "hb" in x["marks"]]
        self.assertEqual([(x["delay_seconds"], x["marks"]) for x in hatch], [(2592000, [])])
        self.assertEqual([(x["delay_seconds"], P + GATE + "#hatch" in x["passed"]) for x in hb], [(0, False)])

    def test_real_list_empty_is_contract(self):
        case = load_case(12)
        c = ctx(gate_chain("0x0000000000000000000000000000000000000002", 3, 0b11111, 2592000), stubbed(case),
                spec=REAL)
        self.assertIsNone(PATTERNS[38](c))
        self.assertEqual(node_of(doc(c, None), P + GATE)["kind"], "contract")

    def test_look_alike_contract(self):
        """Same views over the same storage layout, other code: never a gate."""
        case = load_case(12)
        look_alike = "0x6080604052" + "00" * 40          # a full contract, not a clone of the listed logic
        for code in (look_alike, clone(OTHER_LOGIC)):
            with self.subTest(code=code[:24]):
                c = ctx(gate_chain("0x0000000000000000000000000000000000000002", 3, 0b11111, 2592000, code=code),
                        stubbed(case))
                self.assertIsNone(PATTERNS[38](c))
                self.assertEqual(node_of(doc(c, None), P + GATE)["kind"], "contract")

    def test_listed_hash_on_other_chain_is_not_a_gate(self):
        case = load_case(12)
        chain = gate_chain("0x0000000000000000000000000000000000000002", 3, 0b11111, 2592000)
        spec = dict(SPEC, gates=dict(SPEC["gates"], items=[dict(SPEC["gates"]["items"][0], chain="eip155:10")]))
        self.assertIsNone(PATTERNS[38](ctx(chain, stubbed(case), spec=spec)))

    def test_malformed_read_not_resolved(self):
        """Ruling 9: a bad answer gives a not-resolved node, never an exception."""
        case = load_case(13)
        chain = gate_chain("0x0", 3, 0b11111, 0)
        chain.answers[(GATE, sel("threshold()"))] = w(256)          # not a uint8
        chain.answers[(GATE, sel("activeSlots()"))] = "0x1234"       # cut word
        c = ctx(chain, stubbed(case))
        em = PATTERNS[38](c)
        gate = em["nodes"][0]
        self.assertEqual((gate["status"], gate["reasons"]),
                         ("not-resolved", [{"code": "unknown-interface", "at": P + GATE}]))
        self.assertNotIn("threshold", gate)
        self.assertNotIn("signers", gate)
        g = doc(c, em)
        res = routes.result(g, P + "0x0000000000000000000000000000000000000002", "acts-as", count_default=False, spec=SPEC)
        self.assertEqual((res["status"], res["reasons"]), ("not-resolved", ["unknown-interface"]))



def emit(chain, case=13):
    c = ctx(chain, stubbed(load_case(case)))
    em = PATTERNS[38](c)
    return c, em


class Doubt(unittest.TestCase):
    """A gate state or answer the real gate cannot give leaves doubt: not-resolved, unknown-interface."""

    def doubtful(self, chain, case=13):
        c, em = emit(chain, case)
        gate = em["nodes"][0]
        self.assertEqual((gate["kind"], gate["status"], gate["reasons"]),
                         ("pq-gate", "not-resolved", [{"code": "unknown-interface", "at": P + GATE}]))
        g = doc(c, em)
        target = P + ("0x0000000000000000000000000000000000000008" if case == 12 else
                      "0x0000000000000000000000000000000000000002")
        res = routes.result(g, target, "acts-as", count_default=False, spec=SPEC)
        self.assertIn(res["status"], ("not-resolved", "at-most"))     # doubt, never a clean count or "no route"
        self.assertIn("unknown-interface", res["reasons"])
        return em

    def test_fix1_threshold_zero_with_other_state(self):
        for classical, slots, hatch in (("0x0000000000000000000000000000000000000002", 0b11111, 2592000),
                                        ("0x0", 0b1, 0), ("0x0", 0, 604800),
                                        ("0x0000000000000000000000000000000000000002", 0, 0)):
            with self.subTest(classical=classical, slots=slots, hatch=hatch):
                em = self.doubtful(gate_chain(classical, 0, slots, hatch))
                self.assertNotIn("threshold", em["nodes"][0])

    def test_fix1_classical_is_the_gate_itself(self):
        em = self.doubtful(gate_chain(GATE, 3, 0b11111, 2592000))
        self.assertNotIn("classical", em["nodes"][0])

    def test_fix2_threshold_above_signers(self):
        em = self.doubtful(gate_chain("0x0", 4, 0b111, 0))
        self.assertNotIn("threshold", em["nodes"][0])

    def test_fix2_out_of_range_answers(self):
        good = gate_chain("0x0000000000000000000000000000000000000002", 3, 0b11111, 2592000)
        for view, answer in (("classical()", "0x" + "00" * 11 + "01" + "00" * 19 + "02"),
                             ("activeSlots()", w(1 << 16)), ("activeSlots()", w(1 << 16 | 0b11111)),
                             ("threshold()", "0x" + "00" * 30 + "03"), ("hatchDelay()", "0x" + "00" * 32 + "01"), ("hatchDelay()", w(1 << 32)), ("threshold()", w(256)),
                             ("threshold()", "0x" + "00" * 31), ("classical()", "0x" + "00" * 33),
                             ("hatchDelay()", "0x"), ("activeSlots()", 31), ("threshold()", None)):
            with self.subTest(view=view, answer=answer):
                chain = copy.deepcopy(good)
                chain.answers[(GATE, sel(view))] = answer
                self.doubtful(chain, case=12)

    def test_fix2_revert_recorded_as_revert(self):
        chain = gate_chain("0x0", 3, 0b11111, 0)
        chain.answers[(GATE, sel("threshold()"))] = None
        em = self.doubtful(chain)
        rec = [r for r in em["evidence"] if "threshold()" in r["argv"]]
        self.assertEqual([(r["outcome"], r["compare"], r["output"]) for r in rec], [("revert", "revert", "")])
        self.assertNotIn("threshold", em["annotations"][P + GATE]["field_evidence"])
        others = [r for r in em["evidence"] if "threshold()" not in r["argv"]]
        self.assertTrue(others and all(r["outcome"] == "value" for r in others))

    def test_fix2_gate_list_control_and_count(self):
        item = dict(SPEC["gates"]["items"][0])
        for bad in ({"control": "control-2", "count": 1, "items": [item]},
                    {"count": 1, "items": [item]},
                    {"control": "control-1", "count": True, "items": [item]},
                    {"control": "control-1", "count": 1.0, "items": [item]},
                    {"control": "control-1", "count": "1", "items": [item]},
                    {"control": "control-1", "count": 2, "items": [item]},
                    {"control": "control-1", "items": [item]},
                    {"control": "control-1", "count": False, "items": []},
                    {"control": "control-1", "count": 1, "items": [item], "extra": 1},
                    {"control": "control-1", "count": 1, "items": [dict(item, logic="0x" + "00" * 18 + "ff02")]}):
            with tempfile.TemporaryDirectory() as d, self.subTest(doc=bad):
                path = os.path.join(d, "gates.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(bad, fh)
                with self.assertRaises(ValueError):
                    pack_f.gate_list(REAL, path)
        self.assertEqual(pack_f.gate_list(REAL, FIXTURE)["count"], 1)

    def test_fix3_hatch_below_floor(self):
        """R-INI-3: hatchDelay is 0 or at least 7 days; only init writes a non-zero value."""
        for hatch in (1, 604799):
            with self.subTest(hatch=hatch):
                em = self.doubtful(gate_chain("0x0000000000000000000000000000000000000002", 3, 0b11111, hatch), case=12)
                self.assertNotIn("hatch_delay_seconds", em["nodes"][0])
        c, em = emit(gate_chain("0x0000000000000000000000000000000000000002", 3, 0b11111, 604800), case=12)
        self.assertEqual((em["nodes"][0]["status"], em["nodes"][0]["hatch_delay_seconds"]), ("resolved", 604800))


TARGET = {12: P + "0x0000000000000000000000000000000000000008", 13: P + "0x0000000000000000000000000000000000000002"}


class LogicCodeHash(unittest.TestCase):
    """Ruling 33 (CS 3 item 5): a gate only when account(logic).code_hash is the listed
    logic_code_hash at the block. An unread or different logic hash: NOT a gate, with doubt, never a gate."""

    def not_a_gate(self, chain, case):
        c, em = emit(chain, case)
        self.assertEqual(em["nodes"], [{"id": P + GATE, "kind": "contract", "status": "not-resolved",
                                        "reasons": [{"code": "unknown-interface", "at": P + GATE}],
                                        "label": None, "proxy": None, "_keep_reasons": True}])   # X-01b R3
        self.assertEqual((em["edges"], em["gated_powers"], em["requests"]), ([], {}, []))
        g = doc(c, em)
        self.assertNotIn("_keep_reasons", node_of(g, P + GATE))
        res = routes.result(g, TARGET[case], "acts-as", count_default=False, spec=SPEC)
        self.assertIn(res["status"], ("not-resolved", "at-most"))     # doubt, never a clean count or "no route"
        self.assertIn("unknown-interface", res["reasons"])
        self.assertFalse(any("hb" in x["marks"] for x in routes.ways(g, TARGET[case], "acts-as", False, spec=SPEC)))
        return em

    def test_listed_logic_code_is_a_gate(self):
        c, em = emit(gate_chain("0x0", 3, 0b11111, 0))
        self.assertEqual(em["nodes"][0]["kind"], "pq-gate")
        recs = {r["id"]: r for r in em["evidence"]}
        kind = [recs[r] for r in em["annotations"][P + GATE]["field_evidence"]["kind"]]
        self.assertEqual(sorted((r["argv"][2], r["output"]) for r in kind),
                         sorted([(GATE, SPEC["gates"]["items"][0]["code_hash"]),
                                 ("0x" + LOGIC, SPEC["gates"]["items"][0]["logic_code_hash"])]))

    def test_other_logic_code_is_not_a_gate(self):
        for case in (12, 13):
            for logic_code in ("0x6080604052" + "fd" * 20, "0x", LOGIC_CODE + "00"):
                with self.subTest(case=case, logic_code=logic_code[:16]):
                    chain = gate_chain("0x0000000000000000000000000000000000000002", 3, 0b11111, 2592000)
                    chain.code["0x" + LOGIC] = logic_code
                    em = self.not_a_gate(chain, case)
                    rec = [r for r in em["evidence"] if r["argv"][2] == "0x" + LOGIC]
                    self.assertEqual([r["argv"][:2] for r in rec], [["cast", "codehash"]])
                    self.assertNotEqual(rec[0]["output"], SPEC["gates"]["items"][0]["logic_code_hash"])

    def test_unread_logic_code_is_not_a_gate(self):
        for answer in (None, "0xzz", "0x123", 7, "6080604052"):
            with self.subTest(answer=answer):
                chain = gate_chain("0x0000000000000000000000000000000000000002", 3, 0b11111, 2592000)
                chain.code["0x" + LOGIC] = answer
                em = self.not_a_gate(chain, 12)
                self.assertFalse([r for r in em["evidence"] if r["argv"][2] == "0x" + LOGIC])

    def test_logic_read_is_the_entrys_logic_at_the_block(self):
        chain = gate_chain("0x0", 3, 0b11111, 0)
        seen = []
        send = chain.send
        chain.send = lambda items: seen.extend(items) or send(items)
        emit(chain)
        self.assertIn(("eth_getCode", ["0x" + LOGIC, hex(BLOCK)]), [(m, list(p)) for m, p in seen])

    def test_graph_code_hash_item_needs_logic_code_hash(self):
        item = SPEC["gates"]["items"][0]
        nodes = {P + GATE: {"kind": "pq-gate"}}
        x = {"kind": "code-hash", "at": P + GATE, "hash": item["code_hash"], "catalogue_id": item["code_hash"]}
        self.assertTrue(graph._code_hash_fits(x, nodes, SPEC, False))           # matching stays on code_hash
        self.assertFalse(graph._code_hash_fits(dict(x, catalogue_id=item["logic_code_hash"]), nodes, SPEC, False))
        for bad in ({k: v for k, v in item.items() if k != "logic_code_hash"}, dict(item, logic_code_hash="0x12"),
                    dict(item, logic_code_hash=None)):
            with self.subTest(item=bad):
                spec = dict(SPEC, gates=dict(SPEC["gates"], items=[bad]))
                self.assertFalse(graph._code_hash_fits(x, nodes, spec, False))


class Owed(unittest.TestCase):
    """The seven low test gaps the S06f retest (17:59, 7 Dec) left to this package."""

    def test_hatch_604799_phase2_doubt(self):
        em = Doubt.doubtful(self, gate_chain("0x0", 3, 0b11111, 604799), case=13)
        self.assertNotIn("hatch_delay_seconds", em["nodes"][0])

    def test_hatch_604800_phase2_resolved(self):
        c, em = emit(gate_chain("0x0", 3, 0b11111, 604800), case=13)
        self.assertEqual((em["nodes"][0]["status"], em["nodes"][0]["hatch_delay_seconds"]), ("resolved", 604800))

    def bad_list(self, items):
        for it in items:
            with tempfile.TemporaryDirectory() as d, self.subTest(item=it):
                path = os.path.join(d, "gates.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"control": "control-1", "count": 1, "items": [it]}, fh)
                with self.assertRaises(ValueError):
                    pack_f.gate_list(REAL, path)

    def test_upper_case_list_items(self):
        item = SPEC["gates"]["items"][0]
        self.bad_list([dict(item, chain="EIP155:1"), dict(item, logic=item["logic"].upper().replace("0X", "0x")),
                       dict(item, logic="0X" + item["logic"][2:]), dict(item, code_hash=item["code_hash"].upper()),
                       dict(item, logic_code_hash="0x" + item["logic_code_hash"][2:].upper())])

    def test_non_string_list_items(self):
        item = SPEC["gates"]["items"][0]
        self.bad_list([dict(item, chain=1), dict(item, logic=int(item["logic"], 16)), dict(item, code_hash=None),
                       dict(item, logic_code_hash=[item["logic_code_hash"]]), "item", None, [item]])

    def test_non_hex_get_code(self):
        for code in ("0xzz", "0x363", None, 45, "363d3d373d3d3d363d73" + LOGIC + "5af43d82803e903d91602b57fd5bf3"):
            with self.subTest(code=code):
                c = ctx(gate_chain("0x0", 3, 0b11111, 0), stubbed(load_case(13)))
                c["chain"].code[GATE] = code
                self.assertIsNone(PATTERNS[38](c))

    def test_length_30_boundary(self):
        """A code shorter than 30 bytes has no logic at offset 10, whatever its hash; 30 bytes is enough."""
        from unittest import mock
        listed = bytes.fromhex(SPEC["gates"]["items"][0]["code_hash"][2:])
        real = pack_f.keccak256
        for n, gate in ((29, False), (30, True)):
            code = bytes.fromhex("363d3d373d3d3d363d73" + LOGIC)[:n] if n == 30 else bytes(n)
            with self.subTest(n=n), mock.patch.object(pack_f, "keccak256", lambda b: listed if b == code else real(b)):
                c = ctx(gate_chain("0x0", 3, 0b11111, 0, code="0x" + code.hex()), stubbed(load_case(13)))
                em = PATTERNS[38](c)
                if gate:
                    self.assertEqual((em["nodes"][0]["kind"], em["nodes"][0]["logic"]), ("pq-gate", P + "0x" + LOGIC))
                else:
                    self.assertIsNone(em)

    def test_recorded_code_is_lower_case(self):
        chain = gate_chain("0x0", 3, 0b11111, 0)
        chain.code[GATE] = "0x" + clone(LOGIC)[2:].upper()
        chain.code["0x" + LOGIC] = "0x" + LOGIC_CODE[2:].upper()
        c, em = emit(chain)
        self.assertEqual((em["nodes"][0]["kind"], em["nodes"][0]["status"]), ("pq-gate", "resolved"))
        rec = [r for r in em["evidence"] if r["argv"][:2] == ["cast", "code"]]
        self.assertEqual([r["output"] for r in rec], [clone(LOGIC)])
        doc(c, em)


class FixRound(unittest.TestCase):
    """X-01b fix round, rulings R1 to R3."""

    def list_doc(self, items):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "gates.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"control": "control-1", "count": len(items), "items": items}, fh)
            return pack_f.gate_list(REAL, path)

    def test_r1_empty_logic_and_duplicates_refused(self):
        item = SPEC["gates"]["items"][0]
        empty = dict(item, logic_code_hash="0x" + pack_f.keccak256(b"").hex())
        for items in ([empty], [item, dict(item)], [item, dict(item, logic_code_hash="0x" + "77" * 32)]):
            with self.subTest(items=items), self.assertRaises(ValueError):
                self.list_doc(items)
        self.assertEqual(self.list_doc([item])["count"], 1)

    def test_r2_gate_node_needs_a_list_entry(self):
        for n in (12, 13):
            g = load_case(n)["graph"]
            with self.subTest(case=n):
                with self.assertRaisesRegex(ValueError, "gate list"):
                    graph.validate(g, REAL)                             # the real list is empty
                graph.validate(g, REAL, case_file=True)                 # case files take kinds as given
                graph.validate(g, SPEC)                                 # the fixture lists chain and logic
                for fn in (lambda **k: routes.ways(g, TARGET[n], "acts-as", False, **k),
                           lambda **k: routes.result(g, TARGET[n], "acts-as", False, **k),
                           lambda **k: routes.results(g, TARGET[n], False, **k)):
                    with self.assertRaisesRegex(ValueError, "gate list"):
                        fn()                                            # no spec passed: the real (empty) list
                    fn(spec=SPEC)                                       # the caller's list is the one used
                item = SPEC["gates"]["items"][0]
                for bad in (dict(item, chain="eip155:10"), dict(item, logic_code_hash="0x" + pack_f.keccak256(b"").hex()),
                            dict(item, code_hash="0x" + "11" * 32), dict(item, extra=1)):
                    with self.assertRaisesRegex(ValueError, "gate list"):
                        graph.validate(g, dict(SPEC, gates=dict(SPEC["gates"], items=[bad])))
                other = copy.deepcopy(g)
                node_of(other, P + GATE)["logic"] = P + "0x" + OTHER_LOGIC
                with self.assertRaisesRegex(ValueError, "gate list"):
                    graph.validate(other, SPEC)

    def test_r2_routes_fit_with_the_callers_list(self):
        """A code-hash item for the gate fits only by the caller's list, in the route rules as in the validator."""
        g = load_case(13)["graph"]
        item = SPEC["gates"]["items"][0]
        g["edges"][0].update(power_basis="standard", evidence=[
            {"kind": "code-hash", "at": P + GATE, "hash": item["code_hash"], "catalogue_id": item["code_hash"]}])
        res = routes.result(g, TARGET[13], "acts-as", False, spec=SPEC)
        self.assertEqual((res["display"], res["reasons"]), ("hash-based signatures (3 of 5)", []))

    def test_r2_graph_code_hash_needs_full_entry_on_its_chain(self):
        item = SPEC["gates"]["items"][0]
        nodes = {P + GATE: {"kind": "pq-gate"}}
        x = {"kind": "code-hash", "at": P + GATE, "hash": item["code_hash"], "catalogue_id": item["code_hash"]}
        self.assertTrue(graph._code_hash_fits(x, nodes, SPEC, False))
        for bad in (dict(item, logic="0x" + "00" * 19 + "99"), dict(item, chain="eip155:10"), dict(item, chain="x"),
                    dict(item, extra=1), {k: v for k, v in item.items() if k != "logic"},
                    dict(item, logic_code_hash="0x" + pack_f.keccak256(b"").hex())):
            with self.subTest(item=bad):
                self.assertFalse(graph._code_hash_fits(x, nodes, dict(SPEC, gates=dict(SPEC["gates"], items=[bad])),
                                                       False))

    def test_r3_listed_clone_doubt_survives_a_merge(self):
        s = importlib.util.spec_from_file_location("pack_c", os.path.join(ROOT, "exposure-scanner", "patterns",
                                                                          "pack_c.py"))
        pack_c = importlib.util.module_from_spec(s)
        s.loader.exec_module(pack_c)
        chain = gate_chain("0x0000000000000000000000000000000000000002", 3, 0b11111, 2592000)
        chain.code["0x" + LOGIC] = "0x6080604052" + "fd" * 20                  # not the reviewed logic
        chain.answers[(GATE, sel("owner()"))] = w(0xabc)
        chain.answers[(GATE, sel("executionDelay()"))] = w(0)
        c = ctx(chain, stubbed(load_case(13)))
        f, t = PATTERNS[38](c)["nodes"][0], pack_c.pattern_8(c)["nodes"][0]
        self.assertEqual((t["kind"], t["status"]), ("timelock", "resolved"))
        doubt = [{"code": "unknown-interface", "at": P + GATE}]
        for order in ([f, t], [t, f]):
            with self.subTest(first=order[0]["kind"]):
                m = discover._merge_nodes(P + GATE, copy.deepcopy(order), SPEC, [])
                self.assertEqual((m["kind"], m["status"], m["reasons"]), ("timelock", "not-resolved", doubt))
                self.assertFalse([k for k in m if k.startswith("_")])
        alone = discover._merge_nodes(P + GATE, [copy.deepcopy(f)], SPEC, [])
        self.assertEqual(alone, {"id": P + GATE, "kind": "contract", "status": "not-resolved", "reasons": doubt,
                                 "label": None, "proxy": None})
        plain = {k: v for k, v in f.items() if not k.startswith("_")}       # any other pack's doubt: ruling 31 drops it
        for order in ([plain, t], [t, plain]):
            m = discover._merge_nodes(P + GATE, copy.deepcopy(order), SPEC, [])
            self.assertEqual((m["kind"], m["status"], m["reasons"]), ("timelock", "resolved", []))


if __name__ == "__main__":
    unittest.main()
