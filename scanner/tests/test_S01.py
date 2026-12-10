# SPDX-License-Identifier: Apache-2.0
"""Graph documents, canonical JSON, annotations, evidence records and record helpers (exposure-scanner/graph.py; package
S01)."""
import copy
import glob
import importlib.util
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import graph  # noqa: E402

_spec = importlib.util.spec_from_file_location("control_check", os.path.join(ROOT, "spec", "control", "check.py"))
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)

def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


SPEC = graph.load_spec()
VOCAB = check.load_vocabulary(graph.SPEC_DIR)
CASES = {os.path.basename(p): json.loads(read(p))["graph"]
         for p in sorted(glob.glob(os.path.join(graph.SPEC_DIR, "cases", "case-*.json")))}


def A(n):
    return "eip155:1:0x%040x" % n


def account(n):
    return {"id": A(n), "kind": "account", "status": "resolved", "reasons": [], "label": None,
            "class": "not-seen", "delegate": None}


def contract(n):
    return {"id": A(n), "kind": "contract", "status": "resolved", "reasons": [], "label": None, "proxy": None}


def sim_edge(frm, to, power="pause", sig="pause()"):
    return {"id": graph.edge_id(frm, to, power), "from": frm, "to": to, "power": power, "via": [sig],
            "delay_seconds": 0, "delay_is_floor": False, "condition": None, "bound": None, "power_basis": "simulated",
            "evidence": [{"kind": "simulated-call", "at": to, "signature": sig, "args": [], "from": frm,
                          "contrast_from": "0x000000000000000000000000000000000000dead"}], "status": "established"}


def small():
    return {"control_spec": "control-1", "nodes": [account(1), contract(2)], "edges": [sim_edge(A(1), A(2))]}


def compound(**over):
    n = {"id": A(3), "kind": "timelock", "status": "resolved", "reasons": [], "label": None, "delay_seconds": 172800,
         "delay_is_floor": False, "proposers": [], "executors": [], "admins": [A(1)], "cancellers": [],
         "open_execution": False, "roles_complete": True, "flavour": "compound"}
    n.update(over)
    return {"control_spec": "control-1", "nodes": [account(1), n], "edges": []}


def edge(frm, to, power, basis, items, status="established"):
    return {"id": graph.edge_id(frm, to, power), "from": frm, "to": to, "power": power, "via": [],
            "delay_seconds": 0, "delay_is_floor": False, "condition": None, "bound": None, "power_basis": basis,
            "evidence": items, "status": status}


def timelock(n, flavour, **over):
    t = {"id": A(n), "kind": "timelock", "status": "resolved", "reasons": [], "label": None, "delay_seconds": 3600,
         "delay_is_floor": False, "proposers": [], "executors": [], "admins": [], "cancellers": [],
         "open_execution": False, "roles_complete": True, "flavour": flavour}
    t.update(over)
    return t


def sorted_graph(g):
    g = copy.deepcopy(g)
    g["nodes"].sort(key=lambda x: x["id"])
    g["edges"].sort(key=lambda x: x["id"])
    return g


class GraphDocuments(unittest.TestCase):
    def test_load_spec_keys(self):
        self.assertEqual(sorted(SPEC), sorted(["vocabulary", "slots", "probes", "registry_links", "modules", "gates"]))

    def test_every_case_graph_validates(self):
        self.assertEqual(len(CASES), 44)
        for name, g in CASES.items():
            with self.subTest(name):
                graph.validate(g, SPEC, case_file=True)
                # Outside case files (rulings 9, 10, 14, 15) a graph is refused exactly when check.py refuses it.
                strict_bad = bool(check.check_graph(g, VOCAB))
                try:
                    graph.validate(g, SPEC)
                    self.assertFalse(strict_bad)
                except ValueError:
                    self.assertTrue(strict_bad)

    def test_edge_status_agrees_with_check_py(self):
        """Rulings 10-16, 19: on every case-file edge, as stored and with every item's `at` moved to the edge's `from`,
        edge_status is `established` exactly when check.py finds an item that supports the edge."""
        n = 0
        for name, g in CASES.items():
            variants = [g]
            moved = copy.deepcopy(g)
            for e in moved["edges"]:
                for x in e["evidence"]:
                    if "at" in x:
                        x["at"] = e["from"]
            variants.append(moved)
            for v in variants:
                for case_file in (True, False):
                    problems = set(check.check_graph(v, VOCAB, test_ids=case_file))
                    for e in v["edges"]:
                        with self.subTest(name, edge=e["id"], case_file=case_file):
                            # every case edge is stored established: check.py flags it when no item fits
                            supported = "edge %s (stored status): rule basis-has-evidence" % e["id"] not in problems
                            got = graph.edge_status(e, SPEC, v, case_file=case_file)
                            self.assertEqual(got == "established", supported)
                            n += 1
        self.assertGreater(n, 800)

    def test_roundtrip(self):
        for name, g in CASES.items():
            with self.subTest(name):
                text = graph.dumps(g)
                self.assertEqual(graph.loads(text, case_file=True), sorted_graph(g))
                self.assertEqual(graph.dumps(graph.loads(text, case_file=True)), text)

    def test_dumps_canonical(self):
        g = CASES["case-15.json"]
        shuffled = copy.deepcopy(g)
        shuffled["nodes"].reverse()
        shuffled["edges"].reverse()
        self.assertEqual(graph.dumps(shuffled), graph.dumps(g))
        self.assertNotIn(" ", graph.dumps(small()).replace("not-seen", ""))
        bad = small()
        bad["nodes"][1]["proxy"] = {"x": 1.5}
        with self.assertRaises(ValueError):
            graph.dumps(bad)
        with self.assertRaises(ValueError):
            graph.loads(graph.dumps(small()).replace('"delay_seconds":0', '"delay_seconds":0.0'))
        with self.assertRaises(ValueError):
            graph.loads('{"control_spec":"control-1","control_spec":"control-1","nodes":[],"edges":[]}')

    def test_forbidden_node_reasons(self):
        for code in ("guard-not-analysed", "members-not-enumerable", "power-not-established", "search-cap"):
            g = small()
            g["nodes"][1].update(status="not-resolved", reasons=[{"code": code}])
            with self.subTest(code), self.assertRaises(ValueError):
                graph.validate(g, SPEC)
        g = small()
        g["nodes"][1].update(status="not-resolved", reasons=[{"code": "read-failed"}])
        graph.validate(g, SPEC)
        g["nodes"][1]["reasons"] = [{"code": "disputed"}]
        with self.assertRaises(ValueError):
            graph.validate(g, SPEC)
        g["nodes"][1]["reasons"] = [{"code": "disputed", "source": "https://example.org/x"}]
        graph.validate(g, SPEC)

    def test_account_never_to(self):
        g = small()
        g["nodes"].append(account(3))
        g["edges"].append(sim_edge(A(1), A(3)))
        with self.assertRaises(ValueError) as cm:
            graph.validate(g, SPEC)
        self.assertIn("edges[1]", str(cm.exception))

    def test_compound_timelock_shape(self):
        graph.validate(compound(), SPEC)
        for over in ({"admins": []}, {"admins": [A(1), A(1)]}, {"proposers": [A(1)]}, {"executors": [A(1)]},
                     {"open_execution": True}, {"roles_complete": False}):
            with self.subTest(over), self.assertRaises(ValueError):
                graph.validate(compound(**over), SPEC)
        graph.validate(compound(flavour="plain", proposers=[A(1)], roles_complete=False), SPEC)

    def test_other_cs_rules(self):
        g = small()
        g["edges"][0]["status"] = "asserted"                 # stored status differs from the computed one
        with self.assertRaises(ValueError):
            graph.validate(g, SPEC)
        g = small()
        g["edges"][0]["evidence"][0]["signature"] = "made(up)"   # outside case files supports nothing
        with self.assertRaises(ValueError):
            graph.validate(g, SPEC)
        g["edges"][0].update(status="asserted", power_basis="default")
        graph.validate(g, SPEC)
        self.assertEqual(graph.edge_status(g["edges"][0], SPEC, g, case_file=True), "established")
        g = small()
        g["edges"][0]["power"] = "mint"                      # pause() is a pause function: contradicts the lists
        g["edges"][0]["id"] = graph.edge_id(A(1), A(2), "mint")
        with self.assertRaises(ValueError):
            graph.validate(g, SPEC)
        g = small()
        g["edges"][0]["evidence"] = [{"kind": "event-log", "at": A(2), "event": "X()", "tx": "0x01", "log_index": 0}]
        with self.assertRaises(ValueError):                  # ruling 12: a log alone establishes nothing
            graph.validate(g, SPEC)
        ms = {"id": A(4), "kind": "multisig", "status": "resolved", "reasons": [], "label": None, "threshold": 1,
              "members": [A(1)], "members_complete": True, "guard": None, "guard_status": "not-analysed",
              "module_guard_status": "none", "rule_basis": "read", "flavour": "wallet"}
        with self.assertRaises(ValueError):
            graph.validate({"control_spec": "control-1", "nodes": [account(1), ms], "edges": []}, SPEC)
        g = small()
        g["edges"][0]["id"] = "e-000000000000"
        with self.assertRaises(ValueError):
            graph.validate(g, SPEC)

    def test_stored_status_both_ways(self):
        """CS ruling 16: stored asserted with a fitting item, or established with none, is refused."""
        g = small()
        g["edges"][0]["status"] = "asserted"
        with self.assertRaises(ValueError):
            graph.validate(g, SPEC)
        g = small()
        g["edges"][0]["evidence"][0]["at"] = A(1)            # fits no longer: at is not the edge's to
        with self.assertRaises(ValueError):
            graph.validate(g, SPEC)
        g["edges"][0].update(status="asserted", power_basis="default")
        graph.validate(g, SPEC)

    def test_asserted_edge_basis(self):
        """CS ruling 28: an edge with no fitting positive item stores power_basis default."""
        for basis, ok in (("default", True), ("simulated", False), ("standard", False), ("auditor", False)):
            g = small()
            g["edges"][0]["evidence"][0]["at"] = A(1)        # no item fits
            g["edges"][0].update(status="asserted", power_basis=basis)
            with self.subTest(basis):
                if ok:
                    graph.validate(g, SPEC)
                else:
                    self.assertRaises(ValueError, graph.validate, g, SPEC)
        g = small()                                          # ruling 22: a lone event-log, stored asserted
        g["edges"][0].update(status="asserted", power_basis="default",
                             evidence=[{"kind": "event-log", "at": A(2), "event": "X()", "tx": "0x01", "log_index": 0}])
        graph.validate(g, SPEC)

    def test_member_lists(self):
        """CS ruling 29: no id twice in a member list; threshold at most the members when the list is complete."""
        def ms(**over):
            n = {"id": A(4), "kind": "multisig", "status": "resolved", "reasons": [], "label": None, "threshold": 2,
                 "members": [A(1), A(3)], "members_complete": True, "guard": None, "guard_status": "none",
                 "module_guard_status": "none", "rule_basis": "read", "flavour": "wallet"}
            n.update(over)
            return {"control_spec": "control-1", "nodes": [account(1), account(3), n], "edges": []}
        def qu(**over):
            n = {"id": A(4), "kind": "quorum", "status": "resolved", "reasons": [], "label": None, "rule": "k-of-n",
                 "threshold": 2, "members": [A(1), A(3)], "members_complete": True, "rule_basis": "read"}
            n.update(over)
            return {"control_spec": "control-1", "nodes": [account(1), account(3), n], "edges": []}
        def tl(field):
            g = {"control_spec": "control-1", "nodes": [account(1), timelock(4, "plain", **{field: [A(1), A(1)]})],
                 "edges": []}
            return g
        good = [ms(), qu(), ms(threshold=3, members_complete=False), qu(threshold=3, members_complete=False)]
        bad = [("multisig members twice", ms(members=[A(1), A(1)])), ("quorum members twice", qu(members=[A(1), A(1)])),
               ("multisig threshold above", ms(threshold=3)), ("quorum threshold above", qu(threshold=3)),
               ("wrong type", ms(threshold="2")), ("wrong type members", ms(members=A(1)))]
        bad += [("timelock %s twice" % f, tl(f)) for f in ("proposers", "executors", "admins", "cancellers")]
        for g in good:
            graph.validate(g, SPEC)
        for name, g in bad:
            with self.subTest(name), self.assertRaises(ValueError):
                graph.validate(g, SPEC)

    def test_addresses_lower_case(self):
        """CS ruling 17: upper or mixed case refused wherever a node id or contrast_from is expected."""
        up = lambda a: a[:-4] + a[-4:].upper()                # every test value below ends in hex letters
        mixed = lambda a: a[:-1] + a[-1].upper()
        def node_id(g, f):
            g["nodes"][0]["id"] = f(A(0xab))
            g["edges"][0]["from"] = f(A(0xab))
            g["edges"][0]["evidence"][0]["from"] = f(A(0xab))
            g["edges"][0]["id"] = graph.edge_id(f(A(0xab)), A(2), "pause")
        def contrast(g, f):
            g["edges"][0]["evidence"][0]["contrast_from"] = f("0x000000000000000000000000000000000000dead")
        def deadbeef(g, f):
            g["edges"][0]["evidence"][0]["contrast_from"] = f("0x00000000000000000000000000000000deadbeef")
        def member(g, f):
            g["nodes"].append(dict(account(0xab)))
            g["nodes"].append({"id": A(5), "kind": "multisig", "status": "resolved", "reasons": [], "label": None,
                               "threshold": 1, "members": [f(A(0xab))], "members_complete": True, "guard": None,
                               "guard_status": "none", "module_guard_status": "none", "rule_basis": "read",
                               "flavour": "wallet"})
        def reason_at(g, f):
            g["nodes"][1].update(status="not-resolved", reasons=[{"code": "read-failed", "at": f(A(0xcd))}])
        def delegate(g, f):
            g["nodes"][0].update(status="not-resolved", delegate=f(A(0xef)),
                                 reasons=[{"code": "unknown-interface", "at": f(A(0xef))}])
        for name, change in (("node id", node_id), ("contrast_from", contrast), ("contrast_from alt", deadbeef),
                             ("members", member), ("reason at", reason_at), ("delegate", delegate)):
            g = small()
            change(g, lambda a: a)
            graph.validate(g, SPEC)
            for case in (up, mixed):
                g = small()
                change(g, case)
                with self.subTest(name, case=case), self.assertRaises(ValueError):
                    graph.validate(g, SPEC)

    def test_field_probe_never_fits(self):
        """CS ruling 19: a getter or role-check hit that is a field probe on the `to` node makes no established edge."""
        ms = {"id": A(4), "kind": "multisig", "status": "resolved", "reasons": [], "label": None, "threshold": 1,
              "members": [A(1)], "members_complete": True, "guard": None, "guard_status": "none",
              "module_guard_status": "none", "rule_basis": "read", "flavour": "wallet"}
        getter = lambda at, sig: {"kind": "getter", "at": at, "signature": sig, "value": "0x%040x" % 1}
        role = lambda at, name: {"kind": "role-check", "at": at, "role": name, "signature": "hasRole(bytes32,address)"}
        refused = [
            ("member of a multisig", ms, getter(A(4), "getOwners()")),
            ("admin of a compound timelock", timelock(4, "compound", admins=[A(1)]), getter(A(4), "admin()")),
            ("proposer of a timelock", timelock(4, "plain", proposers=[A(1)]), role(A(4), "PROPOSER_ROLE")),
        ]
        for name, node, item in refused:
            for status, ok in (("established", False), ("asserted", True)):
                g = {"control_spec": "control-1", "nodes": [account(1), node],
                     "edges": [edge(A(1), A(4), "acts-as", "default", [item], status)]}
                with self.subTest(name, status=status):
                    if ok:
                        graph.validate(g, SPEC)
                        self.assertEqual(graph.edge_status(g["edges"][0], SPEC, g), "asserted")
                    else:
                        self.assertRaises(ValueError, graph.validate, g, SPEC)
        for name, node, sig in (("owner() on a plain timelock", timelock(4, "plain"), "owner()"),
                                ("admin() on a plain timelock", timelock(4, "plain"), "admin()"),
                                ("owner() on a contract", contract(4), "owner()"),
                                ("admin() on a contract", contract(4), "admin()")):
            g = {"control_spec": "control-1", "nodes": [account(1), node],
                 "edges": [edge(A(1), A(4), "acts-as", "default", [getter(A(4), sig)])]}
            with self.subTest(name):
                graph.validate(g, SPEC)

    def test_value_names_the_from(self):
        """CS 1.3: a getter's or slot's `value` is the controller's address; an item naming another fits no edge."""
        frm, other = 0xABCDEF0123456789ABCDEF0123456789ABCDEF01, 0x1234
        a = "%040x" % frm
        g = {"control_spec": "control-1", "nodes": [{**account(1), "id": A(frm)}, contract(4)], "edges": []}
        getter = lambda v: {"kind": "getter", "at": A(4), "signature": "owner()", "value": v}
        slot = lambda v: {"kind": "slot", "at": A(4), "slot": "eip1967.proxy.admin", "value": v}
        power = {"getter": "acts-as", "slot": "upgrade"}
        rows = [("bare", a, True), ("0x", "0x" + a, True), ("mixed case", "0x" + a.upper()[:20] + a[20:], True),
                ("node id", A(frm), True), ("another address", "0x%040x" % other, False),
                ("another node id", A(other), False), ("other chain", "eip155:5:0x" + a, False),
                ("not an address", "owner", False), ("short", "0x01", False), ("empty", "", False),
                ("number", 1, False), ("null", None, False)]
        for make in (getter, slot):
            for name, v, ok in rows:
                item = make(v)
                e = edge(A(frm), A(4), power[item["kind"]], "default", [item])
                for case_file in (False, True):
                    with self.subTest(item["kind"], value=name, case_file=case_file):
                        self.assertEqual(graph.edge_status(e, SPEC, g, case_file=case_file),
                                         "established" if ok else "asserted")
            for case_file in (False, True):                        # no `value`: no case file omits it, so never
                item = make(a)
                del item["value"]
                e = edge(A(frm), A(4), power[item["kind"]], "default", [item])
                with self.subTest(item["kind"], value="missing", case_file=case_file):
                    self.assertEqual(graph.edge_status(e, SPEC, g, case_file=case_file), "asserted")

    def test_basis_order(self):
        """CS ruling 20: the stored basis is the strongest its fitting items give; simulated beats standard."""
        sim = {"kind": "simulated-call", "at": A(2), "signature": "upgradeTo(address)", "args": ["$implementation"],
               "from": A(1), "contrast_from": "0x000000000000000000000000000000000000dead"}
        slot = {"kind": "slot", "at": A(2), "slot": "eip1967.proxy.admin", "value": A(1)}
        own = {"kind": "getter", "at": A(2), "signature": "proxyOwner()", "value": A(1)}
        for items, stored, ok in (([own], "default", True), ([own, sim], "default", False),
                                  ([own, slot], "default", False), ([slot], "standard", True),
                                  ([slot, sim], "standard", False), ([slot, sim], "simulated", True),
                                  ([own], "simulated", False)):
            power = "upgrade"
            g = {"control_spec": "control-1", "nodes": [account(1), contract(2)],
                 "edges": [edge(A(1), A(2), power, stored, items)]}
            with self.subTest([x["kind"] for x in items], stored=stored):
                if ok:
                    graph.validate(g, SPEC)
                else:
                    self.assertRaises(ValueError, graph.validate, g, SPEC)

    def test_well_formed(self):
        """CS ruling 21."""
        g = small()
        g["nodes"][1]["id"] = "eip155:01:0x%040x" % 2
        self.assertRaises(ValueError, graph.validate, g, SPEC)
        for big in (2 ** 53, -(2 ** 53)):
            g = small()
            g["nodes"][1]["proxy"] = {"n": big}
            with self.subTest(big):
                self.assertRaises(ValueError, graph.validate, g, SPEC)
                self.assertRaises(ValueError, graph.dumps, g)
                self.assertRaises(ValueError, graph.loads, json.dumps(g))
        g = small()
        g["nodes"][1]["proxy"] = {"n": 2 ** 53 - 1}
        self.assertEqual(graph.loads(graph.dumps(g)), sorted_graph(g))
        g = small()
        g["nodes"][1]["label"] = "x\ud800"
        self.assertRaises(ValueError, graph.dumps, g)
        self.assertRaises(ValueError, graph.loads, json.dumps(g))
        ms = {"id": A(4), "kind": "multisig", "status": "resolved", "reasons": [], "label": None, "threshold": 1,
              "members": [A(1)], "members_complete": True, "guard": None, "guard_status": "none",
              "module_guard_status": "none", "rule_basis": "read", "flavour": "wallet",
              "rule_evidence": [{"kind": "source-code", "at": A(4), "url": "https://example.org/x", "bytecode_match": True}]}
        self.assertRaises(ValueError, graph.validate, {"control_spec": "control-1", "nodes": [account(1), ms], "edges": []}, SPEC)
        ms["rule_evidence"] = []
        graph.validate({"control_spec": "control-1", "nodes": [account(1), ms], "edges": []}, SPEC)

        def node_id(g): g["nodes"][1]["id"] = [A(2)]
        def node_kind(g): g["nodes"][1]["kind"] = ["contract"]
        def reason_code(g): g["nodes"][1].update(status="not-resolved", reasons=[{"code": ["read-failed"]}])
        def evidence_kind(g): g["edges"][0]["evidence"][0]["kind"] = ["simulated-call"]
        def gated_code(g): g["nodes"][1]["gated_powers"] = [{"power": "mint", "code": ["power-not-established"]}]
        for change, path in ((node_id, "nodes[1].id"), (node_kind, "nodes[1].kind"),
                             (reason_code, "nodes[1].reasons[0].code"),
                             (evidence_kind, "edges[0].evidence[0].kind"), (gated_code, "nodes[1].gated_powers[0]")):
            g = small()
            change(g)
            with self.subTest(change.__name__), self.assertRaises(ValueError) as cm:
                graph.validate(g, SPEC)
            self.assertIn(path, str(cm.exception))

    def test_disputed_source_forms(self):
        """CS ruling 18: an absolute URL or a same-document reference #<id>."""
        for source, ok in (("https://example.org/a", True), ("#ev-1.a_b", True), ("#", False), ("#a b", False),
                           ("ev1", False), ("ftp://example.org", False)):
            g = small()
            g["nodes"][1].update(status="not-resolved", reasons=[{"code": "disputed", "source": source}])
            with self.subTest(source):
                if ok:
                    graph.validate(g, SPEC)
                else:
                    self.assertRaises(ValueError, graph.validate, g, SPEC)

    def test_public_names_for_routes(self):
        self.assertIs(graph._fits, graph.fits)
        self.assertIs(graph._POSITIVE, graph.POSITIVE_KINDS)
        self.assertEqual(set(graph.POSITIVE_KINDS),
                         {"simulated-call", "slot", "code-hash", "registry-link", "getter", "role-check", "auditor"})

    def test_rule_evidence_contrast_lower_case(self):
        """CS ruling 17 holds in a node's rule_evidence too."""
        for contrast, ok in (("0x000000000000000000000000000000000000dead", True),
                             ("0x000000000000000000000000000000000000DEAD", False)):
            ms = {"id": A(4), "kind": "multisig", "status": "resolved", "reasons": [], "label": None, "threshold": 1,
                  "members": [A(1)], "members_complete": True, "guard": None, "guard_status": "none",
                  "module_guard_status": "none", "rule_basis": "source", "flavour": "wallet",
                  "rule_evidence": [{"kind": "source-code", "at": A(4), "url": "https://example.org/x",
                                     "bytecode_match": True},
                                    {"kind": "simulated-call", "at": A(4), "signature": "pause()", "args": [],
                                     "from": A(1), "contrast_from": contrast}]}
            g = {"control_spec": "control-1", "nodes": [account(1), ms], "edges": []}
            with self.subTest(contrast):
                if ok:
                    graph.validate(g, SPEC)
                else:
                    self.assertRaises(ValueError, graph.validate, g, SPEC)

    def test_edge_id(self):
        self.assertEqual(graph.edge_id(A(0xa1), A(0xb2), "pause"), "e-d2ae925c349f")


class Annotations(unittest.TestCase):
    def test_annotation_shapes(self):
        g = small()
        doc = {A(1): {"nonce": {"eip155:1": 3}, "class": "not-seen",
                      "class_evidence": [{"kind": "nonce", "evidence_ids": ["ev1"]}],
                      "chains_read": [{"chain": "eip155:1", "block": 26570444}, {"chain": "eip155:10", "read_utc": "x"}],
                      "code_hash": "0x00", "selectors": [], "field_evidence": {"class": ["ev1"]}},
               A(2): {"executed": None, "modules": [], "module_guard": None, "fallback_handler": None, "version": "1"}}
        graph.validate_annotations(doc, g)
        bad = [({A(1): {"class_evidence": [{"kind": "rumour", "evidence_ids": ["ev1"]}]}}, "unknown class_evidence kind"),
               ({A(1): {"class_evidence": [{"kind": "nonce"}]}}, "evidence_ids missing"),
               ({A(1): {"class_evidence": [{"kind": "nonce", "evidence_ids": []}]}}, "evidence_ids empty"),
               ({A(1): {"class_evidence": [{"kind": "nonce", "evidence_ids": "ev1"}]}}, "evidence_ids not a list"),
               ({A(1): {"class_evidence": [{"kind": "nonce", "evidence_ids": [1]}]}}, "evidence_ids not strings"),
               ({A(9): {}}, "node not in graph"),
               ({A(1): {"colour": "red"}}, "unknown field"),
               ({A(1): {"class": "safe"}}, "not a class"),
               ({A(1): {"class": "visible"}}, "differs from the node's class"),
               ({A(1): {"nonce": {"eip155:1": -1}}}, "negative nonce"),
               ({A(1): {"chains_read": [{"chain": "eip155:1"}]}}, "no block or read_utc"),
               ({A(1): {"executed": "3"}}, "executed not int"),
               ({A(1): {"field_evidence": {"threshold": ["ev1"]}}}, "field not on node"),
               ({A(1): {"field_evidence": {"class": "ev1"}}}, "ids not a list")]
        for d, why in bad:
            with self.subTest(why), self.assertRaises(ValueError):
                graph.validate_annotations(d, g)

    def test_pending_and_clone_keys(self):
        """Ruling 5 for the pattern packs: pending_owner, pending_admin, clone_of hold an id, not necessarily a node."""
        g = small()
        for key in ("pending_owner", "pending_admin", "clone_of"):
            graph.validate_annotations({A(2): {key: A(9)}}, g)       # A(9) is no node of the graph
            for bad in ([A(9)], 9, "eip155:01:0x%040x" % 9, "0x%040x" % 9, A(9)[:-1] + "A", None):
                with self.subTest(key, value=bad), self.assertRaises(ValueError):
                    graph.validate_annotations({A(2): {key: bad}}, g)


class Records(unittest.TestCase):
    def test_state_table(self):
        named = {(None, "scanned"): "scan.py", ("scanned", "in-review"): "pack", ("in-review", "rerun-done"): "rerun",
                 ("rerun-done", "reconciled"): "reconcile", ("rerun-done", "in-adjudication"): "reconcile",
                 ("in-adjudication", "reconciled"): "adjudicate --close", ("reconciled", "passed"): "sign",
                 ("passed", "reply-sent"): "mark reply-sent", ("reply-sent", "publishable"): "mark window-closed",
                 ("publishable", "published"): "release", ("published", "changed-since-snapshot"): "mark changed",
                 ("published", "corrected"): "release"}
        for k, cmd in named.items():
            self.assertEqual(graph.STATE_TRANSITIONS[k], cmd)
        self.assertEqual(graph.STATE_TRANSITIONS[("passed", "held")], "mark held")
        self.assertEqual(graph.STATE_TRANSITIONS[("held", "withdrawn")], "mark withdrawn")
        rec = {"row_id": "r1", "versions": []}
        path = [("scanned", "scan.py"), ("in-review", "pack"), ("rerun-done", "rerun"), ("reconciled", "reconcile"),
                ("passed", "sign")]
        for state, cmd in path:
            graph.set_state(rec, "2026-12-07.1", state, cmd)
        self.assertEqual(rec["versions"], [{"version": "2026-12-07.1", "state": "passed"}])
        rec2 = {"row_id": "r2", "versions": [{"version": "v", "state": "scanned"}]}
        with self.assertRaises(ValueError):
            graph.set_state(rec2, "v", "passed", "sign")
        with self.assertRaises(ValueError):
            graph.set_state(rec2, "v", "in-review", "sign")       # right transition, wrong command
        self.assertEqual(rec2["versions"][0]["state"], "scanned")

    def test_record_write_is_atomic_and_lock_released(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r1.json")
            graph.write_atomic(path, "old")
            real_fsync = graph.os.fsync

            def boom(fd):
                raise OSError("killed mid-write")
            graph.os.fsync = boom
            try:
                with self.assertRaises(OSError):
                    with graph.record_lock(d, "r1"):
                        graph.write_atomic(path, "new and longer")
            finally:
                graph.os.fsync = real_fsync
            self.assertEqual(read(path), "old")
            self.assertEqual(sorted(os.listdir(d)), ["r1.json"])       # no lock, no temp file left
            with graph.record_lock(d, "r1"):
                with self.assertRaises(graph.LockedError) as cm:
                    with graph.record_lock(d, "r1"):
                        pass
                self.assertIn(os.path.join(d, "r1.lock"), str(cm.exception))
                graph.write_atomic(path, "new")
            self.assertEqual(read(path), "new")
            self.assertEqual(sorted(os.listdir(d)), ["r1.json"])
            for bad in ("../x", "a/b", "R1", "", "x" * 65):
                with self.subTest(bad), self.assertRaises(ValueError):
                    with graph.record_lock(d, bad):
                        pass


if __name__ == "__main__":
    unittest.main()
