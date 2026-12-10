# SPDX-License-Identifier: Apache-2.0
import copy
import os
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "exposure-scanner"))

import graph  # noqa: E402
import overrides  # noqa: E402
import routes  # noqa: E402


def a(n):
    return "eip155:1:0x%040x" % n


T, OWNER, OTHER = a(0xa1), a(0xb2), a(0xc3)


def account(nid):
    return {"id": nid, "kind": "account", "status": "resolved", "reasons": [], "label": None,
            "class": "not-seen", "delegate": None}


def edge(frm, to, power, evidence, status, basis="default"):
    return {"id": graph.edge_id(frm, to, power), "from": frm, "to": to, "power": power, "via": [],
            "delay_seconds": 0, "delay_is_floor": False, "condition": None, "bound": None,
            "power_basis": basis, "evidence": evidence, "status": status}


def base_graph():
    target = {"id": T, "kind": "contract", "status": "resolved", "reasons": [], "label": None, "proxy": None}
    owner_item = {"kind": "getter", "at": T, "signature": "owner()", "value": OWNER[9:]}
    g = {"control_spec": "control-1", "nodes": [target, account(OWNER), account(OTHER)],
         "edges": [edge(OWNER, T, "acts-as", [owner_item], "established")]}
    graph.validate(g)
    return g


def asserted_edge():
    return edge(OTHER, T, "upgrade", [{"kind": "documentation", "url": "https://docs.example.test/admin"}], "asserted")


def doc(**kw):
    d = {"row_id": "r99", "add_reasons": [], "add_edges": []}
    d.update(kw)
    return d


def disputed(node=T, source="https://review.example.test/r99"):
    return {"node": node, "code": "disputed", "source": source}


class TestS05(unittest.TestCase):
    def test_remove_edge_rejected(self):
        e = base_graph()["edges"][0]
        for key, val in (("remove_edges", [e["id"]]), ("remove_nodes", [OWNER]), ("replace_edges", [e])):
            with self.assertRaises(ValueError):
                overrides.validate_override(doc(**{key: val}))

    def test_set_none_found_rejected(self):
        for key, val in (("set_result", {"upgrade": "none-found"}), ("results", {"status": "none-found"}),
                         ("status", "none-found")):
            with self.assertRaises(ValueError):
                overrides.validate_override(doc(**{key: val}))

    def test_lower_count_rejected(self):
        for key, val in (("set_count", 1), ("keys", 0), ("limited_roles", ["pause"]), ("add_nodes", [])):
            with self.assertRaises(ValueError):
                overrides.validate_override(doc(**{key: val}))
        # no reason but disputed, no extra field on a reason
        for r in ({"node": T, "code": "read-failed", "source": "https://x.example.test"},
                  {"node": T, "code": "power-not-established", "source": "https://x.example.test"},
                  dict(disputed(), at=OWNER)):
            with self.assertRaises(ValueError):
                overrides.validate_override(doc(add_reasons=[r]))
        for bad in ({"add_reasons": []}, doc(row_id="../x"), doc(add_reasons={}), doc(add_edges=None), []):
            with self.assertRaises(ValueError):
                overrides.validate_override(bad)

    def test_disputed_needs_source(self):
        r = disputed()
        del r["source"]
        for bad in (r, disputed(source=""), disputed(source="javascript:alert(1)"), disputed(source="# x"),
                    disputed(source=None)):
            with self.assertRaises(ValueError):
                overrides.validate_override(doc(add_reasons=[bad]))
        overrides.validate_override(doc(add_reasons=[disputed(source="#ev-1")]))     # CS ruling 18

    def test_asserted_edge_accepted(self):
        g = base_graph()
        d = doc(add_edges=[asserted_edge()])
        overrides.validate_override(d)
        g2 = overrides.apply(g, d)
        graph.validate(g2)
        self.assertIn(asserted_edge(), g2["edges"])
        self.assertEqual(g, base_graph())                               # input not changed
        self.assertEqual(routes.results(g2, T, False), routes.results(g, T, False))

    def test_positive_edge_rejected(self):
        owner_item = {"kind": "getter", "at": T, "signature": "owner()", "value": OTHER[9:]}
        for e in (edge(OTHER, T, "acts-as", [owner_item], "established"),
                  edge(OTHER, T, "acts-as", [owner_item], "asserted"),
                  dict(asserted_edge(), status="established")):
            with self.assertRaises(ValueError):
                overrides.validate_override(doc(add_edges=[e]))

    def test_existing_edge_not_replaced(self):
        g = base_graph()
        doc_item = {"kind": "documentation", "url": "https://docs.example.test/owner"}
        d = doc(add_edges=[edge(OWNER, T, "acts-as", [doc_item], "asserted")])
        overrides.validate_override(d)
        with self.assertRaises(ValueError):
            overrides.apply(g, d)

    def test_disputed_applied(self):
        g = base_graph()
        before = routes.result(g, T, "acts-as", False)
        g2 = overrides.apply(g, doc(add_reasons=[disputed(), disputed()]))
        graph.validate(g2)
        n = next(x for x in g2["nodes"] if x["id"] == T)
        self.assertEqual(n["status"], "not-resolved")
        self.assertEqual(n["reasons"], [{"code": "disputed", "source": "https://review.example.test/r99"}])
        after = routes.result(g2, T, "acts-as", False)
        self.assertNotEqual(after, before)
        self.assertIn("disputed", after["reasons"])
        # a node that is already not-resolved keeps its reasons and gains the new one
        g3 = copy.deepcopy(g)
        g3["nodes"][0].update(status="not-resolved", reasons=[{"code": "read-failed"}])
        g4 = overrides.apply(g3, doc(add_reasons=[disputed()]))
        self.assertEqual([r["code"] for r in g4["nodes"][0]["reasons"]], ["read-failed", "disputed"])
        with self.assertRaises(ValueError):
            overrides.apply(g, doc(add_reasons=[disputed(node=a(0xdd))]))


if __name__ == "__main__":
    unittest.main()
