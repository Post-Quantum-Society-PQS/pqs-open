# SPDX-License-Identifier: Apache-2.0
"""A merely stated edge condition is read as no condition (CS 2.1; fix of 7 December)."""
import copy, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "exposure-scanner"))
import graph, routes

A = lambda i: "eip155:1:0x%040x" % i
BASE = {"control_spec": "control-1",
        "nodes": [{"id": A(1), "kind": "account", "status": "resolved", "reasons": [], "gated_powers": [],
                   "label": None, "class": "visible", "delegate": None},
                  {"id": A(2), "kind": "contract", "status": "resolved", "reasons": [], "gated_powers": [],
                   "label": None, "proxy": None, "roles": [], "roles_swept": False}],
        "edges": [{"id": graph.edge_id(A(1), A(2), "acts-as"), "from": A(1), "to": A(2), "power": "acts-as",
                   "via": ["owner()"], "delay_seconds": 0, "delay_is_floor": False, "condition": None,
                   "bound": None, "power_basis": "default", "status": "established",
                   "evidence": [{"kind": "getter", "at": A(2), "signature": "owner()", "value": "0x" + A(1)[-40:]}]}]}


def display(g):
    return routes.results(g, A(2), True)["powers"]["acts-as"]["display"]


class StatedCondition(unittest.TestCase):
    def test_stated_condition_does_not_hide_the_route(self):
        plain = display(BASE)
        g = copy.deepcopy(BASE)
        g["edges"][0]["condition"] = {"kind": "emergency", "seconds": None}
        graph.validate(g)
        self.assertNotIn("no route", plain)
        self.assertEqual(display(g), plain)

    def test_auditor_backed_condition_still_keeps_the_edge_out(self):
        g = copy.deepcopy(BASE)
        g["edges"][0]["condition"] = {"kind": "emergency", "seconds": None}
        g["edges"][0]["evidence"].append({"kind": "auditor", "signer": "test-auditor", "text": "emergency only"})
        g["edges"][0]["power_basis"] = "auditor"
        self.assertNotEqual(display(g), display(BASE))


if __name__ == "__main__":
    unittest.main()
