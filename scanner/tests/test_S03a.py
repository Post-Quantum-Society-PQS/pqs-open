# SPDX-License-Identifier: Apache-2.0
"""The power test by simulated calls (exposure-scanner/powertest.py; package S03a). No network: a fake chain answers per
sender."""
import copy
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import graph  # noqa: E402
import powertest  # noqa: E402
from classify import keccak256, sel, word  # noqa: E402

SPEC = graph.load_spec()
BLOCK, BLOCK_HASH = 1000, "0x" + "ab" * 32
P = "eip155:1:"
TOKEN, OWNER, MINTER, ADMIN = ("0x" + c * 40 for c in "1234")
DEAD, ALT = powertest.CONTRAST, powertest.CONTRAST_ALT
TRUE, FALSE, EMPTY = "0x" + "0" * 63 + "1", "0x" + "0" * 64, "0x"


class FakeChain:
    """answers: {(to, from, calldata): result}; any call not listed reverts (None). Pinned-block reads only."""

    def __init__(self, answers, storage=None):
        self.answers, self.storage, self.sent = answers, storage or {}, []

    def send(self, items):
        out = []
        for method, params in items:
            self.sent.append((method, params))
            assert params[-1] == hex(BLOCK), "every read is pinned to the block"
            if method == "eth_call":
                c = params[0]
                out.append(self.answers.get((c["to"], c["from"], c["data"])))
            elif method == "eth_getStorageAt":
                out.append(self.storage.get((params[0], params[1]), "0x" + "0" * 64))
            else:
                raise AssertionError(method)
        return out


def data(signature, *args):
    return sel(signature) + "".join(word(a) for a in args)


def node(addr, kind="contract", **fields):
    n = {"id": P + addr, "kind": kind, "status": "resolved", "reasons": [], "label": None, "proxy": None,
         "roles": [], "roles_swept": False}
    n.update(fields)
    return n


def default_edge(frm, to, power, item):
    return {"id": graph.edge_id(P + frm, P + to, power), "from": P + frm, "to": P + to, "power": power,
            "via": [item.get("signature") or item.get("role")], "delay_seconds": 0, "delay_is_floor": False,
            "condition": None, "bound": None, "power_basis": "default", "evidence": [item], "status": "established"}


def owner_graph():
    owner_item = {"kind": "getter", "at": P + TOKEN, "signature": "owner()", "value": OWNER}
    minter_item = {"kind": "role-check", "at": P + TOKEN, "role": "MINTER_ROLE", "signature": "hasRole(bytes32,address)"}
    return {"control_spec": "control-1",
            "nodes": [node(TOKEN), node(OWNER), node(MINTER)],
            "edges": [default_edge(OWNER, TOKEN, "acts-as", owner_item),
                      default_edge(MINTER, TOKEN, "mint", minter_item)]}


def run(answers, g=None, spec=SPEC, extra=()):
    return powertest.test_powers(FakeChain(answers), g or owner_graph(), P + TOKEN, spec, BLOCK, BLOCK_HASH, extra)


def edges_by(result):
    return {(e["from"], e["power"]): e for e in result["edges"]}


class PowerTest(unittest.TestCase):
    def test_mint_role_on_owner_contract(self):
        mint = data("mint(address,uint256)", DEAD, 1)
        out = run({(TOKEN, MINTER, mint): EMPTY})
        e = edges_by(out)[(P + MINTER, "mint")]
        self.assertEqual((e["power_basis"], e["status"]), ("simulated", "established"))
        item = e["evidence"][-1]
        self.assertEqual((item["signature"], item["args"], item["from"], item["contrast_from"]),
                         ("mint(address,uint256)", [DEAD, "1"], P + MINTER, DEAD))
        self.assertEqual(item["kind"], "simulated-call")
        self.assertEqual([x["kind"] for x in e["evidence"]], ["role-check", "simulated-call"])  # one edge per power
        g = owner_graph()
        g["edges"] = sorted([x for x in g["edges"] if x["id"] != e["id"]] + out["edges"], key=lambda x: x["id"])
        graph.validate(g, SPEC)  # a CS graph with the new edge, status computed from fit
        self.assertEqual(out["passing"]["mint(address,uint256)"], [P + MINTER])
        # passes from the contrast too: no separation, no edge
        out = run({(TOKEN, MINTER, mint): EMPTY, (TOKEN, DEAD, mint): EMPTY})
        self.assertNotIn((P + MINTER, "mint"), edges_by(out))
        self.assertEqual(out["passing"]["mint(address,uint256)"], [])

    def test_admin_named_role_is_parameter(self):
        spec = copy.deepcopy(SPEC)   # made-up fee setter: the real dictionary has no `parameter` function
        spec["probes"]["functions"].append({"signature": "setFee(uint256)", "selector": sel("setFee(uint256)"),
                                            "power": "parameter", "args": ["1"], "alternates": [], "source": "test"})
        g = owner_graph()
        item = {"kind": "role-check", "at": P + TOKEN, "role": "ADMIN_ROLE", "signature": "hasRole(bytes32,address)"}
        g["nodes"].append(node(ADMIN))
        g["edges"].append(default_edge(ADMIN, TOKEN, "acts-as", item))
        out = run({(TOKEN, ADMIN, data("setFee(uint256)", 1)): EMPTY}, g, spec)
        self.assertEqual([(e["from"], e["power"]) for e in out["edges"]], [(P + ADMIN, "parameter")])

    def test_owner_without_passing_upgrade(self):
        impl = "0x" + "9" * 40
        storage = {(TOKEN, "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"): "0x" + word(impl)}
        chain = FakeChain({}, storage)
        g = owner_graph()
        before = copy.deepcopy(g)
        out = powertest.test_powers(chain, g, P + TOKEN, SPEC, BLOCK, BLOCK_HASH)
        self.assertEqual(out["edges"], [])
        self.assertEqual(g, before)  # the owner's default edge is left as it is
        tried = [p[0]["data"] for m, p in chain.sent if m == "eth_call" and p[0]["from"] == OWNER]
        self.assertIn(data("upgradeTo(address)", impl), tried)   # $implementation read from the slot

    def test_contrast_switch(self):
        self.assertEqual(powertest.contrast_for(P + TOKEN, {P + OWNER}), DEAD)
        self.assertEqual(powertest.contrast_for(P + TOKEN, {P + DEAD, P + OWNER}), ALT)
        self.assertEqual(powertest.contrast_for(TOKEN, {"0x000000000000000000000000000000000000dEaD"}), ALT)
        g = owner_graph()
        g["nodes"].append(node(DEAD, "account", **{"class": "not-seen", "delegate": None}))
        g["edges"].append(default_edge(DEAD, TOKEN, "acts-as", dict(g["edges"][0]["evidence"][0], value=DEAD)))
        out = run({(TOKEN, DEAD, data("pause()")): EMPTY, (TOKEN, OWNER, data("pause()")): EMPTY}, g)
        # R2-FLOOR F3: 0x…dead is keyless, never a sender, but as a holder it still moves the contrast to ALT
        self.assertNotIn((P + DEAD, "pause"), edges_by(out))
        self.assertEqual(edges_by(out)[(P + OWNER, "pause")]["evidence"][0]["contrast_from"], ALT)

    def test_alternates_tried_in_order(self):
        out = run({(TOKEN, OWNER, data("unpause()")): EMPTY})
        item = edges_by(out)[(P + OWNER, "pause")]["evidence"][0]
        self.assertEqual(item["signature"], "unpause()")
        # pause() separates: the alternate is never needed
        out = run({(TOKEN, OWNER, data("pause()")): EMPTY, (TOKEN, OWNER, data("unpause()")): EMPTY})
        self.assertEqual(edges_by(out)[(P + OWNER, "pause")]["evidence"][0]["signature"], "pause()")
        # pause() passes from both senders: not separated, and unpause() is not tried for it
        # (alternates are only for both reverting); pause(string) still reaches its own alternate unpause()
        out = run({(TOKEN, OWNER, data("pause()")): EMPTY, (TOKEN, DEAD, data("pause()")): EMPTY,
                   (TOKEN, OWNER, data("unpause()")): EMPTY})
        self.assertEqual(out["passing"]["pause()"], [])
        self.assertEqual(out["passing"]["pause(string)"], [P + OWNER])

    def test_bool_false_is_not_a_pass(self):
        rely = data("rely(address)", DEAD)
        self.assertNotIn((P + OWNER, "grant-roles"), edges_by(run({(TOKEN, OWNER, rely): FALSE})))
        self.assertIn((P + OWNER, "grant-roles"), edges_by(run({(TOKEN, OWNER, rely): TRUE})))
        self.assertIn((P + OWNER, "grant-roles"), edges_by(run({(TOKEN, OWNER, rely): TRUE, (TOKEN, DEAD, rely): FALSE})))

    def test_senders_include_self_and_list_fields(self):
        m1, m2, c = ("eip155:1:0x" + ch * 40 for ch in "abc")
        g = {"control_spec": "control-1", "nodes": [node(TOKEN, "timelock", proposers=[m1], executors=[m2],
                                                         admins=[], cancellers=[c], classical=None)],
             "edges": owner_graph()["edges"]}
        s = powertest.senders(g, P + TOKEN, ["0x" + "d" * 40])
        self.assertEqual(s, sorted({P + TOKEN, m1, m2, c, P + OWNER, P + MINTER, P + "0x" + "d" * 40}))
        # a pass from T itself is recorded for S03b but makes no edge into T from T
        out = run({(TOKEN, TOKEN, data("pause()")): EMPTY})
        self.assertEqual(out["edges"], [])
        self.assertEqual(out["passing"]["pause()"], [P + TOKEN])

    def test_second_contrast_adds_disputed(self):
        second = powertest.second_contrast(BLOCK_HASH, P + TOKEN)
        expect = "0x" + keccak256(bytes.fromhex("ab" * 32) + bytes.fromhex(TOKEN[2:]))[12:].hex()
        self.assertEqual(second, expect)
        pause = data("pause()")
        out = run({(TOKEN, OWNER, pause): EMPTY})
        self.assertEqual(out["disputed"], [])
        out = run({(TOKEN, OWNER, pause): EMPTY, (TOKEN, second, pause): EMPTY})
        self.assertIn((P + OWNER, "pause"), edges_by(out))        # the CS item stays positive
        self.assertEqual(len(out["disputed"]), 1)
        self.assertEqual(out["disputed"][0]["code"], "disputed")
        rid = out["disputed"][0]["source"][1:]
        self.assertEqual(out["disputed"][0]["source"], "#" + rid)            # CS ruling 18
        self.assertIn(rid, [r["id"] for r in out["evidence"]])
        g = owner_graph()
        g["nodes"][0]["reasons"] = out["disputed"]
        g["nodes"][0]["status"] = "not-resolved"
        g["edges"] = sorted([x for x in g["edges"] if x["id"] not in {e["id"] for e in out["edges"]}] + out["edges"],
                            key=lambda x: x["id"])
        graph.validate(g, SPEC)   # waits on graph.py accepting "#<id>" (ruling 18)

    def test_every_simulation_has_argv(self):
        out = run({(TOKEN, OWNER, data("pause()")): EMPTY,
                   (TOKEN, MINTER, data("mint(address,uint256)", DEAD, 1)): EMPTY})
        self.assertTrue(out["evidence"])
        cited = set()
        for rec in out["evidence"]:
            a = rec["argv"]
            self.assertEqual(a[:2], ["cast", "call"])
            self.assertEqual(a[a.index("-b") + 1], str(BLOCK))
            self.assertEqual(a[a.index("-r") + 1], "$RPC_1")
            self.assertIn("--from", a)
            self.assertTrue(all(x.startswith("0x") and x == x.lower() for x in (a[2], a[a.index("--from") + 1])))
            cited.update(rec["supports"])
        self.assertEqual(cited, {e["id"] for e in out["edges"]})
        self.assertEqual(powertest.argv_call(TOKEN, "pause()", [], OWNER, BLOCK),
                         ["cast", "call", TOKEN, "pause()", "--from", OWNER, "-b", str(BLOCK), "-r", "$RPC_1"])

    def test_abi_string_and_bytes(self):
        w = lambda n: "%064x" % n  # noqa: E731
        self.assertEqual(powertest._encode("pause(string)", [""]), sel("pause(string)") + w(0x20) + w(0))
        self.assertEqual(powertest._encode("pause(string)", ["ab"]),
                         sel("pause(string)") + w(0x20) + w(2) + "6162" + "0" * 60)
        impl = "0x" + "9" * 40
        self.assertEqual(powertest._encode("upgradeToAndCall(address,bytes)", [impl, "0x"]),
                         sel("upgradeToAndCall(address,bytes)") + "0" * 24 + "9" * 40 + w(0x40) + w(0))
        self.assertEqual(powertest._encode("upgradeToAndCall(address,bytes)", [impl, "0x1234"]),
                         sel("upgradeToAndCall(address,bytes)") + "0" * 24 + "9" * 40 + w(0x40) + w(2)
                         + "1234" + "0" * 60)

    def test_zero_address_is_never_a_sender(self):
        zero = powertest.ZERO
        g = owner_graph()   # owner() returned the zero address: a renounced owner
        g["nodes"].append(node(zero, "account", **{"class": "not-seen", "delegate": None}))
        g["edges"][0] = default_edge(zero, TOKEN, "acts-as", dict(g["edges"][0]["evidence"][0], value=zero))
        self.assertNotIn(P + zero, powertest.senders(g, P + TOKEN, [zero, P + zero]))
        chain = FakeChain({(TOKEN, zero, data("pause()")): EMPTY})
        out = powertest.test_powers(chain, g, P + TOKEN, SPEC, BLOCK, BLOCK_HASH, [zero])
        self.assertEqual(out["edges"], [])
        self.assertFalse([p for m, p in chain.sent if m == "eth_call" and p[0]["from"] == zero])

    def test_malformed_senders_dropped(self):
        bad = ["0x0", "0x", "0x" + "5" * 39, "0x" + "5" * 41, "0x" + "A" * 40, "eip155:1:0x0"]
        self.assertEqual(powertest.senders(owner_graph(), P + TOKEN, bad), sorted([P + MINTER, P + OWNER, P + TOKEN]))
        answers = {(TOKEN, _bare, data("pause()")): EMPTY for _bare in ("0x0", "0x", "0x" + "5" * 39, "0x" + "5" * 41,
                                                                        "0x" + "a" * 40)}
        chain = FakeChain(answers)
        out = powertest.test_powers(chain, owner_graph(), P + TOKEN, SPEC, BLOCK, BLOCK_HASH, bad)
        self.assertEqual(out["edges"], [])
        froms = {p[0]["from"] for m, p in chain.sent if m == "eth_call"}
        self.assertFalse(froms & set(answers_from := [k[1] for k in answers]), answers_from)

    def test_bad_chain_answer_raises(self):
        for bad in ({"error": "x"}, 1, "zz", "0xzz"):
            with self.assertRaises(powertest.RpcError):
                run({(TOKEN, OWNER, data("pause()")): bad})

    def test_other_chain_sender_skipped(self):
        other = "eip155:10:" + OWNER
        g = owner_graph()
        g["nodes"].append(dict(node(OWNER), id=other))
        kept = dict(default_edge(OWNER, TOKEN, "pause", {"kind": "getter", "at": P + TOKEN, "signature": "pauser()",
                                                        "value": OWNER}), **{"from": other})
        kept["id"] = graph.edge_id(other, P + TOKEN, "pause")
        g["edges"] = [kept]
        chain = FakeChain({(TOKEN, OWNER, data("pause()")): EMPTY})
        out = powertest.test_powers(chain, g, P + TOKEN, SPEC, BLOCK, BLOCK_HASH)
        self.assertEqual(out["edges"], [])
        self.assertFalse([p for m, p in chain.sent if m == "eth_call" and p[0]["from"] == OWNER])
        self.assertEqual(g["edges"], [kept])

    def test_fill_args(self):
        self.assertEqual(powertest.fill_args(["$dead", "1", "0x"], {"dead": DEAD}), [DEAD, "1", "0x"])
        with self.assertRaises(KeyError):
            powertest.fill_args(["$proxy"], {})


if __name__ == "__main__":
    unittest.main()
