# SPDX-License-Identifier: Apache-2.0
"""Pattern pack D: patterns 6, 24 and 32 (package S06d). Made-up graphs and addresses; a fake chain, no network."""
import copy
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import graph  # noqa: E402
import powertest  # noqa: E402
import routes  # noqa: E402
from rpc import RpcError  # noqa: E402
from classify import keccak256, sel, word  # noqa: E402

_spec = importlib.util.spec_from_file_location("pack_d", os.path.join(ROOT, "exposure-scanner", "patterns", "pack_d.py"))
pack_d = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pack_d)
PATTERNS = pack_d.PATTERNS

SPEC = graph.load_spec()
BLOCK, BLOCK_HASH = 1000, "0x" + "ab" * 32
P = "eip155:1:"
(DIAMOND, ADMIN, CTM, HANDLER, BOARD, TARGET, REGISTRY, KEY, PROVIDER, CONFIG, COUNCIL, M1, M2, M3) = (
    "0x" + c * 40 for c in "123456789abcde")
DEAD = powertest.CONTRAST
TRUE, EMPTY = "0x" + "0" * 63 + "1", "0x"


class FakeChain:
    """answers: {(to, from or None, calldata): result}; any call not listed reverts (None)."""

    def __init__(self, answers, code=None):
        self.answers, self.code, self.sent = answers, code or {}, []

    def send(self, items):
        out = []
        for method, params in items:
            self.sent.append((method, params))
            assert params[-1] == hex(BLOCK), "every read is pinned to the block"
            if method == "eth_call":
                c = params[0]
                r = self.answers.get((c["to"], c.get("from"), c["data"]))
                if isinstance(r, Exception):
                    raise r                     # a read that failed on every endpoint
                out.append(r)
            elif method == "eth_getStorageAt":
                out.append("0x" + "0" * 64)
            elif method == "eth_getCode":
                out.append(self.code.get(params[0], "0x"))
            else:
                raise AssertionError(method)
        return out


def data(signature, *args):
    return sel(signature) + "".join(word(a) for a in args)


def ret(addr_or_int):
    return "0x" + word(addr_or_int)


def node(addr, kind="contract", **fields):
    n = {"id": P + addr, "kind": kind, "status": "resolved", "reasons": [], "label": None}
    if kind == "contract":
        n.update(proxy=None)
    if kind == "account":
        n.update({"class": "visible", "delegate": None})
    n.update(fields)
    return n


def ctx(chain, at, nodes, spec=SPEC):
    return {"chain": chain, "block": BLOCK, "block_hash": BLOCK_HASH, "node_id": P + at, "address": at,
            "graph": {"control_spec": "control-1", "nodes": nodes, "edges": []}, "spec": spec, "logs": None,
            "candidates": [], "powertest": powertest}


def doc(c, em, extra_nodes=(), extra_edges=()):
    """The emission put into a graph document: emission nodes replace nodes of the same id."""
    nodes = {n["id"]: n for n in c["graph"]["nodes"] + list(extra_nodes)}
    nodes.update({n["id"]: n for n in em["nodes"]})
    g = {"control_spec": "control-1", "nodes": sorted(nodes.values(), key=lambda n: n["id"]),
         "edges": sorted(list(em["edges"]) + list(extra_edges), key=lambda e: e["id"])}
    graph.validate(g, c["spec"])
    return g


def by(em):
    return {(e["from"], e["to"], e["power"]): e for e in em["edges"]}


def check_shape(t, em):
    t.assertEqual(sorted(em), ["annotations", "edges", "evidence", "gated_powers", "nodes", "requests"])
    for rec in em["evidence"]:
        t.assertEqual(rec["argv"][:2], ["cast", rec["argv"][1]])
        t.assertIn("$RPC_1", rec["argv"])
        t.assertIn(str(BLOCK), rec["argv"])
    for e in em["edges"]:
        for x in e["evidence"]:
            t.assertNotIn("commands", x)
            for k in ("at", "from", "registry"):
                if k in x:
                    t.assertEqual(x[k], x[k].lower())


class PackD(unittest.TestCase):
    def test_keys(self):
        self.assertEqual(sorted(PATTERNS), [6, 24, 32])

    def test_no_trigger_returns_none(self):
        c = ctx(FakeChain({}), TARGET, [node(TARGET)])
        for n in (6, 24, 32):
            self.assertIsNone(PATTERNS[n](c), n)

    # ------------------------------------------------------------------ pattern 32
    def _registry_ctx(self, getter="superchainConfig()", spec=SPEC):
        chain = FakeChain({(TARGET, None, data(getter)): ret(REGISTRY)})
        return ctx(chain, TARGET, [node(TARGET), node(REGISTRY), node(KEY, "account")], spec)

    def test_registry_link_reaches_target(self):
        c = self._registry_ctx()
        em = PATTERNS[32](c)
        check_shape(self, em)
        e = by(em)[(P + REGISTRY, P + TARGET, "pause")]
        self.assertEqual((e["status"], e["power_basis"]), ("established", "standard"))
        link = [x for x in e["evidence"] if x["kind"] == "registry-link"][0]
        self.assertEqual(link, {"kind": "registry-link", "at": P + TARGET, "getter": "superchainConfig()",
                                "registry": P + REGISTRY, "registry_power": "pause"})
        # a 1-key holder of pause on the registry, by a simulated pause()
        item = {"kind": "simulated-call", "at": P + REGISTRY, "signature": "pause()", "args": [],
                "from": P + KEY, "contrast_from": DEAD}
        holder = {"id": graph.edge_id(P + KEY, P + REGISTRY, "pause"), "from": P + KEY, "to": P + REGISTRY,
                  "power": "pause", "via": ["pause()"], "delay_seconds": 0, "delay_is_floor": False,
                  "condition": None, "bound": None, "power_basis": "simulated", "evidence": [item],
                  "status": "established"}
        g = doc(c, em, extra_edges=[holder])
        ways = routes.ways(g, P + TARGET, "pause", False)
        self.assertIn([P + KEY], [w["keys"] for w in ways if not w["reasons"]])
        res = routes.result(g, P + TARGET, "pause", count_default=False)
        self.assertEqual((res["status"], res["display"]), ("count", "1 key"))

    def test_unlisted_getter_asserted(self):
        chain = FakeChain({(TARGET, None, data("ADDRESSES_PROVIDER()")): ret(PROVIDER),
                           (PROVIDER, None, data("getPoolConfigurator()")): ret(CONFIG)})
        c = ctx(chain, TARGET, [node(TARGET), node(PROVIDER), node(CONFIG)])
        em = PATTERNS[32](c)
        check_shape(self, em)
        e = by(em)[(P + CONFIG, P + TARGET, "pause")]          # a two-hop getter path: never established
        self.assertEqual((e["status"], e["power_basis"]), ("asserted", "default"))
        self.assertEqual([x["kind"] for x in e["evidence"]], ["registry-link"])
        self.assertIn("Q-5", em["requests"])
        g = doc(c, em)
        res = routes.result(g, P + TARGET, "pause", count_default=False)
        self.assertNotIn(e["id"], sum((w["passed"] for w in routes.ways(g, P + TARGET, "pause", False)), []))
        self.assertNotEqual(res["status"], "count")
        # the one-hop chain-manager getter: the link item is unlisted (Q-9); the edge rests on the getter only
        chain = FakeChain({(TARGET, None, data("getChainTypeManager()")): ret(CTM)})
        c = ctx(chain, TARGET, [node(TARGET), node(CTM)])
        em = PATTERNS[32](c)
        e = by(em)[(P + CTM, P + TARGET, "upgrade")]
        self.assertEqual((e["status"], e["power_basis"]), ("established", "default"))
        link = [x for x in e["evidence"] if x["kind"] == "registry-link"][0]
        self.assertFalse(graph.fits(link, e, {n["id"]: n for n in c["graph"]["nodes"]}, SPEC, False))
        self.assertIn("Q-9", em["requests"])
        doc(c, em)

    def test_p32_registry_power_on_item(self):
        em = PATTERNS[32](self._registry_ctx("pauserRegistry()"))
        link = [x for x in by(em)[(P + REGISTRY, P + TARGET, "pause")]["evidence"] if x["kind"] == "registry-link"][0]
        self.assertEqual(link["registry_power"], "pause")
        # a list entry whose registry_power differs from the edge power: the item carries the list's value
        spec = copy.deepcopy(SPEC)
        spec["registry_links"]["items"][1]["registry_power"] = "parameter"
        c = self._registry_ctx("pauserRegistry()", spec)
        em = PATTERNS[32](c)
        e = by(em)[(P + REGISTRY, P + TARGET, "pause")]
        link = [x for x in e["evidence"] if x["kind"] == "registry-link"][0]
        self.assertEqual((e["power"], link["registry_power"], e["status"]), ("pause", "parameter", "established"))
        g = doc(c, em)
        link["registry_power"] = "pause"                        # disagrees with the list: refused
        with self.assertRaises(ValueError):
            graph.validate(g, spec)

    # ------------------------------------------------------------------ pattern 6
    def test_p6_chain_admin_simulated_only(self):
        answers = {(DIAMOND, None, data("getChainTypeManager()")): ret(CTM),
                   (DIAMOND, None, data("getAdmin()")): ret(ADMIN),
                   (DIAMOND, ADMIN, data("pause()")): EMPTY,       # pause passes from the admin only
                   (CTM, None, data("owner()")): ret(KEY)}
        c = ctx(FakeChain(answers), DIAMOND, [node(DIAMOND), node(ADMIN, "account"), node(CTM), node(KEY, "account")])
        em = PATTERNS[6](c)
        check_shape(self, em)
        edges = by(em)
        admin = {k[2]: e for k, e in edges.items() if k[0] == P + ADMIN}
        self.assertEqual(sorted(admin), ["acts-as", "pause"])
        self.assertNotIn("upgrade", admin)
        self.assertEqual(admin["pause"]["power_basis"], "simulated")
        self.assertEqual(admin["acts-as"]["power_basis"], "default")   # the getAdmin() probe hit (CS 2.3)
        self.assertEqual(edges[(P + CTM, P + DIAMOND, "upgrade")]["power_basis"], "default")
        self.assertTrue(any(r["supports"] == [admin["pause"]["id"]] for r in em["evidence"]))
        g = doc(c, em)
        up = routes.result(g, P + DIAMOND, "upgrade", count_default=False)
        self.assertEqual(up["status"], "not-resolved")
        self.assertIn("power-not-established", up["reasons"])
        self.assertEqual(routes.result(g, P + DIAMOND, "pause", count_default=False)["display"], "1 key")

    def test_p6_board_until_dictionary_entry(self):
        chain = FakeChain({(HANDLER, None, data("emergencyUpgradeBoard()")): ret(BOARD)})
        c = ctx(chain, HANDLER, [node(HANDLER), node(BOARD)])
        em = PATTERNS[6](c)
        e = by(em)[(P + BOARD, P + HANDLER, "upgrade")]
        self.assertEqual((e["power_basis"], e["status"]), ("default", "established"))
        self.assertIn("Q-11", em["requests"])
        doc(c, em)

    # ------------------------------------------------------------------ pattern 24
    def _council(self, threshold=True, code=None):
        answers = {(COUNCIL, None, data("members(uint256)", i)): ret(m) for i, m in enumerate((M1, M2, M3))}
        if threshold:
            answers[(COUNCIL, None, data("EIP1271_THRESHOLD()"))] = ret(2)
        chain = FakeChain(answers, {COUNCIL: code} if code else None)
        return ctx(chain, COUNCIL, [node(COUNCIL)] + [node(m, "account") for m in (M1, M2, M3)])

    def test_p24_quorum_rule(self):
        c = self._council()
        em = PATTERNS[24](c)
        check_shape(self, em)
        q = em["nodes"][0]
        self.assertEqual((q["kind"], q["rule"], q["threshold"], q["rule_basis"], q["members_complete"]),
                         ("quorum", "k-of-n", 2, "read", False))   # X-02 (A8/A6): was True
        self.assertEqual(q["members"], [P + M1, P + M2, P + M3])
        self.assertFalse(q.get("rule_evidence"))
        self.assertEqual(em["edges"], [])                         # members are a field: no edge
        g = doc(c, em)
        graph.validate_annotations(em["annotations"], g)
        self.assertEqual(routes.result(g, P + COUNCIL, "acts-as", count_default=False)["display"],
                         "at most 2 keys; not resolved: members-not-enumerable")   # X-02: was "2 keys"

        # no threshold getter: from verified source with a recorded bytecode match
        code = "0x6001600055"
        h = "0x" + keccak256(bytes.fromhex(code[2:])).hex()
        url = "https://example.org/made-up/Council.sol"
        old = dict(pack_d.SOURCE_RULES)
        pack_d.SOURCE_RULES[h] = {"threshold": 3, "url": url}
        try:
            c = self._council(threshold=False, code=code)
            q = PATTERNS[24](c)["nodes"][0]
        finally:
            pack_d.SOURCE_RULES.clear()
            pack_d.SOURCE_RULES.update(old)
        self.assertEqual((q["threshold"], q["rule_basis"]), (3, "source"))
        self.assertEqual(q["rule_evidence"], [{"kind": "source-code", "at": P + COUNCIL, "url": url,
                                               "bytecode_match": True}])
        g = doc(c, {"nodes": [q], "edges": []})
        self.assertIn("rule from verified source", routes.result(g, P + COUNCIL, "acts-as", count_default=False)["flags"])

        # neither: not resolved, rule-not-established
        c = self._council(threshold=False)
        q = PATTERNS[24](c)["nodes"][0]
        self.assertEqual((q["status"], [r["code"] for r in q["reasons"]]), ("not-resolved", ["rule-not-established"]))
        doc(c, {"nodes": [q], "edges": []})

    def test_p24_empty_answers_are_no_list(self):
        """Pilot 9 Dec: a fallback that answers '0x' to every call is no quorum (no node, no rule doubt);
        an empty answer after real members still stops the list incomplete, as before."""
        an = {(COUNCIL, None, data("members(uint256)", i)): EMPTY for i in range(3)}
        self.assertIsNone(PATTERNS[24](ctx(FakeChain(an), COUNCIL, [node(COUNCIL)])))
        an = self._council_answers({}, (M1,))
        an[(COUNCIL, None, data("members(uint256)", 1))] = EMPTY
        q = PATTERNS[24](ctx(FakeChain(an), COUNCIL, [node(COUNCIL), node(M1, "account")]))["nodes"][0]
        self.assertEqual((q["members"], q["members_complete"], q["status"]), ([P + M1], False, "not-resolved"))

    # ------------------------------------------------------------------ review fixes (rulings 10 to 13)
    def _council_answers(self, thresholds, members=(M1, M2, M3)):
        an = {(COUNCIL, None, data(sig)): ret(v) for sig, v in thresholds.items()}
        an.update({(COUNCIL, None, data("members(uint256)", i)): ret(m) for i, m in enumerate(members)})
        return an

    def _run24(self, answers, members=(M1, M2, M3), code=None):
        c = ctx(FakeChain(answers, {COUNCIL: code} if code else None), COUNCIL,
                [node(COUNCIL)] + [node(m, "account") for m in members])
        em = PATTERNS[24](c)
        return c, em, em["nodes"][0], doc(c, em)

    def test_r10_every_threshold_getter_read(self):
        c, em, q, g = self._run24(self._council_answers({"EIP1271_THRESHOLD()": 2}))
        read = {p[0]["data"] for m, p in c["chain"].sent if m == "eth_call"}
        for sig in pack_d.THRESHOLD_GETTERS:
            self.assertIn(data(sig), read, sig)
        self.assertIn("softFreezeThreshold()", pack_d.THRESHOLD_GETTERS)

    def test_r10_thresholds_differ_lowest_not_resolved(self):
        ms = ["0x%040x" % (0x100 + i) for i in range(9)]
        c, em, q, g = self._run24(self._council_answers({"EIP1271_THRESHOLD()": 6, "softFreezeThreshold()": 3}, ms), ms)
        self.assertEqual((q["threshold"], q["rule_basis"], q["status"]), (3, "read", "not-resolved"))
        self.assertEqual([r["code"] for r in q["reasons"]], ["rule-not-established"])
        ids = {r["id"] for r in em["evidence"] if r["argv"][3] in ("EIP1271_THRESHOLD()", "softFreezeThreshold()")}
        self.assertEqual(set(em["annotations"][P + COUNCIL]["field_evidence"]["threshold"]), ids)
        self.assertEqual(len(ids), 2)
        self.assertNotEqual(routes.result(g, P + COUNCIL, "acts-as", count_default=False)["status"], "count")

    def test_r10_same_values_resolved(self):
        c, em, q, g = self._run24(self._council_answers({"EIP1271_THRESHOLD()": 2, "HARD_FREEZE_THRESHOLD()": 2}))
        self.assertEqual((q["threshold"], q["rule_basis"], q["status"]), (2, "read", "resolved"))
        self.assertEqual(len(em["annotations"][P + COUNCIL]["field_evidence"]["threshold"]), 2)

    def test_r10_source_rule_lowest_over_actions(self):
        code = "0x6001600055"
        h = "0x" + keccak256(bytes.fromhex(code[2:])).hex()
        pack_d.SOURCE_RULES[h] = {"threshold": 2, "url": "https://example.org/made-up/Council.sol"}
        try:
            c, em, q, g = self._run24(self._council_answers({"EIP1271_THRESHOLD()": 3, "softFreezeThreshold()": 2}),
                                      code=code)
        finally:
            pack_d.SOURCE_RULES.pop(h)
        self.assertEqual((q["threshold"], q["rule_basis"], q["status"]), (2, "source", "resolved"))

    def test_r11_threshold_does_not_fit(self):
        huge = {(COUNCIL, None, data("EIP1271_THRESHOLD()")): "0x" + "f" * 64}
        for extra in ({}, {(COUNCIL, None, data("members(uint256)", 2)): "0x" + "ff" * 32}):
            an = dict(huge)
            an.update({(COUNCIL, None, data("members(uint256)", i)): ret(m) for i, m in enumerate((M1, M2))})
            an.update(extra)
            c, em, q, g = self._run24(an, (M1, M2))
            self.assertNotIn("threshold", q)
            self.assertEqual((q["status"], [r["code"] for r in q["reasons"]]), ("not-resolved", ["unknown-interface"]))

    def test_threshold_above_complete_members(self):
        c, em, q, g = self._run24(self._council_answers({"EIP1271_THRESHOLD()": 5}))
        self.assertNotIn("threshold", q)
        self.assertEqual([r["code"] for r in q["reasons"]], ["unknown-interface"])
        self.assertNotIn("threshold", em["annotations"][P + COUNCIL]["field_evidence"])

    def test_r12_member_is_the_council(self):
        an = self._council_answers({"EIP1271_THRESHOLD()": 1}, (M1, COUNCIL, M2))
        c, em, q, g = self._run24(an, (M1, M2))
        self.assertEqual((q["members"], q["members_complete"], q["status"]), ([P + M1], False, "not-resolved"))
        self.assertNotEqual(routes.result(g, P + COUNCIL, "acts-as", count_default=False)["status"], "none-found")

    def test_member_deduplicated(self):
        c, em, q, g = self._run24(self._council_answers({"EIP1271_THRESHOLD()": 1}, (M1, M1, M2)), (M1, M2))
        self.assertEqual((q["members"], q["members_complete"]), ([P + M1, P + M2], False))   # X-02: was True

    def test_malformed_member_stops_the_list(self):
        an = self._council_answers({"EIP1271_THRESHOLD()": 1}, (M1, M2, M3))
        an[(COUNCIL, None, data("members(uint256)", 1))] = "0x" + "01" * 32       # high bytes set: not an address
        c, em, q, g = self._run24(an)
        self.assertEqual((q["members"], q["members_complete"]), ([P + M1], False))
        self.assertNotIn(data("members(uint256)", 2), [p[0]["data"] for m, p in c["chain"].sent if m == "eth_call"])

    def test_r12_getter_names_the_node_itself(self):
        c = ctx(FakeChain({(DIAMOND, None, data("getChainTypeManager()")): ret(DIAMOND)}), DIAMOND, [node(DIAMOND)])
        em = PATTERNS[6](c)
        self.assertEqual([e for e in em["edges"] if e["from"] == e["to"]], [])
        self.assertEqual([(n["id"], n["status"]) for n in em["nodes"]], [(P + DIAMOND, "not-resolved")])
        doc(c, em)

    def test_r13_malformed_answers(self):
        for bad in ("0x" + "zz" * 32, 7):                       # not hex, not a string: an endpoint fault (ruling 23)
            c = ctx(FakeChain({(DIAMOND, None, data("getChainTypeManager()")): bad}), DIAMOND, [node(DIAMOND)])
            with self.assertRaises(RpcError):
                PATTERNS[6](c)
        for bad in ("0x" + "ab" * 31, "0x01" + "0" * 22 + CTM[2:]):   # short, high byte: malformed (ruling 13)
            c = ctx(FakeChain({(DIAMOND, None, data("getChainTypeManager()")): bad}), DIAMOND, [node(DIAMOND)])
            em = PATTERNS[6](c)
            self.assertEqual(em["edges"], [], bad)
            self.assertEqual(em["nodes"][0]["reasons"], [{"code": "unknown-interface"}])
            doc(c, em)
        long_answer = ret(CTM) + "00" * 32                                       # two words: the first is decoded
        c = ctx(FakeChain({(DIAMOND, None, data("getChainTypeManager()")): long_answer}), DIAMOND,
                [node(DIAMOND), node(CTM)])
        self.assertIn((P + CTM, P + DIAMOND, "upgrade"), by(PATTERNS[6](c)))

    def test_field_probe_makes_no_edge(self):
        spec = copy.deepcopy(SPEC)
        for g in spec["probes"]["getters"]:
            if g["signature"] == "getAdmin()":
                g.update(probe="field", field="admins")
        answers = {(DIAMOND, None, data("getChainTypeManager()")): ret(CTM),
                   (DIAMOND, None, data("getAdmin()")): ret(ADMIN), (DIAMOND, ADMIN, data("pause()")): EMPTY}
        c = ctx(FakeChain(answers), DIAMOND, [node(DIAMOND), node(ADMIN, "account"), node(CTM)], spec)
        powers = sorted(k[2] for k in by(PATTERNS[6](c)) if k[0] == P + ADMIN)
        self.assertEqual(powers, ["pause"])

    def test_simulate_keeps_only_the_holders(self):
        other = "0x" + "f" * 40
        owner_item = {"kind": "getter", "at": P + DIAMOND, "signature": "owner()", "value": other}
        owner_edge = {"id": graph.edge_id(P + other, P + DIAMOND, "acts-as"), "from": P + other, "to": P + DIAMOND,
                      "power": "acts-as", "via": ["owner()"], "delay_seconds": 0, "delay_is_floor": False,
                      "condition": None, "bound": None, "power_basis": "default", "evidence": [owner_item],
                      "status": "established"}
        answers = {(DIAMOND, None, data("getChainTypeManager()")): ret(CTM), (DIAMOND, other, data("pause()")): EMPTY}
        c = ctx(FakeChain(answers), DIAMOND, [node(DIAMOND), node(CTM), node(other, "account")])
        c["graph"]["edges"] = [owner_edge]
        em = PATTERNS[6](c)
        dropped = graph.edge_id(P + other, P + DIAMOND, "pause")
        self.assertEqual([k for k in by(em) if k[0] == P + other], [])
        self.assertFalse(any(dropped in r["supports"] for r in em["evidence"]))

    def test_listed_link_not_written_twice(self):
        spec = copy.deepcopy(SPEC)
        spec["registry_links"]["items"].append({"getter": "getChainTypeManager()", "selector": sel("getChainTypeManager()"),
                                                "power": "upgrade", "exercised_by": "executeUpgrade(uint256,bytes)",
                                                "registry_power": "upgrade", "source": "https://example.org/made-up"})
        c = ctx(FakeChain({(TARGET, None, data("getChainTypeManager()")): ret(CTM)}), TARGET,
                [node(TARGET), node(CTM)], spec)
        em = PATTERNS[32](c)
        e = by(em)[(P + CTM, P + TARGET, "upgrade")]
        self.assertEqual(([x["kind"] for x in e["evidence"]].count("registry-link"), e["power_basis"]), (1, "standard"))
        self.assertNotIn("Q-9", em["requests"])
        doc(c, em)

    # ------------------------------------------------------------------ ruling 19: doubt on a later hop
    def _hop_doubt(self, em, c, nid, code, kept):
        n = {x["id"]: x for x in em["nodes"]}[nid]
        self.assertEqual((n["status"], n["reasons"]), ("not-resolved", [{"code": code}]))
        self.assertIn(kept, by(em))                              # the edge that led to it stays
        doc(c, em)

    def _p6_hop(self, owner_answer):
        answers = {(DIAMOND, None, data("getChainTypeManager()")): ret(CTM)}
        if owner_answer is not None:
            answers[(CTM, None, data("owner()"))] = owner_answer
        c = ctx(FakeChain(answers), DIAMOND, [node(DIAMOND), node(CTM)])
        return c, PATTERNS[6](c)

    def test_r31_p6_manager_owner_reverts_or_errors(self):
        c, em = self._p6_hop(None)                                 # a revert on a later hop: unknown-interface
        self._hop_doubt(em, c, P + CTM, "unknown-interface", (P + CTM, P + DIAMOND, "upgrade"))
        for answer in (RpcError("no endpoint served the block"), "0x" + "zz" * 32, 7):   # raised, never caught
            with self.assertRaises(RpcError):
                self._p6_hop(answer)

    def test_r19_p6_manager_owner_malformed(self):
        c, em = self._p6_hop("0x" + "ab" * 31)                     # short: malformed (ruling 13)
        self._hop_doubt(em, c, P + CTM, "unknown-interface", (P + CTM, P + DIAMOND, "upgrade"))
        c, em = self._p6_hop(ret(KEY))                                       # answered: owner -> manager edge
        e = by(em)[(P + KEY, P + CTM, "acts-as")]
        self.assertEqual(e["power_basis"], "default")
        self.assertNotIn(P + CTM, {n["id"] for n in em["nodes"]})

    def _p32_hop(self, answer):
        answers = {(TARGET, None, data("ADDRESSES_PROVIDER()")): ret(PROVIDER),
                   (PROVIDER, None, data("getPoolConfigurator()")): answer}
        c = ctx(FakeChain(answers), TARGET, [node(TARGET), node(PROVIDER)])
        return c, PATTERNS[32](c)

    def test_r31_p32_later_hop_reverts_or_errors(self):
        c, em = self._p32_hop(None)
        self._hop_doubt(em, c, P + PROVIDER, "unknown-interface", (P + PROVIDER, P + TARGET, "acts-as"))
        for answer in (RpcError("no endpoint served the block"), "0x" + "zz" * 32, 7):
            with self.assertRaises(RpcError):
                self._p32_hop(answer)

    def test_r19_p32_later_hop_malformed(self):
        for answer in ("0x" + "ab" * 31, ret(PROVIDER)):                     # short; the provider names itself
            c, em = self._p32_hop(answer)
            self._hop_doubt(em, c, P + PROVIDER, "unknown-interface", (P + PROVIDER, P + TARGET, "acts-as"))

    # ------------------------------------------------------------------ retest fixes (rulings 2, 12, 20, 22, 23)
    def _with_stubs(self, c, em, accounts=()):
        """The driver's merge: every id an edge names gets a stub node (contract; accounts as discovery finds them)."""
        have = {n["id"] for n in c["graph"]["nodes"] + em["nodes"]}
        named = {x for e in em["edges"] for x in (e["from"], e["to"])} - have
        stubs = [node(i.rsplit(":", 1)[1], "account" if i in accounts else "contract") for i in sorted(named)]
        return doc(c, em, stubs)

    def test_status_with_stub_nodes(self):
        c = ctx(FakeChain({(DIAMOND, None, data("getChainTypeManager()")): ret(CTM),
                           (CTM, None, data("owner()")): ret(KEY)}), DIAMOND, [node(DIAMOND)])
        em = PATTERNS[6](c)
        self.assertEqual(by(em)[(P + KEY, P + CTM, "acts-as")]["status"], "established")
        g = self._with_stubs(c, em, {P + KEY})
        self.assertIn([P + KEY], [w["keys"] for w in routes.ways(g, P + CTM, "acts-as", False)])
        self.assertEqual(routes.result(g, P + CTM, "acts-as", count_default=True)["display"], "1 key")
        chain = FakeChain({(TARGET, None, data("ADDRESSES_PROVIDER()")): ret(PROVIDER),
                           (PROVIDER, None, data("getPoolConfigurator()")): ret(CONFIG)})
        c = ctx(chain, TARGET, [node(TARGET)])
        em = PATTERNS[32](c)
        self.assertEqual(by(em)[(P + CONFIG, P + PROVIDER, "acts-as")]["status"], "established")
        self._with_stubs(c, em)

    def test_later_hop_names_the_target(self):
        c, em = self._p32_hop(ret(TARGET))                         # the provider names T as configurator
        self.assertEqual([e for e in em["edges"] if e["from"] == e["to"]], [])
        t = {n["id"]: n for n in em["nodes"]}[P + TARGET]
        self.assertEqual((t["status"], t["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
        self.assertIn((P + PROVIDER, P + TARGET, "acts-as"), by(em))
        self._with_stubs(c, em)
        c, em = self._p6_hop(ret(DIAMOND))                         # the manager's owner is the diamond
        self.assertNotIn((P + DIAMOND, P + CTM, "acts-as"), by(em))
        t = {n["id"]: n for n in em["nodes"]}[P + DIAMOND]
        self.assertEqual(t["reasons"], [{"code": "unknown-interface"}])
        self._with_stubs(c, em)

    def test_zero_on_later_hop_keeps_edges_and_request(self):
        c, em = self._p32_hop(ret(0))
        self.assertIsNotNone(em)
        self.assertIn((P + PROVIDER, P + TARGET, "acts-as"), by(em))
        self.assertIn("Q-5", em["requests"])
        self.assertNotIn("0x" + "0" * 40, " ".join(e["from"] for e in em["edges"]))
        self._with_stubs(c, em)
        c, em = self._p6_hop(ret(0))                               # a manager with no owner: no edge, no doubt
        self.assertEqual([e for e in em["edges"] if e["to"] == P + CTM], [])
        self.assertNotIn(P + CTM, {n["id"] for n in em["nodes"]})

    def test_error_on_target_read_is_raised(self):
        c = ctx(FakeChain({(DIAMOND, None, data("getChainTypeManager()")): RpcError("no endpoint")}), DIAMOND,
                [node(DIAMOND)])
        with self.assertRaises(RpcError):
            PATTERNS[6](c)

    def test_zero_admin_is_no_controller(self):
        c = ctx(FakeChain({(DIAMOND, None, data("getChainTypeManager()")): ret(CTM),
                           (CTM, None, data("owner()")): ret(KEY),
                           (DIAMOND, None, data("getAdmin()")): ret(0)}), DIAMOND, [node(DIAMOND)])
        em = PATTERNS[6](c)
        self.assertEqual(sorted({e["from"] for e in em["edges"]}), [P + CTM, P + KEY])

    def test_zero_threshold_does_not_fit(self):
        c, em, q, g = self._run24(self._council_answers({"EIP1271_THRESHOLD()": 0}))
        self.assertNotIn("threshold", q)
        self.assertEqual(q["reasons"], [{"code": "unknown-interface"}])

    def test_zero_member_stops_the_list(self):
        c, em, q, g = self._run24(self._council_answers({"EIP1271_THRESHOLD()": 1}, (M1, M2, "0x" + "0" * 40, M3)))
        self.assertEqual((q["members"], q["members_complete"]), ([P + M1, P + M2], False))

    def test_p32_path_reads_support_the_link(self):
        chain = FakeChain({(TARGET, None, data("ADDRESSES_PROVIDER()")): ret(PROVIDER),
                           (PROVIDER, None, data("getPoolConfigurator()")): ret(CONFIG)})
        em = PATTERNS[32](ctx(chain, TARGET, [node(TARGET)]))
        link = graph.edge_id(P + CONFIG, P + TARGET, "pause")
        signatures = sorted(r["argv"][3] for r in em["evidence"] if link in r["supports"])
        self.assertEqual(signatures, ["ADDRESSES_PROVIDER()", "getPoolConfigurator()"])


if __name__ == "__main__":
    unittest.main()
