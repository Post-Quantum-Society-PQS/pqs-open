# SPDX-License-Identifier: Apache-2.0
"""Pattern pack E: patterns 16, 19, 30, 33 and 34 (package S06e). Made-up graphs and addresses; a fake chain, no
network."""
import copy
import importlib.util
import os
import sys
import unittest
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import graph  # noqa: E402
import logsource  # noqa: E402
import powertest  # noqa: E402
import routes  # noqa: E402
from classify import keccak256, sel, word  # noqa: E402

_spec = importlib.util.spec_from_file_location("pack_e", os.path.join(ROOT, "exposure-scanner", "patterns", "pack_e.py"))
pack_e = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pack_e)
PATTERNS = pack_e.PATTERNS

SPEC = graph.load_spec()
BLOCK, BLOCK_HASH = 1000, "0x" + "ab" * 32
P = "eip155:1:"
A = {c: "0x" + c * 40 for c in "123456789abcdef"}
DEAD = powertest.CONTRAST
TRUE, FALSE, EMPTY = "0x" + "0" * 63 + "1", "0x" + "0" * 64, "0x"
CODE = "0x6001600055"
CODE_HASH = "0x" + keccak256(bytes.fromhex(CODE[2:])).hex()
OTHER_CODE = "0x6002600055"
URL = "https://example.org/made-up/Wallet.sol"


class FakeChain:
    """answers: {(to, from or None, calldata): result}; any call not listed reverts (None)."""

    def __init__(self, answers, code=None):
        self.answers, self.code = answers, code or {}

    def send(self, items):
        out = []
        for method, params in items:
            assert params[-1] == hex(BLOCK), "every read is pinned to the block"
            if method == "eth_call":
                c = params[0]
                out.append(self.answers.get((c["to"], c.get("from"), c["data"])))
            elif method == "eth_getStorageAt":
                out.append("0x" + "0" * 64)
            elif method == "eth_getCode":
                out.append(self.code.get(params[0], "0x"))
            else:
                raise AssertionError(method)
        return out


class FakeLogs:
    """Blockscout-shaped http_get: a creation record at block 1 for every address, and the given raw logs."""

    def __init__(self, logs, created=True):
        self.logs, self.created = logs, created

    def __call__(self, url):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        if q["module"] == "contract" and self.created:
            return {"status": "1", "result": [{"contractAddress": q["contractaddresses"], "txHash": "0x" + "cc" * 32}]}
        if q["module"] == "contract":
            return {"status": "0", "message": "No records found", "result": []}
        if q["module"] == "transaction":
            return {"status": "1", "result": {"blockNumber": "1"}}
        lo, hi = int(q["fromBlock"]), 10 ** 12 if q["toBlock"] == "latest" else int(q["toBlock"])
        topics = [q.get("topic%d" % i) for i in range(4)]
        found = [x for x in self.logs if x["address"] == q["address"] and lo <= int(x["blockNumber"], 16) <= hi
                 and all(t is None or (len(x["topics"]) > i and x["topics"][i] == t) for i, t in enumerate(topics))]
        return {"status": "1", "result": found} if found else {"status": "0", "message": "No records found",
                                                               "result": []}


def log(at, block, topics, index=0):
    return {"address": at, "blockNumber": hex(block), "transactionHash": "0x%064x" % (block * 100 + index),
            "logIndex": hex(index), "topics": topics, "data": "0x"}


def data(signature, *args):
    return sel(signature) + "".join(word(a) for a in args)


def w(x):
    return "0x" + word(x)


def addr_list(*addrs):
    return "0x" + word(32) + word(len(addrs)) + "".join(word(a) for a in addrs)


def node(addr, kind="contract", **fields):
    n = {"id": P + addr, "kind": kind, "status": "resolved", "reasons": [], "label": None}
    if kind == "contract":
        n.update(proxy=None)
    if kind == "account":
        n.update({"class": "not-seen", "delegate": None})
    n.update(fields)
    return n


def ctx(chain, at, nodes, logs=None, candidates=(), spec=SPEC):
    return {"chain": chain, "block": BLOCK, "block_hash": BLOCK_HASH, "node_id": P + at, "address": at,
            "graph": {"control_spec": "control-1", "nodes": nodes, "edges": []}, "spec": spec, "logs": logs,
            "candidates": list(candidates), "powertest": powertest}


def merge(nodes, *ems, spec=SPEC):
    """Emissions into one graph document (nodes replaced by id, edges by id); validated."""
    ns = {n["id"]: n for n in nodes}
    es = {}
    for em in ems:
        ns.update({n["id"]: n for n in em["nodes"]})
        es.update({e["id"]: e for e in em["edges"]})
    g = {"control_spec": "control-1", "nodes": sorted(ns.values(), key=lambda n: n["id"]),
         "edges": sorted(es.values(), key=lambda e: e["id"])}
    graph.validate(g, spec)
    for em in ems:
        graph.validate_annotations(em["annotations"], g)
    return g


def by(em):
    return {(e["from"], e["to"], e["power"]): e for e in em["edges"]}


def shape(t, em):
    t.assertEqual(sorted(em), ["annotations", "edges", "evidence", "gated_powers", "nodes", "requests"])
    for rec in em["evidence"]:
        t.assertEqual(rec["argv"][0], "cast")
        t.assertIn(str(BLOCK), rec["argv"])


def with_rule(code_hash, entry):
    """Run with one SOURCE_RULES entry, then restore the table."""
    class _Ctx:
        def __enter__(self):
            self.old = dict(pack_e.SOURCE_RULES)
            pack_e.SOURCE_RULES[code_hash] = entry

        def __exit__(self, *a):
            pack_e.SOURCE_RULES.clear()
            pack_e.SOURCE_RULES.update(self.old)
    return _Ctx()


class PackE(unittest.TestCase):
    def test_keys(self):
        self.assertEqual(sorted(PATTERNS), [16, 19, 30, 33, 34])
        self.assertEqual(pack_e.SOURCE_RULES, {})

    def test_no_trigger_returns_none(self):
        c = ctx(FakeChain({}), A["1"], [node(A["1"])])
        for n in PATTERNS:
            self.assertIsNone(PATTERNS[n](c), n)

    # ------------------------------------------------------------------ pattern 16
    WALLET, S1, S2, S3 = A["1"], A["2"], A["3"], A["4"]

    def wallet(self, code=CODE, signers=None):
        signers = signers or (self.S1, self.S2, self.S3)
        answers = {(self.WALLET, None, data("signers(uint256)", i)): w(s) for i, s in enumerate(signers)}
        nodes = [node(self.WALLET)] + [node(s, "account") for s in (self.S1, self.S2, self.S3)]
        return ctx(FakeChain(answers, {self.WALLET: code}), self.WALLET, nodes)

    def test_p16_no_source_match(self):
        c = self.wallet()
        em = PATTERNS[16](c)
        shape(self, em)
        m = em["nodes"][0]
        self.assertEqual((m["kind"], m["flavour"], m["status"]), ("multisig", "bitgo", "not-resolved"))
        self.assertEqual(m["reasons"], [{"code": "rule-not-established"}])
        self.assertEqual(m["members"], [P + self.S1, P + self.S2, P + self.S3])
        self.assertNotIn("threshold", m)
        self.assertEqual(em["edges"], [])
        g = merge(c["graph"]["nodes"], em)
        res = routes.result(g, P + self.WALLET, "move-funds", count_default=False)
        self.assertEqual((res["status"], res["reasons"]), ("not-resolved", ["rule-not-established"]))
        # an entry exists, but for other code: a wallet whose code differs from the verified source
        with with_rule("0x" + keccak256(bytes.fromhex(OTHER_CODE[2:])).hex(), {"threshold": 2, "url": URL}):
            m = PATTERNS[16](c)["nodes"][0]
        self.assertEqual(m["status"], "not-resolved")
        # a fourth signer answers: not the pattern
        c4 = self.wallet(signers=(self.S1, self.S2, self.S3, A["5"]))
        self.assertIsNone(PATTERNS[16](c4))

    def test_p16_source_match(self):
        c = self.wallet()
        with with_rule(CODE_HASH, {"threshold": 2, "url": URL}):
            em = PATTERNS[16](c)
        m = em["nodes"][0]
        self.assertEqual((m["status"], m["threshold"], m["rule_basis"], m["members_complete"]),
                         ("resolved", 2, "source", True))
        self.assertEqual(m["rule_evidence"], [{"kind": "source-code", "at": P + self.WALLET, "url": URL,
                                               "bytecode_match": True}])
        self.assertEqual((m["guard"], m["guard_status"], m["module_guard_status"]), (None, "none", "none"))
        self.assertEqual(em["annotations"][P + self.WALLET]["code_hash"], CODE_HASH)
        g = merge(c["graph"]["nodes"], em)
        res = routes.result(g, P + self.WALLET, "move-funds", count_default=False)
        self.assertEqual((res["status"], res["display"]), ("count", "2 keys"))
        self.assertIn("rule from verified source", res["flags"])

    def test_p16_rulings_10_to_13_16(self):
        # ruling 10: the entry states the lowest threshold over all actions; the node takes it
        c = self.wallet()
        with with_rule(CODE_HASH, {"threshold": 1, "url": URL}):
            m = PATTERNS[16](c)["nodes"][0]
        self.assertEqual((m["threshold"], m["rule_basis"]), (1, "source"))
        # ruling 11: a threshold that does not fit: field left out, unknown-interface
        with with_rule(CODE_HASH, {"threshold": 2 ** 60, "url": URL}):
            em = PATTERNS[16](c)
        self.assertEqual(em["nodes"][0]["reasons"], [{"code": "unknown-interface"}])
        self.assertNotIn("threshold", em["nodes"][0])
        merge(c["graph"]["nodes"], em)
        # ruling 12: the wallet among its own signers
        em = PATTERNS[16](self.wallet(signers=(self.S1, self.WALLET, self.S3)))
        self.assertEqual(em["nodes"][0]["status"], "not-resolved")
        # ruling 13: a zero signer is never a member
        with with_rule(CODE_HASH, {"threshold": 2, "url": URL}):
            m = PATTERNS[16](self.wallet(signers=(self.S1, "0x" + "0" * 40, self.S3)))["nodes"][0]
        self.assertEqual(m["members"], [P + self.S1, P + self.S3])
        # ruling 16: the graph's kind for the address does not matter, only the reads
        c = self.wallet()
        c["graph"]["nodes"][0] = node(self.WALLET, "timelock", status="not-resolved", reasons=[{"code": "read-failed"}])
        self.assertEqual(PATTERNS[16](c)["nodes"][0]["kind"], "multisig")

    def test_p16_safe_mode_and_guards(self):
        # ruling 29: one signer alone can switch on safe mode (it passes, the contrast reverts): other-limited, via it
        c = self.wallet()
        c["chain"].answers[(self.WALLET, self.S1, powertest._encode("activateSafeMode()", []))] = EMPTY
        with with_rule(CODE_HASH, {"threshold": 2, "url": URL}):
            em = PATTERNS[16](c)
        e = by(em)
        sm = e[(P + self.S1, P + self.WALLET, "other-limited")]
        self.assertEqual(sm["via"], ["activateSafeMode()"])
        self.assertEqual([x["kind"] for x in sm["evidence"]], ["simulated-call"])
        self.assertEqual(sorted(k[0] for k in e), [P + self.S1])           # S2, S3: no pass, no edge
        m = em["nodes"][0]
        self.assertEqual((m["threshold"], m["status"]), (2, "resolved"))   # the funds rule keeps 2
        # ruling 28: not in the dictionary, so the edge asserts and the wallet keeps the doubt
        self.assertEqual(sm["status"], "asserted")
        self.assertEqual(em["gated_powers"][P + self.WALLET], [{"power": "other-limited", "code": "power-not-established"}])
        self.assertIn("Q-11", em["requests"])
        g = merge(c["graph"]["nodes"], em)
        self.assertEqual(routes.result(g, P + self.WALLET, "move-funds", count_default=False)["display"], "2 keys")
        # the contrast also passes: anyone can, no edge
        c["chain"].answers[(self.WALLET, DEAD, powertest._encode("activateSafeMode()", []))] = EMPTY
        with with_rule(CODE_HASH, {"threshold": 2, "url": URL}):
            self.assertEqual(PATTERNS[16](c)["edges"], [])
        # ruling 11: a threshold of 0 is out of range
        with with_rule(CODE_HASH, {"threshold": 0, "url": URL}):
            m = PATTERNS[16](self.wallet())["nodes"][0]
        self.assertEqual((m["reasons"], "threshold" in m), ([{"code": "unknown-interface"}], False))
        # point 7: an entry with no threshold, and a threshold above the members, are no rule
        with with_rule(CODE_HASH, {"url": URL}):
            self.assertEqual(PATTERNS[16](self.wallet())["nodes"][0]["reasons"], [{"code": "rule-not-established"}])
        with with_rule(CODE_HASH, {"threshold": 3, "url": URL}):
            m = PATTERNS[16](self.wallet(signers=(self.S1, "0x" + "0" * 40, self.S3)))["nodes"][0]
        self.assertEqual((m["status"], m["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
        # the wallet among its own signers: unknown-interface even with an entry, never a rule
        with with_rule(CODE_HASH, {"threshold": 2, "url": URL}):
            m = PATTERNS[16](self.wallet(signers=(self.S1, self.WALLET, self.S3)))["nodes"][0]
        self.assertEqual(m["reasons"], [{"code": "unknown-interface"}])

    def test_ruling_23_non_hex_raises(self):
        # a non-hex answer is an endpoint fault: RpcError out of the pack, on a call read and on a code read
        c = self.wallet()
        c["chain"].answers[(self.WALLET, None, data("signers(uint256)", 0))] = "0x12zz"
        with self.assertRaises(pack_e.RpcError):
            PATTERNS[16](c)
        c = self.wallet(code="not hex")
        with self.assertRaises(pack_e.RpcError):
            PATTERNS[16](c)

    # ------------------------------------------------------------------ pattern 19
    PAUSE, PROXY, CHIEF, TOKEN, HAT = A["1"], A["2"], A["3"], A["4"], A["5"]

    def pause_ctx(self, owner=0):
        answers = {(self.PAUSE, None, data("delay()")): w(172800), (self.PAUSE, None, data("proxy()")): w(self.PROXY),
                   (self.PAUSE, None, data("authority()")): w(self.CHIEF),
                   (self.CHIEF, None, data("hat()")): w(self.HAT), (self.CHIEF, None, data("GOV()")): w(self.TOKEN)}
        if owner is not None:
            answers[(self.PAUSE, None, data("owner()"))] = w(owner)
        nodes = [node(self.PAUSE), node(self.PROXY), node(self.CHIEF), node(self.TOKEN), node(self.HAT, "account")]
        return answers, nodes, ctx(FakeChain(answers, {self.CHIEF: CODE}), self.PAUSE, nodes)

    def test_p19_dspause(self):
        # ruling 14, point 8: with a governor-table entry for the chief's code, a token vote
        gov = pack_e._pack_b().GOVERNORS
        gov[CODE_HASH] = {"url": URL, "token": "GOV()"}
        try:
            answers, nodes, c = self.pause_ctx()
            em = PATTERNS[19](c)
        finally:
            gov.pop(CODE_HASH)
        shape(self, em)
        ns = {n["id"]: n for n in em["nodes"]}
        t, chief = ns[P + self.PAUSE], ns[P + self.CHIEF]
        self.assertEqual((t["kind"], t["flavour"], t["delay_seconds"], t["delay_is_floor"]),
                         ("timelock", "dspause", 172800, False))
        self.assertEqual((t["proposers"], t["cancellers"], t["executors"], t["admins"]),
                         ([P + self.CHIEF], [P + self.CHIEF], [], []))
        self.assertEqual((chief["kind"], chief["status"], chief["token"]), ("token-vote", "resolved", P + self.TOKEN))
        self.assertEqual((t["open_execution"], t["roles_complete"]), (True, True))      # a proven token vote
        e = by(em)[(P + self.CHIEF, P + self.PAUSE, "acts-as")]              # authority() is an edge probe (CS 2.3)
        self.assertEqual((e["power_basis"], e["status"]), ("default", "established"))
        self.assertIn("Q-10", em["requests"])
        res = routes.result(merge(nodes, em), P + self.PAUSE, "acts-as", count_default=False)
        self.assertEqual(res["status"], "token-vote")
        self.assertTrue(res["display"].startswith("token vote after 48 h"))
        # without an entry: a detected, unproven governor is a not-resolved contract, and canCall may permit others
        for owner in (0, None):                                          # owner() zero, then owner() reverts
            answers, nodes, c = self.pause_ctx(owner)
            em = PATTERNS[19](c)
            ns = {n["id"]: n for n in em["nodes"]}
            chief = ns[P + self.CHIEF]
            self.assertEqual((chief["kind"], chief["status"], chief["reasons"]),
                             ("contract", "not-resolved", [{"code": "rule-not-established"}]))
            self.assertFalse(ns[P + self.PAUSE]["roles_complete"])
            self.assertIn("Q-18", em["requests"])
            res = routes.result(merge(nodes, em), P + self.PAUSE, "acts-as", count_default=False)
            self.assertEqual(res["status"], "not-resolved")
            self.assertNotEqual(res["display"], "no route found")
        # an authority that is no token vote at all: still the proposer, no node for it, roles not complete
        answers.pop((self.CHIEF, None, data("hat()")))
        em = PATTERNS[19](ctx(FakeChain(answers), self.PAUSE, nodes))
        self.assertNotIn(P + self.CHIEF, {n["id"] for n in em["nodes"]})
        self.assertFalse(em["nodes"][0]["roles_complete"])
        merge(nodes, em)
        # no authority: only the owner can plot, so the lists are complete
        answers[(self.PAUSE, None, data("authority()"))] = w(0)
        answers[(self.PAUSE, None, data("owner()"))] = w(self.HAT)
        t = PATTERNS[19](ctx(FakeChain(answers), self.PAUSE, nodes))["nodes"][0]
        self.assertEqual((t["proposers"], t["roles_complete"]), ([P + self.HAT], True))

    def test_p19_proxy_and_rpc_error(self):
        # ruling 13 / point 7: a pause whose proxy is zero or itself is not this interface
        for proxy in (0, self.PAUSE):
            answers, nodes, c = self.pause_ctx()
            answers[(self.PAUSE, None, data("proxy()"))] = w(proxy)
            t = PATTERNS[19](c)["nodes"][0]
            self.assertEqual((t["status"], t["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
        # ruling 31: an endpoint fault on the owner() hop is raised, never doubt
        answers, nodes, c = self.pause_ctx()
        answers[(self.PAUSE, None, data("owner()"))] = "not hex"
        with self.assertRaises(pack_e.RpcError):
            PATTERNS[19](c)

    def test_p19_rulings_11_12_13(self):
        big = "0x" + "f" * 64
        answers = {(self.PAUSE, None, data("delay()")): big, (self.PAUSE, None, data("proxy()")): w(self.PROXY),
                   (self.PAUSE, None, data("authority()")): w(self.HAT) + word(7)}      # two words: the first counts
        nodes = [node(self.PAUSE), node(self.PROXY), node(self.HAT, "account")]
        em = PATTERNS[19](ctx(FakeChain(answers), self.PAUSE, nodes))
        t = em["nodes"][0]
        self.assertEqual((t["delay_seconds"], t["delay_is_floor"], t["proposers"]), (2 ** 53 - 1, True, [P + self.HAT]))
        merge(nodes, em)
        answers[(self.PAUSE, None, data("authority()"))] = w(self.PAUSE)                # its own authority
        em = PATTERNS[19](ctx(FakeChain(answers), self.PAUSE, nodes))
        t = em["nodes"][0]
        self.assertEqual((t["status"], t["proposers"]), ("not-resolved", []))
        self.assertFalse([e for e in em["edges"] if e["from"] == e["to"]])
        merge(nodes, em)

    # ------------------------------------------------------------------ pattern 30
    CTRL, FACTORY, REG, CUST, MER1, MER2, OWNER = A["1"], A["2"], A["3"], A["4"], A["5"], A["6"], A["7"]

    def mint_ctx(self, spec=SPEC):
        mint = powertest._encode("mint(address,uint256)", [DEAD, "1"])
        answers = {(self.CTRL, None, data("members()")): w(self.REG), (self.CTRL, None, data("factory()")): w(self.FACTORY),
                   (self.REG, None, data("custodian()")): w(self.CUST),
                   (self.REG, None, data("getMerchants()")): addr_list(self.MER1, self.MER2),
                   (self.REG, None, data("owner()")): w(self.OWNER),
                   (self.CTRL, self.FACTORY, mint): TRUE,
                   (self.REG, self.OWNER, powertest._encode("setCustodian(address)", [DEAD])): TRUE,
                   (self.REG, self.OWNER, powertest._encode("addMerchant(address)", [DEAD])): TRUE}
        nodes = [node(self.CTRL), node(self.FACTORY), node(self.REG)] + \
            [node(a, "account") for a in (self.CUST, self.MER1, self.MER2, self.OWNER)]
        return ctx(FakeChain(answers, {self.FACTORY: CODE, self.REG: OTHER_CODE}), self.CTRL, nodes, spec=spec)

    def p30_spec(self, link=False):
        spec = copy.deepcopy(SPEC)        # test-only dictionary entries (request Q-11 until X-01 enters them)
        for s in ("setCustodian(address)", "addMerchant(address)"):
            spec["probes"]["functions"].append({"signature": s, "selector": sel(s), "power": "grant-roles",
                                                "args": ["$dead"], "alternates": [], "source": URL})
        if link:                          # the registry link asked for in Q-5
            spec["registry_links"]["items"].append({"getter": "members()", "selector": sel("members()"),
                                                    "power": "mint", "exercised_by": "mint(address,uint256)",
                                                    "registry_power": "grant-roles", "source": URL})
        return spec

    REG_HASH = "0x" + keccak256(bytes.fromhex(OTHER_CODE[2:])).hex()

    def p30(self, c):
        with with_rule(CODE_HASH, {"rule": "all-of", "url": URL}), \
                with_rule(self.REG_HASH, {"rule": "k-of-n", "threshold": 1, "url": URL}):
            return PATTERNS[30](c)

    def test_p30_all_of_quorum(self):
        spec = self.p30_spec()
        c = self.mint_ctx(spec)
        em = self.p30(c)
        shape(self, em)
        ns = {n["id"]: n for n in em["nodes"]}
        f, r = ns[P + self.FACTORY], ns[P + self.REG]
        self.assertEqual((f["kind"], f["rule"], f["threshold"], f["members"], f["rule_basis"]),
                         ("quorum", "all-of", 2, [P + self.REG, P + self.CUST], "source"))
        self.assertEqual((r["kind"], r["rule"], r["threshold"], r["members"], r["members_complete"]),
                         ("quorum", "k-of-n", 1, [P + self.MER1, P + self.MER2], True))
        edges = by(em)
        self.assertEqual(edges[(P + self.FACTORY, P + self.CTRL, "mint")]["power_basis"], "simulated")
        gr = edges[(P + self.OWNER, P + self.REG, "grant-roles")]
        self.assertEqual((gr["power_basis"], sorted(x["signature"] for x in gr["evidence"])),
                         ("simulated", ["addMerchant(address)", "setCustodian(address)"]))
        # ruling 30: the registry owner can replace the custodian and add a merchant, and no link is listed (Q-5)
        self.assertIn({"power": "mint", "code": "power-not-established"}, em["gated_powers"][P + self.CTRL])
        self.assertIn("Q-5", em["requests"])
        merge(c["graph"]["nodes"], em, spec=spec)
        # the whole graph, nothing removed (routes checks with the real lists): never a plain "2 keys"
        c = self.mint_ctx()
        em = self.p30(c)
        g = merge(c["graph"]["nodes"], em)
        res = routes.result(g, P + self.CTRL, "mint", count_default=False)
        self.assertNotEqual((res["status"], res["display"]), ("count", "2 keys"))
        self.assertEqual(res["status"], "at-most")
        self.assertIn("power-not-established", res["display"])
        self.assertIn(P + self.CUST, res["key_ids"])
        # once the link is listed: registry -> controller by the link, no gate, Q-5 no longer asked
        spec = self.p30_spec(link=True)
        c = self.mint_ctx(spec)
        em = self.p30(c)
        e = by(em)[(P + self.REG, P + self.CTRL, "mint")]
        self.assertEqual((e["status"], e["power_basis"]), ("established", "standard"))
        self.assertNotIn(P + self.CTRL, em["gated_powers"])
        self.assertNotIn("Q-5", em["requests"])
        merge(c["graph"]["nodes"], em, spec=spec)
        # no source entries, no dictionary entries: both quorums not resolved, no grant-roles edge, Q-11 asked
        c = self.mint_ctx()
        em = PATTERNS[30](c)
        ns = {n["id"]: n for n in em["nodes"]}
        self.assertEqual([ns[P + x]["reasons"] for x in (self.FACTORY, self.REG)], [[{"code": "rule-not-established"}]] * 2)
        # X-02/X-03 fix round, point 5: no code identity, so neither list is complete (the list answering is not enough)
        self.assertEqual([ns[P + x]["members_complete"] for x in (self.FACTORY, self.REG)], [False, False])
        self.assertNotIn((P + self.OWNER, P + self.REG, "grant-roles"), by(em))
        self.assertIn("Q-11", em["requests"])
        g = merge(c["graph"]["nodes"], em)
        self.assertEqual(routes.result(g, P + self.CTRL, "mint", count_default=False)["status"], "not-resolved")

    def test_p30_later_hop_and_self(self):
        # rulings 19, 31: the registry's custodian() reverts: the registry is the doubt, the edge to it stays
        c = self.mint_ctx()
        c["chain"].answers.pop((self.REG, None, data("custodian()")))
        em = self.p30(c)
        ns = {n["id"]: n for n in em["nodes"]}
        self.assertEqual((ns[P + self.REG]["status"], ns[P + self.REG]["reasons"]),
                         ("not-resolved", [{"code": "unknown-interface"}]))
        self.assertIn((P + self.FACTORY, P + self.CTRL, "mint"), by(em))
        merge(c["graph"]["nodes"], em)
        # an endpoint fault on the registry hop is raised
        c = self.mint_ctx()
        c["chain"].answers[(self.REG, None, data("getMerchants()"))] = "0xzz"
        with self.assertRaises(pack_e.RpcError):
            PATTERNS[30](c)
        # a controller whose members() answer has high bytes: not this interface
        c = self.mint_ctx()
        c["chain"].answers[(self.CTRL, None, data("members()"))] = "0x" + "f" * 24 + self.REG[2:]
        self.assertIsNone(PATTERNS[30](c))
        # self and empty lists (rulings 12, 13): the registry among its merchants, an empty list, the factory as custodian
        for key, value, at in ((data("getMerchants()"), addr_list(self.MER1, self.REG), self.REG),
                               (data("getMerchants()"), addr_list(), self.REG),
                               (data("custodian()"), w(self.FACTORY), self.FACTORY)):
            c = self.mint_ctx()
            c["chain"].answers[(self.REG, None, key)] = value
            em = self.p30(c)
            n = next(x for x in em["nodes"] if x["id"] == P + at)
            self.assertEqual((n["status"], n["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]), at)
            merge(c["graph"]["nodes"], em)
        # ruling 6: an entry whose rule differs from the read one is no rule
        c = self.mint_ctx()
        with with_rule(self.REG_HASH, {"rule": "all-of", "threshold": 1, "url": URL}):
            em = PATTERNS[30](c)
        r = next(x for x in em["nodes"] if x["id"] == P + self.REG)
        self.assertEqual(r["reasons"], [{"code": "rule-not-established"}])

    # ------------------------------------------------------------------ pattern 33
    T1, T2, CORE, OUT, DEPLOYER, WARD_A, WARD_B = A["1"], A["2"], A["3"], A["4"], A["5"], A["6"], A["7"]

    def ward_answers(self, t, wards):
        ans = {(t, None, data("wards(address)", a)): TRUE if on else FALSE for a, on in wards.items()}
        ans[(t, self.CORE, powertest._encode("rely(address)", [DEAD]))] = EMPTY
        return ans

    def test_p33_wards(self):
        answers = dict(self.ward_answers(self.T1, {self.CORE: 1, self.OUT: 0}))
        answers.update(self.ward_answers(self.T2, {self.CORE: 1, self.OUT: 0}))
        nodes = [node(self.T1), node(self.T2), node(self.CORE), node(self.OUT, "account")]
        chain = FakeChain(answers)
        ems = [PATTERNS[33](ctx(chain, t, nodes, candidates=[self.CORE, self.OUT])) for t in (self.T1, self.T2)]
        for t, em in zip((self.T1, self.T2), ems):
            shape(self, em)
            e = by(em)
            self.assertEqual(e[(P + self.CORE, P + t, "acts-as")]["power_basis"], "default")
            self.assertEqual(e[(P + self.CORE, P + t, "grant-roles")]["power_basis"], "simulated")
            self.assertNotIn(P + self.OUT, [k[0] for k in e])
            # no log source: the ward set may be incomplete (R-LOG-4)
            self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, em["gated_powers"][P + t])
        g = merge(nodes, *ems)
        self.assertEqual(sum(1 for n in g["nodes"] if n["id"] == P + self.CORE), 1)    # one shared core node
        res = routes.result(g, P + self.T1, "acts-as", count_default=False)
        self.assertEqual(res["status"], "not-resolved")

    def test_p33_logs_confirmed_at_block(self):
        rely = "0x" + keccak256(b"Rely(address)").hex()
        logs = FakeLogs([log(self.T1, 1, [rely, w(self.DEPLOYER)]),          # the constructor's ward, later revoked
                         log(self.T1, 5, [rely, w(self.WARD_A)])])
        answers = self.ward_answers(self.T1, {self.DEPLOYER: 0, self.WARD_A: 1})
        nodes = [node(self.T1), node(self.WARD_A, "account"), node(self.DEPLOYER, "account")]
        src = logsource.LogSource("blockscout", http_get=logs)
        em = PATTERNS[33](ctx(FakeChain(answers), self.T1, nodes, logs=src))
        e = by(em)
        self.assertEqual([k[0] for k in e], [P + self.WARD_A])          # the revoked ward is dropped
        kinds = sorted(x["kind"] for x in e[(P + self.WARD_A, P + self.T1, "acts-as")]["evidence"])
        self.assertEqual(kinds, ["event-log", "role-check"])
        self.assertEqual(em["gated_powers"], {})                          # complete from creation, Rely logged there
        g = merge(nodes, em)
        self.assertEqual(routes.result(g, P + self.T1, "acts-as", count_default=False)["status"], "not-resolved")
        # anonymous note logs, read by selector: the nominee is found, but the constructor logs nothing: incomplete
        note = "0x" + sel("rely(address)")[2:] + "0" * 56
        logs = FakeLogs([log(self.T1, 5, [note, w(self.DEPLOYER), w(self.WARD_B), w(0)])])
        answers = self.ward_answers(self.T1, {self.WARD_B: 1})
        nodes = [node(self.T1), node(self.WARD_B, "account")]
        em = PATTERNS[33](ctx(FakeChain(answers), self.T1, nodes, logs=logsource.LogSource("blockscout", http_get=logs)))
        self.assertIn((P + self.WARD_B, P + self.T1, "acts-as"), by(em))
        self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, em["gated_powers"][P + self.T1])
        merge(nodes, em)
        # a log alone never makes a ward: nominated, but the read at the block says 0
        em = PATTERNS[33](ctx(FakeChain(self.ward_answers(self.T1, {self.WARD_B: 0})), self.T1, nodes,
                              logs=logsource.LogSource("blockscout", http_get=logs)))
        self.assertEqual(em["edges"], [])
        self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, em["gated_powers"][P + self.T1])

    def test_p33_rulings_12_17(self):
        rely = "0x" + keccak256(b"Rely(address)").hex()
        upgraded = "0x" + keccak256(b"Upgraded(address)").hex()
        logs = FakeLogs([log(self.T1, 1, [rely, w(self.WARD_A)]), log(self.T1, 7, [upgraded, w(self.OUT)])])
        answers = self.ward_answers(self.T1, {self.WARD_A: 1, self.T1: 1})               # T1 is its own ward
        nodes = [node(self.T1), node(self.WARD_A, "account")]
        em = PATTERNS[33](ctx(FakeChain(answers), self.T1, nodes, logs=logsource.LogSource("blockscout", http_get=logs)))
        t = next(n for n in em["nodes"] if n["id"] == P + self.T1)
        self.assertEqual(t["status"], "not-resolved")                                    # ruling 12, no self-edge
        self.assertFalse([e for e in em["edges"] if e["from"] == e["to"]])
        self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, t["gated_powers"])   # upgrade in range
        merge(nodes, em)

        def broken(url):
            raise logsource.LogError("timeout")
        answers = self.ward_answers(self.T1, {self.WARD_A: 1})
        em = PATTERNS[33](ctx(FakeChain(answers), self.T1, nodes, logs=logsource.LogSource("blockscout", http_get=broken)))
        self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, em["gated_powers"][P + self.T1])
        merge(nodes, em)

    def p33(self, logs, wards, created=True, candidates=()):
        answers = self.ward_answers(self.T1, wards)
        nodes = [node(self.T1)] + [node(a, "account") for a in wards]
        src = logsource.LogSource("blockscout", http_get=logs if callable(logs) and not isinstance(logs, list)
                                  else FakeLogs(logs, created))
        em = PATTERNS[33](ctx(FakeChain(answers), self.T1, nodes, logs=src, candidates=candidates))
        merge(nodes, em)
        return em

    def gated(self, em):
        return {"power": "acts-as", "code": "members-not-enumerable"} in em["gated_powers"].get(P + self.T1, [])

    def test_p33_completeness(self):
        rely = "0x" + keccak256(b"Rely(address)").hex()
        note = "0x" + sel("rely(address)")[2:] + "0" * 56
        up = "0x" + keccak256(b"Upgraded(address)").hex()
        beacon = "0x" + keccak256(b"BeaconUpgraded(address)").hex()
        base = [log(self.T1, 1, [rely, w(self.WARD_A)])]
        self.assertFalse(self.gated(self.p33(base, {self.WARD_A: 1})))              # the complete case
        cases = {
            "ruling 26: a ward at the block with no grant log": (base, {self.WARD_A: 1, self.WARD_B: 1}, [self.WARD_B]),
            "no Rely at the creation block": ([log(self.T1, 5, [rely, w(self.WARD_A)])], {self.WARD_A: 1}, []),
            "a note-style rely": (base + [log(self.T1, 1, [note, w(self.DEPLOYER), w(self.WARD_B), w(0)], 1)],
                                  {self.WARD_A: 1, self.WARD_B: 1}, []),
            "ruling 22: two upgrade logs at creation": (base + [log(self.T1, 1, [up, w(self.OUT)], 1),
                                                                log(self.T1, 1, [up, w(self.OUT)], 2)], {self.WARD_A: 1}, []),
            "ruling 22: a beacon upgrade after creation": (base + [log(self.T1, 7, [beacon, w(self.OUT)])],
                                                           {self.WARD_A: 1}, []),
        }
        for name, (logs, wards, cands) in cases.items():
            self.assertTrue(self.gated(self.p33(logs, wards, candidates=cands)), name)
        # one upgrade log, in the creation block (the constructor's): still complete
        self.assertFalse(self.gated(self.p33(base + [log(self.T1, 1, [up, w(self.OUT)], 1)], {self.WARD_A: 1})))
        # an assumed creation block (no creation record, first log) is never complete
        self.assertTrue(self.gated(self.p33(base, {self.WARD_A: 1}, created=False)))
        # ruling 26: a nominee whose check gives no clear answer
        answers_two = base + [log(self.T1, 5, [rely, w(self.WARD_B)])]
        em = self.p33(answers_two, {self.WARD_A: 1})                        # WARD_B's check reverts
        self.assertTrue(self.gated(em))
        # rulings 17, 25: a fault of the log source is incomplete logs, never an exception
        for exc in (logsource.LogError("timeout"), pack_e.RpcError("down"), ValueError("bad")):
            def broken(url, exc=exc):
                raise exc
            self.assertTrue(self.gated(self.p33(broken, {self.WARD_A: 1}, candidates=[self.WARD_A])), exc)

    def test_p33_contrast_and_rpc(self):
        # ruling 26: wards() true for the contrast sender proves nothing: not resolved, no edge
        answers = self.ward_answers(self.T1, {self.WARD_A: 1, DEAD: 1})
        nodes = [node(self.T1), node(self.WARD_A, "account")]
        em = PATTERNS[33](ctx(FakeChain(answers), self.T1, nodes, candidates=[self.WARD_A]))
        t = next(n for n in em["nodes"] if n["id"] == P + self.T1)
        self.assertEqual((t["status"], t["reasons"], em["edges"]), ("not-resolved", [{"code": "unknown-interface"}], []))
        merge(nodes, em)
        # ruling 31: an endpoint fault on a call read is raised, even inside the ward logic
        answers = self.ward_answers(self.T1, {self.WARD_A: 1})
        answers[(self.T1, None, data("wards(address)", self.WARD_A))] = "0xnope"
        with self.assertRaises(pack_e.RpcError):
            PATTERNS[33](ctx(FakeChain(answers), self.T1, nodes, candidates=[self.WARD_A]))

    # ------------------------------------------------------------------ pattern 34
    GHO, FAC1, FAC2 = A["1"], A["2"], A["3"]

    def test_p34_facilitator_bound(self):
        def bucket(cap, level):
            return "0x" + word(32) + word(cap) + word(level) + word(96) + word(0)
        mint = powertest._encode("mint(address,uint256)", [DEAD, "1"])
        answers = {(self.GHO, None, data("getFacilitatorsList()")): addr_list(self.FAC1, self.FAC2),
                   (self.GHO, None, data("getFacilitator(address)", self.FAC1)): bucket(10 ** 24, 5),
                   (self.GHO, None, data("getFacilitator(address)", self.FAC2)): bucket(0, 0),
                   (self.GHO, self.FAC1, mint): EMPTY}                    # FAC2's bucket is full: its mint reverts
        nodes = [node(self.GHO), node(self.FAC1), node(self.FAC2)]
        c = ctx(FakeChain(answers), self.GHO, nodes)
        em = PATTERNS[34](c)
        shape(self, em)
        e = by(em)
        e1, e2 = e[(P + self.FAC1, P + self.GHO, "mint")], e[(P + self.FAC2, P + self.GHO, "mint")]
        self.assertEqual((e1["power_basis"], e1["bound"]), ("simulated", {"kind": "amount", "value": str(10 ** 24),
                                                                         "unit": "token"}))
        self.assertEqual(sorted(x["kind"] for x in e1["evidence"]), ["getter", "simulated-call"])
        self.assertEqual((e2["power_basis"], e2["bound"]["value"]), ("default", "0"))
        merge(nodes, em)
        # a list longer than its bytes: the token is not resolved, no exception
        answers[(self.GHO, None, data("getFacilitatorsList()"))] = "0x" + word(32) + word(10 ** 9)
        em = PATTERNS[34](ctx(FakeChain(answers), self.GHO, nodes))
        self.assertEqual(em["nodes"][0]["reasons"], [{"code": "unknown-interface"}])
        merge(nodes, em)
        # ruling 12: the token among its own facilitators; never a self-edge
        answers[(self.GHO, None, data("getFacilitatorsList()"))] = addr_list(self.GHO, self.FAC1)
        em = PATTERNS[34](ctx(FakeChain(answers), self.GHO, nodes))
        self.assertEqual((em["nodes"][0]["status"], em["edges"]), ("not-resolved", []))


    def test_p34_list_caps_and_shape(self):
        def bucket(off, cap):
            return "0x" + word(off) + word(cap) + word(0) + word(96) + word(0)
        mint = powertest._encode("mint(address,uint256)", [DEAD, "1"])
        answers = {(self.GHO, None, data("getFacilitatorsList()")): addr_list("0x" + "0" * 40, self.FAC1),
                   (self.GHO, None, data("getFacilitator(address)", self.FAC1)): bucket(64, 7),
                   (self.GHO, self.FAC1, mint): EMPTY}
        nodes = [node(self.GHO), node(self.FAC1)]
        em = PATTERNS[34](ctx(FakeChain(answers), self.GHO, nodes))
        self.assertEqual([k[0] for k in by(em)], [P + self.FAC1])          # the zero facilitator is skipped
        self.assertIsNone(by(em)[(P + self.FAC1, P + self.GHO, "mint")]["bound"])    # an offset other than 32
        merge(nodes, em)
        # _addr_list: more than MAX_LIST entries (all present), and an entry with high bytes
        many = "0x" + word(32) + word(257) + "".join(word("0x%040x" % (i + 1)) for i in range(257))
        high = "0x" + word(32) + word(1) + "f" * 24 + self.FAC1[2:]
        for raw in (many, high):
            answers[(self.GHO, None, data("getFacilitatorsList()"))] = raw
            em = PATTERNS[34](ctx(FakeChain(answers), self.GHO, nodes))
            self.assertEqual((em["nodes"][0]["reasons"], em["edges"]), ([{"code": "unknown-interface"}], []))


if __name__ == "__main__":
    unittest.main()
