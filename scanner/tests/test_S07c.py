# SPDX-License-Identifier: Apache-2.0
"""Proxies and the OZ timelock (exposure-scanner/patterns/proxy.py): patterns 1, 2, 3, 4, 5 and 17 (package S07c).

Made-up graphs and addresses; a fake chain answers per (to, from, calldata) and per (address, slot); no network.
Every emission is merged into a graph document and must pass graph.validate; route checks use count_default=False.
"""
import copy
import importlib.util
import json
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

_spec = importlib.util.spec_from_file_location("proxy_pack", os.path.join(ROOT, "exposure-scanner", "patterns", "proxy.py"))
proxy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(proxy)
PATTERNS = proxy.PATTERNS

SPEC = graph.load_spec()
BLOCK, BLOCK_HASH = 1000, "0x" + "ab" * 32
P = "eip155:1:"
A = {c: "0x" + c * 40 for c in "123456789abcdef"}
PROXY, ADMIN, OWNER, IMPL, BEACON, NEWCOMER = A["1"], A["2"], A["3"], A["4"], A["5"], A["6"]
TL, S1, S2, K1, K2, K3, TARGET, OTHER = A["7"], A["8"], A["9"], A["a"], A["b"], A["c"], A["d"], A["e"]
ZERO = "0x" + "0" * 40
DEAD = powertest.CONTRAST
TRUE, FALSE, EMPTY = "0x" + "0" * 63 + "1", "0x" + "0" * 64, "0x"
SLOT_IMPL = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
SLOT_ADMIN = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
SLOT_BEACON = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
SLOT_LEGACY_ADMIN = "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b"
SLOT_LEGACY_IMPL = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3"
ROLE = {n: "0x" + keccak256(n.encode()).hex() for n in ("PROPOSER_ROLE", "EXECUTOR_ROLE", "CANCELLER_ROLE",
                                                       "TIMELOCK_ADMIN_ROLE")}
ROLE["DEFAULT_ADMIN_ROLE"] = "0x" + "0" * 64
UPGRADED = "0x" + keccak256(b"Upgraded(address)").hex()
BEACON_UPGRADED = "0x" + keccak256(b"BeaconUpgraded(address)").hex()
HAS = "hasRole(bytes32,address)"


class FakeChain:
    """calls: {(to, from or None, calldata): result}; slots: {(address, slot): word}. Unlisted calls revert."""

    def __init__(self, calls, slots=None):
        self.calls, self.slots, self.sent = calls, slots or {}, []

    def send(self, items):
        out = []
        for method, params in items:
            self.sent.append((method, params))
            assert params[-1] == hex(BLOCK), "every read is pinned to the block"
            if method == "eth_call":
                c = params[0]
                out.append(self.calls.get((c["to"], c.get("from"), c["data"])))
            elif method == "eth_getStorageAt":
                out.append(self.slots.get((params[0], params[1]), FALSE))
            else:
                raise AssertionError(method)
        return out


class FakeLogs:
    """Blockscout-shaped http_get: creation at block 1 for every address, and the given raw logs."""

    def __init__(self, logs):
        self.logs = logs

    def __call__(self, url):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        if q["module"] == "contract":
            return {"status": "1", "result": [{"contractAddress": q["contractaddresses"], "txHash": "0x" + "cc" * 32}]}
        if q["module"] == "transaction":
            return {"status": "1", "result": {"blockNumber": "1"}}
        lo, hi = int(q["fromBlock"]), int(q["toBlock"])
        topics = [q.get("topic%d" % i) for i in range(4)]
        found = [x for x in self.logs if x["address"] == q["address"] and lo <= int(x["blockNumber"], 16) <= hi
                 and all(t is None or x["topics"][i] == t for i, t in enumerate(topics))]
        return {"status": "1", "result": found} if found else {"status": "0", "message": "No records found",
                                                               "result": []}


def granted(at, role, who, i):
    return {"address": at, "blockNumber": hex(10 + i), "transactionHash": "0x" + "%064x" % (i + 1),
            "logIndex": "0x0", "data": "0x", "topics": [logsource.ROLE_GRANTED, role, w(who), w(K1)]}


class OtherCreation(FakeLogs):
    """The creation record names another contract: no deployment block, so no list is complete."""

    def __call__(self, url):
        r = super().__call__(url)
        if "getcontractcreation" in url:
            r["result"][0]["contractAddress"] = A["e"]
        return r


class LogTimeout(FakeLogs):
    """Every log query fails (a Blockscout timeout): LogError inside the log source."""

    def __call__(self, url):
        if "module=logs" in url:
            return {"status": "0", "message": "timeout", "result": None}
        return super().__call__(url)


class LateDeploy(FakeLogs):
    """The creation transaction is in block 5."""

    def __call__(self, url):
        r = super().__call__(url)
        if "gettxinfo" in url:
            r["result"]["blockNumber"] = "5"
        return r


class BadUpgradeLogs(FakeLogs):
    """Upgrade-log queries fail (`error`) or answer an entry outside the range asked (`cut`: never trusted)."""

    def __init__(self, logs, how):
        super().__init__(logs)
        self.how = how

    def __call__(self, url):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        if q.get("topic0") in (UPGRADED, BEACON_UPGRADED):
            if self.how == "error":
                return {"status": "0", "message": "timeout", "result": None}
            if self.how == "cut-beacon" and q["topic0"] == UPGRADED:
                return super().__call__(url)
            return {"status": "1", "result": [upgraded(q["address"], 999999)]}
        return super().__call__(url)


class NoCreation(FakeLogs):
    """`who` has no creation record (and, with no log of its own, no deployment block)."""

    def __init__(self, logs, who):
        super().__init__(logs)
        self.who = who

    def __call__(self, url):
        if "getcontractcreation" in url and self.who in url:
            return {"status": "0", "message": "No records found", "result": []}
        return super().__call__(url)


def raw_grants(holders):
    return [granted(TL, ROLE[n], x, i) for i, (n, x) in enumerate((n, x) for n, xs in holders.items() for x in xs)]


def upgraded(at, block, i=0, topic=None):
    return {"address": at, "blockNumber": hex(block), "transactionHash": "0x" + "%064x" % (90 + block + i),
            "logIndex": hex(i), "data": "0x", "topics": [topic or UPGRADED, w(IMPL)]}


def data(signature, *args):
    return sel(signature) + "".join(word(a) for a in args)


def w(x):
    return "0x" + word(x)


def node(addr, kind="contract", **fields):
    n = {"id": P + addr, "kind": kind, "status": "resolved", "reasons": [], "label": None}
    if kind == "contract":
        n.update(proxy=None, roles=[], roles_swept=False)
    n.update(fields)
    return n


def account(addr):
    return node(addr, "account", **{"class": "not-seen", "delegate": None})


def multisig(addr, *members):
    return node(addr, "multisig", threshold=len(members), members=[P + m for m in members], members_complete=True,
                guard=None, guard_status="none", module_guard_status="none", rule_basis="read", flavour="safe")


def doc(*nodes, edges=()):
    return {"control_spec": "control-1", "nodes": list(nodes), "edges": list(edges)}


def ctx(chain, addr, g, logs=None, candidates=()):
    return {"chain": chain, "block": BLOCK, "block_hash": BLOCK_HASH, "node_id": P + addr, "address": addr,
            "graph": g, "spec": SPEC, "logs": logs, "candidates": list(candidates), "powertest": powertest}


def merge(g, em):
    g = copy.deepcopy(g)
    nodes = {n["id"]: n for n in g["nodes"]}
    nodes.update({n["id"]: n for n in em["nodes"]})
    edges = {e["id"]: e for e in g["edges"]}
    edges.update({e["id"]: e for e in em["edges"]})
    return {"control_spec": "control-1", "nodes": sorted(nodes.values(), key=lambda n: n["id"]),
            "edges": sorted(edges.values(), key=lambda e: e["id"])}


def acts_as(frm, to):
    item = {"kind": "simulated-call", "at": P + to, "signature": "upgradeTo(address)", "args": [IMPL],
            "from": P + frm, "contrast_from": DEAD}
    return {"id": graph.edge_id(P + frm, P + to, "upgrade"), "from": P + frm, "to": P + to, "power": "upgrade",
            "via": ["upgradeTo(address)"], "delay_seconds": 0, "delay_is_floor": False, "condition": None,
            "bound": None, "power_basis": "simulated", "evidence": [item], "status": "established"}


class Base(unittest.TestCase):
    def check(self, g, em):
        self.assertEqual(sorted(em), ["annotations", "edges", "evidence", "gated_powers", "nodes", "requests"])
        out = merge(g, em)
        graph.validate(out, SPEC)
        graph.validate_annotations(em["annotations"], out)
        for rec in em["evidence"]:
            self.assertIn(rec["argv"][:2], (["cast", "call"], ["cast", "storage"], ["cast", "logs"]))
            pin = "--to-block" if rec["argv"][1] == "logs" else "-b"
            self.assertEqual(rec["argv"][rec["argv"].index(pin) + 1], str(BLOCK))
        return out

    def edges(self, out):
        return {(e["from"], e["to"], e["power"]): e for e in out["edges"]}


class Proxies(Base):
    upgrade_and_call = data("upgradeAndCall(address,address,bytes)", PROXY, IMPL, 0x60) + word(0)
    upgrade_to_and_call = data("upgradeToAndCall(address,bytes)", IMPL, 0x40) + word(0)

    def test_p1_transparent(self):
        chain = FakeChain({(ADMIN, None, data("owner()")): w(OWNER),
                           (ADMIN, OWNER, self.upgrade_and_call): EMPTY},
                          {(PROXY, SLOT_ADMIN): w(ADMIN), (PROXY, SLOT_IMPL): w(IMPL)})
        g = doc(node(PROXY), node(ADMIN), account(OWNER))
        em = PATTERNS[1](ctx(chain, PROXY, g))
        out = self.check(g, em)
        e = self.edges(out)
        up = e[(P + ADMIN, P + PROXY, "upgrade")]
        self.assertEqual((up["power_basis"], up["evidence"][0]["kind"], up["evidence"][0]["value"]),
                         ("standard", "slot", ADMIN))
        own = e[(P + OWNER, P + ADMIN, "acts-as")]
        self.assertEqual((own["power_basis"], own["evidence"][0]["kind"]), ("default", "getter"))
        sim = e[(P + OWNER, P + ADMIN, "upgrade")]
        self.assertEqual((sim["power_basis"], sim["evidence"][0]["signature"], sim["evidence"][0]["args"]),
                         ("simulated", "upgradeAndCall(address,address,bytes)", [PROXY, IMPL, "0x"]))
        p = next(n for n in em["nodes"] if n["id"] == P + PROXY)["proxy"]
        self.assertEqual((p["implementation"], p["admin"]), (P + IMPL, P + ADMIN))
        res = routes.result(out, P + PROXY, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["keys"], res["key_ids"]), ("count", 1, [P + OWNER]))
        # without the simulated call the owner's link is a default: not counted
        chain.calls.pop((ADMIN, OWNER, self.upgrade_and_call))
        out = self.check(g, PATTERNS[1](ctx(chain, PROXY, g)))
        self.assertEqual(routes.result(out, P + PROXY, "upgrade", count_default=False)["status"], "not-resolved")

    def test_p1_no_admin_slot(self):
        self.assertIsNone(PATTERNS[1](ctx(FakeChain({}, {(PROXY, SLOT_IMPL): w(IMPL)}), PROXY, doc(node(PROXY)))))

    def test_p1_admin_is_account(self):
        chain = FakeChain({}, {(PROXY, SLOT_ADMIN): w(ADMIN), (PROXY, SLOT_IMPL): w(IMPL)})
        g = doc(node(PROXY), account(ADMIN))
        out = self.check(g, PATTERNS[1](ctx(chain, PROXY, g)))
        self.assertEqual(list(self.edges(out)), [(P + ADMIN, P + PROXY, "upgrade")])
        self.assertEqual(routes.result(out, P + PROXY, "acts-as", count_default=False)["keys"], 1)

    def test_p2_legacy_slot(self):
        chain = FakeChain({}, {(PROXY, SLOT_LEGACY_ADMIN): w(ADMIN), (PROXY, SLOT_LEGACY_IMPL): w(IMPL)})
        g = doc(node(PROXY), account(ADMIN))
        em = PATTERNS[2](ctx(chain, PROXY, g))
        out = self.check(g, em)
        up = self.edges(out)[(P + ADMIN, P + PROXY, "upgrade")]
        self.assertEqual((up["power_basis"], up["evidence"][0]["slot"]), ("standard", "org.zeppelinos.proxy.admin"))
        self.assertEqual(next(n for n in em["nodes"] if n["id"] == P + PROXY)["proxy"]["implementation"], P + IMPL)
        self.assertEqual(routes.result(out, P + PROXY, "upgrade", count_default=False)["status"], "count")
        self.assertIsNone(PATTERNS[2](ctx(FakeChain({}), PROXY, g)))

    def test_p3_beacon(self):
        chain = FakeChain({(BEACON, None, data("owner()")): w(OWNER),
                           (BEACON, None, data("implementation()")): w(IMPL),
                           (BEACON, OWNER, data("upgradeTo(address)", IMPL)): EMPTY},
                          {(PROXY, SLOT_BEACON): w(BEACON)})
        g = doc(node(PROXY), node(BEACON), account(OWNER))
        em = PATTERNS[3](ctx(chain, PROXY, g))
        out = self.check(g, em)
        e = self.edges(out)
        self.assertEqual(e[(P + BEACON, P + PROXY, "upgrade")]["power_basis"], "standard")
        self.assertEqual(e[(P + OWNER, P + BEACON, "acts-as")]["power_basis"], "default")
        self.assertEqual(e[(P + OWNER, P + BEACON, "upgrade")]["power_basis"], "simulated")
        res = routes.result(out, P + PROXY, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["key_ids"]), ("count", [P + OWNER]))

    def test_p4_uups_by_simulation(self):
        chain = FakeChain({(PROXY, None, data("owner()")): w(OWNER),
                           (PROXY, OWNER, self.upgrade_to_and_call): EMPTY},
                          {(PROXY, SLOT_IMPL): w(IMPL)})
        g = doc(node(PROXY), account(OWNER), account(OTHER),
                edges=[])
        g["nodes"][0]["roles"] = []
        em = PATTERNS[4](ctx(chain, PROXY, g))
        out = self.check(g, em)
        e = self.edges(out)
        self.assertEqual(list(e), [(P + OWNER, P + PROXY, "upgrade")])
        up = e[(P + OWNER, P + PROXY, "upgrade")]
        self.assertEqual([i["kind"] for i in up["evidence"]], ["simulated-call"])   # simulation only, and it says so
        self.assertEqual((up["power_basis"], up["evidence"][0]["contrast_from"]), ("simulated", DEAD))
        self.assertEqual(routes.result(out, P + PROXY, "upgrade", count_default=False)["key_ids"], [P + OWNER])
        # an admin slot makes it pattern 1, not 4
        chain.slots[(PROXY, SLOT_ADMIN)] = w(ADMIN)
        self.assertIsNone(PATTERNS[4](ctx(chain, PROXY, g)))
        # nobody passes: no edge, and no doubt invented here (R-DISC-7 is the sweep's, S03b)
        chain = FakeChain({}, {(PROXY, SLOT_IMPL): w(IMPL)})
        em = PATTERNS[4](ctx(chain, PROXY, g))
        self.check(g, em)
        self.assertEqual((em["edges"], em["gated_powers"]), ([], {}))

    def test_p5_immutable_admin(self):
        calls = {(PROXY, NEWCOMER, self.upgrade_to_and_call): EMPTY}
        chain = FakeChain(calls, {(PROXY, SLOT_IMPL): w(IMPL)})
        g = doc(node(PROXY), node(NEWCOMER))
        em = PATTERNS[5](ctx(chain, PROXY, g, candidates=[NEWCOMER]))
        out = self.check(g, em)
        e = self.edges(out)
        self.assertEqual(list(e), [(P + NEWCOMER, P + PROXY, "upgrade")])
        self.assertEqual(e[(P + NEWCOMER, P + PROXY, "upgrade")]["power_basis"], "simulated")
        self.assertIn(("eth_call", [{"from": DEAD, "to": PROXY, "data": data("admin()")}, hex(BLOCK)]), chain.sent)
        # admin() answering the contrast sender: not this pattern
        calls[(PROXY, DEAD, data("admin()"))] = w(ADMIN)
        self.assertIsNone(PATTERNS[5](ctx(chain, PROXY, g, candidates=[NEWCOMER])))

    def not_resolved(self, em, nid):
        n = next(x for x in em["nodes"] if x["id"] == nid)
        self.assertEqual((n["status"], [r["code"] for r in n["reasons"]]), ("not-resolved", ["unknown-interface"]))
        return n

    def no_self_edge(self, em):
        self.assertFalse([e for e in em["edges"] if e["from"] == e["to"]])

    def test_self_admin_and_beacon_slot(self):
        """Rulings 12, 22: a slot naming the proxy itself gives no edge and a not-resolved proxy, never none-found."""
        g = doc(node(PROXY), node(TARGET), edges=[acts_as(PROXY, TARGET)])
        cases = ((1, {(PROXY, SLOT_ADMIN): w(PROXY), (PROXY, SLOT_IMPL): w(IMPL)}),
                 (2, {(PROXY, SLOT_LEGACY_ADMIN): w(PROXY), (PROXY, SLOT_LEGACY_IMPL): w(IMPL)}),
                 (3, {(PROXY, SLOT_BEACON): w(PROXY)}))
        for n, slots in cases:
            em = PATTERNS[n](ctx(FakeChain({}, slots), PROXY, g))
            out = self.check(g, em)
            self.no_self_edge(em)
            self.not_resolved(em, P + PROXY)
            for at in (PROXY, TARGET):
                res = routes.result(out, P + at, "upgrade", count_default=False)
                self.assertEqual((res["status"], res["reasons"]), ("not-resolved", ["unknown-interface"]), (n, at))
        # a self slot on a proxied wallet: the wallet keeps its kind and is not-resolved
        g = doc(multisig(PROXY, K1), account(K1))
        em = PATTERNS[1](ctx(FakeChain({}, cases[0][1]), PROXY, g))
        self.check(g, em)
        self.assertEqual(self.not_resolved(em, P + PROXY)["kind"], "multisig")

    def test_implementation_is_proxy(self):
        """An implementation slot (or a beacon's implementation()) naming the proxy itself is a cyclic read."""
        g = doc(node(PROXY), account(ADMIN), node(BEACON))
        runs = ((1, {}, {(PROXY, SLOT_ADMIN): w(ADMIN), (PROXY, SLOT_IMPL): w(PROXY)}),
                (3, {(BEACON, None, data("implementation()")): w(PROXY)}, {(PROXY, SLOT_BEACON): w(BEACON)}),
                (4, {}, {(PROXY, SLOT_IMPL): w(PROXY)}),
                (5, {}, {(PROXY, SLOT_IMPL): w(PROXY)}))
        for n, calls, slots in runs:
            em = PATTERNS[n](ctx(FakeChain(calls, slots), PROXY, g))
            self.check(g, em)
            self.no_self_edge(em)
            self.not_resolved(em, P + PROXY)

    def test_owner_is_itself(self):
        """Ruling 19: the doubt sits on the admin or beacon whose owner() names itself; the slot edge stays."""
        for n, at, slots in ((1, ADMIN, {(PROXY, SLOT_ADMIN): w(ADMIN), (PROXY, SLOT_IMPL): w(IMPL)}),
                             (3, BEACON, {(PROXY, SLOT_BEACON): w(BEACON)})):
            chain = FakeChain({(at, None, data("owner()")): w(at), (BEACON, None, data("implementation()")): w(IMPL),
                               (at, at, self.upgrade_and_call): EMPTY,
                               (at, at, data("upgradeTo(address)", IMPL)): EMPTY}, slots)
            g = doc(node(PROXY), node(at))
            em = PATTERNS[n](ctx(chain, PROXY, g))
            self.check(g, em)
            self.no_self_edge(em)
            self.not_resolved(em, P + at)
            self.assertEqual([(e["from"], e["to"]) for e in em["edges"]], [(P + at, P + PROXY)])
            self.assertEqual(next(x for x in em["nodes"] if x["id"] == P + PROXY)["status"], "resolved")
            self.assertFalse([p for m, p in chain.sent if m == "eth_call" and p[0].get("from") == p[0]["to"]])
        # UUPS whose owner() is the proxy itself
        chain = FakeChain({(PROXY, None, data("owner()")): w(PROXY)}, {(PROXY, SLOT_IMPL): w(IMPL)})
        g = doc(node(PROXY))
        em = PATTERNS[4](ctx(chain, PROXY, g))
        self.check(g, em)
        self.not_resolved(em, P + PROXY)

    def test_guards(self):
        slots = {(PROXY, SLOT_ADMIN): w(ADMIN), (PROXY, SLOT_IMPL): w(IMPL)}
        # set_proxy: a proxied wallet keeps its kind; no contract node replaces it
        g = doc(multisig(PROXY, K1), account(K1), account(ADMIN))
        em = PATTERNS[1](ctx(FakeChain({}, slots), PROXY, g))
        self.check(g, em)
        self.assertEqual(em["nodes"], [])
        # _owner: an account admin is never asked owner()
        chain = FakeChain({(ADMIN, None, data("owner()")): w(OWNER)}, slots)
        g = doc(node(PROXY), account(ADMIN), account(OWNER))
        em = PATTERNS[1](ctx(chain, PROXY, g))
        self.assertFalse([p for m, p in chain.sent if m == "eth_call" and p[0]["to"] == ADMIN])
        self.assertEqual(len(em["edges"]), 1)
        # _owner on a self owner -> None; simulate from the contract itself -> nothing sent
        chain = FakeChain({(ADMIN, None, data("owner()")): w(ADMIN), (ADMIN, ADMIN, self.upgrade_and_call): EMPTY})
        em = proxy._Em(ctx(chain, PROXY, doc(node(PROXY), node(ADMIN))))
        self.assertIsNone(proxy._owner(em, ADMIN))
        sent = len(chain.sent)
        self.assertFalse(em.simulate(P + ADMIN, "upgradeAndCall(address,address,bytes)", P + ADMIN, [],
                                     proxy=PROXY, implementation=IMPL))
        self.assertEqual(len(chain.sent), sent)
        # getter_edge: owner() is a field probe on a delayed-executor timelock: no acts-as edge from its owner
        chain = FakeChain({(ADMIN, None, data("owner()")): w(OWNER)}, slots)
        g = doc(node(PROXY), node(ADMIN, "timelock", flavour="delayed-executor", delay_seconds=0,
                                   delay_is_floor=False, proposers=[], executors=[], admins=[], cancellers=[],
                                   open_execution=False, roles_complete=True), account(OWNER))
        em = PATTERNS[1](ctx(chain, PROXY, g))
        self.check(g, em)
        self.assertNotIn((P + OWNER, P + ADMIN, "acts-as"), self.edges(merge(g, em)))
        # _send: an answer that is not hex is not a chain answer
        for bad in ("0x" + "1" * 63 + "z", 7, "12"):
            with self.assertRaises(proxy.RpcError):
                PATTERNS[1](ctx(FakeChain({}, {(PROXY, SLOT_ADMIN): bad}), PROXY, doc(node(PROXY))))

    def test_later_hop_answers(self):
        """Ruling 31: on a later hop a revert or wrong-shape answer makes the node being read not-resolved
        (a `contract` stub when its kind is another pack's) and keeps the edge that led to it; an endpoint
        fault is raised, never caught."""
        slots = {(PROXY, SLOT_ADMIN): w(ADMIN), (PROXY, SLOT_IMPL): w(IMPL), (PROXY, SLOT_BEACON): w(BEACON)}
        for n, at, sig in ((1, ADMIN, "owner()"), (3, BEACON, "owner()"), (3, BEACON, "implementation()")):
            for ans, kind in ((None, "contract"), ("0x" + "1" * 64, "contract"), (EMPTY, "contract"),
                              (None, "multisig")):
                calls = {(ADMIN, None, data("owner()")): w(OWNER), (BEACON, None, data("owner()")): w(OWNER),
                         (BEACON, None, data("implementation()")): w(IMPL)}
                calls[(at, None, data(sig))] = ans
                g = doc(node(PROXY), multisig(at, K1) if kind == "multisig" else node(at), account(K1),
                        account(OWNER))
                em = PATTERNS[n](ctx(FakeChain(calls, slots), PROXY, g))
                self.check(g, em)
                d = self.not_resolved(em, P + at)
                self.assertEqual(d["kind"], "contract")
                self.assertIn((P + at, P + PROXY, "upgrade"), self.edges(merge(g, em)))
                self.assertEqual(next(x for x in em["nodes"] if x["id"] == P + PROXY)["status"], "resolved")
        # a zero owner is a clean answer: no doubt
        em = PATTERNS[1](ctx(FakeChain({(ADMIN, None, data("owner()")): FALSE}, slots), PROXY, doc(node(PROXY))))
        self.assertEqual([x["id"] for x in em["nodes"]], [P + PROXY])

        class Down(FakeChain):
            def send(self, items):
                if isinstance(items[0][1][0], dict) and items[0][1][0]["to"] == ADMIN:
                    raise proxy.RpcError("timeout")
                return super().send(items)
        with self.assertRaises(proxy.RpcError):
            PATTERNS[1](ctx(Down({}, slots), PROXY, doc(node(PROXY), node(ADMIN))))

    def test_asserted_edge_gated(self):
        """Ruling 28: an asserted edge of power p into X puts (p, power-not-established) in X's gated_powers,
        unless a counted edge with the same from, to and power exists."""
        item = {"kind": "getter", "at": P + TARGET, "signature": "notListed()", "value": K1}
        e_id = graph.edge_id(P + K1, P + TARGET, "upgrade")
        for counted, want in (([], {P + TARGET: [{"power": "upgrade", "code": "power-not-established"}]}),
                              ([dict(acts_as(K1, TARGET), id=e_id, power="upgrade")], {})):
            g = doc(node(TARGET), account(K1), edges=counted)
            em = proxy._Em(ctx(FakeChain({}), TARGET, g))
            em.edge(P + K1, P + TARGET, "upgrade", item, "notListed()")
            out = em.out()
            self.assertEqual((out["edges"][0]["status"], out["gated_powers"]), ("asserted", want))
        # every edge the patterns make from listed reads fits: established, nothing gated
        chain = FakeChain({(ADMIN, None, data("owner()")): w(OWNER)}, {(PROXY, SLOT_ADMIN): w(ADMIN)})
        em = PATTERNS[1](ctx(chain, PROXY, doc(node(PROXY), node(ADMIN), account(OWNER))))
        self.assertEqual(({e["status"] for e in em["edges"]}, em["gated_powers"]), ({"established"}, {}))

    def test_record_compare(self):
        """A revert is recorded as compared by revert; an answer exactly."""
        chain = FakeChain({}, {(PROXY, SLOT_ADMIN): w(ADMIN), (PROXY, SLOT_IMPL): w(IMPL)})
        em = PATTERNS[1](ctx(chain, PROXY, doc(node(PROXY), node(ADMIN))))       # owner() reverts
        got = {r["argv"][3]: (r["outcome"], r["compare"]) for r in em["evidence"]}
        self.assertEqual((got["owner()"], got[SLOT_ADMIN]), (("revert", "revert"), ("value", "exact")))

    def test_contrast_avoids_senders(self):
        """CS 2.2 rule 2: the contrast sender is 0x...dead unless it is a sender into the contract already."""
        slots = {(PROXY, SLOT_ADMIN): w(ADMIN), (PROXY, SLOT_IMPL): w(IMPL)}
        chain = FakeChain({(ADMIN, None, data("owner()")): w(OWNER), (ADMIN, OWNER, self.upgrade_and_call): EMPTY},
                          slots)
        g = doc(node(PROXY), node(ADMIN), account(OWNER), account(DEAD), edges=[acts_as(DEAD, ADMIN)])
        em = PATTERNS[1](ctx(chain, PROXY, g))
        self.check(g, em)
        sim = next(e for e in em["edges"] if e["power_basis"] == "simulated")
        self.assertEqual(sim["evidence"][-1]["contrast_from"], powertest.CONTRAST_ALT)

    def test_senders_same_chain_only(self):
        """_try_senders: a sender on another chain, or T itself, is never tried."""
        far = "eip155:10:" + K1
        calls = {(PROXY, K1, self.upgrade_to_and_call): EMPTY, (PROXY, PROXY, self.upgrade_to_and_call): EMPTY}
        chain = FakeChain(calls, {(PROXY, SLOT_IMPL): w(IMPL)})
        g = doc(node(PROXY), dict(account(K1), id=far))
        g["edges"] = [dict(acts_as(K1, PROXY), id=graph.edge_id(far, P + PROXY, "upgrade"), **{"from": far})]
        for n in (4, 5):
            em = PATTERNS[n](ctx(chain, PROXY, g, candidates=[PROXY]))
            self.assertEqual(em["edges"], [], n)
            self.assertFalse([q for m, q in chain.sent if m == "eth_call" and q[0].get("from") in (K1, PROXY)])

    def test_proxy_field_evidence(self):
        chain = FakeChain({}, {(PROXY, SLOT_ADMIN): w(ADMIN), (PROXY, SLOT_IMPL): w(IMPL)})
        g = doc(node(PROXY), account(ADMIN))
        em = PATTERNS[1](ctx(chain, PROXY, g))
        fe = em["annotations"][P + PROXY]["field_evidence"]
        ids = {r["id"]: r for r in em["evidence"]}
        self.assertEqual(sorted(ids[i]["argv"][3] for i in fe["proxy"]), sorted([SLOT_ADMIN, SLOT_IMPL]))

    def test_malformed_slots_no_exception(self):
        chain = FakeChain({}, {(PROXY, SLOT_ADMIN): "0x" + "1" * 64, (PROXY, SLOT_BEACON): "0x12",
                               (PROXY, SLOT_IMPL): "0x" + "f" * 64})
        for n in (1, 3, 4, 5):
            self.assertIsNone(PATTERNS[n](ctx(chain, PROXY, doc(node(PROXY)))))
        # a storage answer longer than one word is not a slot value
        chain = FakeChain({}, {(PROXY, SLOT_ADMIN): w(ADMIN) + word(0), (PROXY, SLOT_IMPL): w(IMPL)})
        self.assertIsNone(PATTERNS[1](ctx(chain, PROXY, doc(node(PROXY)))))


class Timelock(Base):
    def answers(self, holders, open_exec=False, delay=172800):
        """holders: {role name: [addresses]}; every other hasRole on TL answers false."""
        calls = {(TL, None, data("getMinDelay()")): w(delay)}
        for name, role in ROLE.items():
            for who in [ZERO] + list(A.values()):
                yes = who in holders.get(name, []) or (open_exec and name == "EXECUTOR_ROLE" and who == ZERO)
                calls[(TL, None, data(HAS, role, who))] = TRUE if yes else FALSE
        return calls

    def logs(self, holders, extra=()):
        raw, i = [], 0
        for name, whos in holders.items():
            for who in whos:
                raw.append(granted(TL, ROLE[name], who, i))
                i += 1
        return logsource.LogSource("blockscout", http_get=FakeLogs(raw + list(extra)))

    def graph(self):
        return doc(account(K1), account(K2), account(K3), multisig(S1, K1), multisig(S2, K2, K3),
                   node(TL, "contract"), node(TARGET), edges=[acts_as(TL, TARGET)])

    def run17(self, holders, open_exec=False, logs=True, slots=None, candidates=()):
        g = self.graph()
        chain = FakeChain(self.answers(holders, open_exec), slots)
        em = PATTERNS[17](ctx(chain, TL, g, logs=self.logs(holders) if logs else None, candidates=candidates))
        return em, self.check(g, em)

    def test_timelock_executor_needed(self):
        holders = {"PROPOSER_ROLE": [S1, S2], "EXECUTOR_ROLE": [S2], "CANCELLER_ROLE": [S1, S2],
                   "TIMELOCK_ADMIN_ROLE": [TL]}
        em, out = self.run17(holders)
        t = next(n for n in em["nodes"] if n["id"] == P + TL)
        self.assertEqual((t["kind"], t["flavour"], t["delay_seconds"], t["open_execution"], t["roles_complete"]),
                         ("timelock", "oz", 172800, False, True))
        self.assertEqual((t["proposers"], t["executors"]), ([P + S1, P + S2], [P + S2]))
        self.assertEqual(t["admins"], [P + TL])
        self.assertEqual(em["edges"], [])                 # proposers, executors, cancellers: field probes
        ways = routes.ways(out, P + TARGET, "upgrade", False)
        self.assertFalse([x for x in ways if set(x["keys"]) <= {P + K1}])   # the proposer-only Safe alone: no way
        res = routes.result(out, P + TARGET, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["key_ids"], res["delay_seconds"]),
                         ("count", [P + K2, P + K3], 172800))
        # only the proposer-only Safe as proposer: proposer and executor are joined
        holders["PROPOSER_ROLE"] = [S1]
        em, out = self.run17(holders)
        res = routes.result(out, P + TARGET, "upgrade", count_default=False)
        self.assertEqual(res["key_ids"], [P + K1, P + K2, P + K3])

    def test_open_execution(self):
        holders = {"PROPOSER_ROLE": [S1], "TIMELOCK_ADMIN_ROLE": [TL]}
        em, out = self.run17(holders, open_exec=True)
        t = next(n for n in em["nodes"] if n["id"] == P + TL)
        self.assertEqual((t["open_execution"], t["executors"], t["roles_complete"]), (True, [], True))
        self.assertNotIn(P + ZERO, str(em["nodes"]))
        res = routes.result(out, P + TARGET, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["key_ids"], res["delay_seconds"]), ("count", [P + K1], 172800))

    def test_empty_timelock_not_resolved(self):
        em, out = self.run17({}, logs=False)
        t = next(n for n in em["nodes"] if n["id"] == P + TL)
        self.assertEqual((t["proposers"], t["roles_complete"], t["status"]), ([], False, "resolved"))
        res = routes.result(out, P + TARGET, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["reasons"]), ("not-resolved", ["members-not-enumerable"]))
        self.assertNotEqual(res["status"], "none-found")
        # a complete log replay that found holders, but a later upgrade of the timelock: still incomplete (R-LOG-4)
        holders = {"PROPOSER_ROLE": [S2], "EXECUTOR_ROLE": [S2], "TIMELOCK_ADMIN_ROLE": [TL]}
        g = self.graph()
        chain = FakeChain(self.answers(holders), {(TL, SLOT_IMPL): w(IMPL)})
        ups = [{"address": TL, "blockNumber": hex(b), "transactionHash": "0x" + "%064x" % (90 + b), "logIndex": "0x1",
                "data": "0x", "topics": [UPGRADED, w(IMPL)]} for b in (1, 500)]
        em = PATTERNS[17](ctx(chain, TL, g, logs=self.logs(holders, ups)))
        out = self.check(g, em)
        self.assertFalse(next(n for n in em["nodes"] if n["id"] == P + TL)["roles_complete"])
        self.assertEqual(routes.result(out, P + TARGET, "upgrade", count_default=False)["status"], "at-most")
        # the same with only the deployment's own Upgraded log: complete
        em = PATTERNS[17](ctx(chain, TL, g, logs=self.logs(holders, ups[:1])))
        self.assertTrue(next(n for n in em["nodes"] if n["id"] == P + TL)["roles_complete"])

    def test_admin_grant_roles_edge(self):
        holders = {"PROPOSER_ROLE": [S2], "EXECUTOR_ROLE": [S2], "TIMELOCK_ADMIN_ROLE": [TL, K1]}
        g = self.graph()
        calls = self.answers(holders)
        grant = data("grantRole(bytes32,address)", ROLE["TIMELOCK_ADMIN_ROLE"], DEAD)
        calls[(TL, K1, grant)] = EMPTY
        em = PATTERNS[17](ctx(FakeChain(calls), TL, g, logs=self.logs(holders)))
        out = self.check(g, em)
        t = next(n for n in em["nodes"] if n["id"] == P + TL)
        self.assertEqual(t["admins"], sorted([P + K1, P + TL]))
        e = self.edges(out)
        self.assertEqual(set(e), {(P + K1, P + TL, "grant-roles"), (P + TL, P + TARGET, "upgrade")})
        gr = e[(P + K1, P + TL, "grant-roles")]
        self.assertEqual((gr["power_basis"], sorted(i["kind"] for i in gr["evidence"])),
                         ("simulated", ["role-check", "simulated-call"]))
        self.assertEqual(em["gated_powers"], {})          # a timelock that is its own admin: no gated grant-roles
        res = routes.result(out, P + TARGET, "upgrade", count_default=False)
        self.assertEqual((res["key_ids"], res["delay_seconds"]), ([P + K1], 172800))   # IN': the admin waits too
        # grantRole not passing: the role hit's default edge, uncertain
        calls.pop((TL, K1, grant))
        em = PATTERNS[17](ctx(FakeChain(calls), TL, g, logs=self.logs(holders)))
        out = self.check(g, em)
        self.assertEqual(self.edges(out)[(P + K1, P + TL, "grant-roles")]["power_basis"], "default")
        # an admin holding both admin roles: each role check is evidence, and each grantRole is tried
        holders = {"PROPOSER_ROLE": [S2], "EXECUTOR_ROLE": [S2], "TIMELOCK_ADMIN_ROLE": [TL, K1],
                   "DEFAULT_ADMIN_ROLE": [K1]}
        em, out = self.run17(holders)
        gr = self.edges(out)[(P + K1, P + TL, "grant-roles")]
        self.assertEqual(sorted(i["role"] for i in gr["evidence"]),
                         sorted([ROLE["TIMELOCK_ADMIN_ROLE"], ROLE["DEFAULT_ADMIN_ROLE"]]))
        self.assertFalse([e for e in em["edges"] if e["from"] == e["to"]])
        # v5 form: DEFAULT_ADMIN_ROLE
        holders = {"PROPOSER_ROLE": [S2], "EXECUTOR_ROLE": [S2], "DEFAULT_ADMIN_ROLE": [TL, K1]}
        em, out = self.run17(holders)
        gr = self.edges(out)[(P + K1, P + TL, "grant-roles")]
        self.assertEqual(gr["evidence"][0]["role"], ROLE["DEFAULT_ADMIN_ROLE"])

    def test_candidates_without_logs(self):
        holders = {"PROPOSER_ROLE": [S2], "EXECUTOR_ROLE": [S2]}
        em, out = self.run17(holders, logs=False, candidates=[S2])
        t = next(n for n in em["nodes"] if n["id"] == P + TL)
        self.assertEqual((t["proposers"], t["roles_complete"]), ([P + S2], False))
        res = routes.result(out, P + TARGET, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["keys"]), ("at-most", 2))

    def test_p17_trigger_and_malformed(self):
        g = self.graph()
        self.assertIsNone(PATTERNS[17](ctx(FakeChain({}), TL, g)))
        calls = {(TL, None, data("getMinDelay()")): w(5)}          # hasRole does not answer: kind's reads failed
        self.assertIsNone(PATTERNS[17](ctx(FakeChain(calls), TL, g)))
        calls = self.answers({"PROPOSER_ROLE": [S1]})
        calls[(TL, None, data("getMinDelay()"))] = "0x" + "f" * 64   # past 2**53 - 1: saturates, floor (ruling 31)
        calls[(TL, None, data(HAS, ROLE["EXECUTOR_ROLE"], S1))] = "0x" + "2" * 64   # no clear answer
        chain = FakeChain(calls)
        em = PATTERNS[17](ctx(chain, TL, g, candidates=[S1]))
        # no cap constant here: one hasRole per (role, nominee) plus a contrast check, 43 reads; no re-reads
        self.assertLessEqual(len(chain.sent), 100)
        self.check(g, em)
        t = next(n for n in em["nodes"] if n["id"] == P + TL)
        self.assertEqual((t["delay_seconds"], t["delay_is_floor"], t["roles_complete"]), (2 ** 53 - 1, True, False))


    def tl(self, em):
        return next(n for n in em["nodes"] if n["id"] == P + TL)

    def test_two_word_and_malformed_answers(self):
        """Ruling 13: a longer whole-word answer is read by its first word; any other malformed answer is doubt."""
        holders = {"PROPOSER_ROLE": [S2], "EXECUTOR_ROLE": [S2], "TIMELOCK_ADMIN_ROLE": [TL]}
        g = self.graph()
        calls = self.answers(holders)
        calls[(TL, None, data("getMinDelay()"))] = w(3600) + word(7)
        calls[(TL, None, data(HAS, ROLE["PROPOSER_ROLE"], S2))] = TRUE + word(0)
        em = PATTERNS[17](ctx(FakeChain(calls), TL, g, candidates=[S2]))
        self.check(g, em)
        t = self.tl(em)
        self.assertEqual((t["delay_seconds"], t["proposers"], t["status"]), (3600, [P + S2], "resolved"))
        for bad in ("0x12", "0x" + "1" * 63, "0x" + "1" * 100):
            for sig in ("getMinDelay()", HAS):
                c = dict(calls)
                c[(TL, None, data("getMinDelay()") if sig == "getMinDelay()"
                   else data(HAS, ROLE["PROPOSER_ROLE"], ZERO))] = bad
                em = PATTERNS[17](ctx(FakeChain(c), TL, g, candidates=[S2]))
                out = self.check(g, em)
                t = self.tl(em)
                self.assertEqual((t["status"], t["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
                self.assertEqual("delay_seconds" in t, sig != "getMinDelay()")
                res = routes.result(out, P + TARGET, "upgrade", count_default=False)
                self.assertIn(res["status"], ("at-most", "not-resolved"))
                self.assertIn("unknown-interface", res["reasons"])
        # no answer at all: not this pattern
        for sig, ans in (("getMinDelay()", EMPTY), ("getMinDelay()", None), (HAS, EMPTY), (HAS, None)):
            c = dict(calls)
            c[(TL, None, data("getMinDelay()") if sig == "getMinDelay()"
               else data(HAS, ROLE["PROPOSER_ROLE"], ZERO))] = ans
            self.assertIsNone(PATTERNS[17](ctx(FakeChain(c), TL, g)))

    def test_roles_complete_cites_coverage(self):
        """R-REC-2, 5.1: roles_complete cites the R-LOG-2 coverage record of every role query."""
        holders = {"PROPOSER_ROLE": [S2], "EXECUTOR_ROLE": [S2], "TIMELOCK_ADMIN_ROLE": [TL]}
        em, out = self.run17(holders)
        self.assertTrue(self.tl(em)["roles_complete"])
        recs = {r["id"]: r for r in em["evidence"]}
        cited = [recs[i] for i in em["annotations"][P + TL]["field_evidence"]["roles_complete"]]
        logs = [r for r in cited if r["argv"][:2] == ["cast", "logs"]]
        self.assertEqual(sorted(r["argv"][r["argv"].index(logsource.ROLE_GRANTED) + 1] for r in logs),
                         sorted(ROLE.values()))
        for r in logs:
            cov = json.loads(r["output"])
            self.assertEqual((cov["deployment"], cov["ranges"], cov["snapshot"]), ([1, "recorded"], [[1, BLOCK]], BLOCK))
        fe = em["annotations"][P + TL]["field_evidence"]
        self.assertEqual(sorted(fe), ["admins", "delay_seconds", "executors", "open_execution", "proposers",
                                      "roles_complete"])
        # a proxied timelock also cites the upgrade queries
        em = PATTERNS[17](ctx(FakeChain(self.answers(holders), {(TL, SLOT_IMPL): w(IMPL)}), TL, self.graph(),
                              logs=self.logs(holders, [upgraded(TL, 1)])))
        recs = {r["id"]: r for r in em["evidence"]}
        cited = [recs[i]["argv"] for i in em["annotations"][P + TL]["field_evidence"]["roles_complete"]]
        self.assertIn(UPGRADED, [a for argv in cited for a in argv])
        self.assertIn(BEACON_UPGRADED, [a for argv in cited for a in argv])

    def test_upgrades_in_range(self):
        """Ruling 22: the beacon slot too; more than one Upgraded/BeaconUpgraded log, or one after the deployment
        block, makes the roles incomplete."""
        holders = {"PROPOSER_ROLE": [S2], "EXECUTOR_ROLE": [S2], "TIMELOCK_ADMIN_ROLE": [TL]}
        cases = ((SLOT_BEACON, [upgraded(TL, 1, 0, BEACON_UPGRADED)], True),
                 (SLOT_BEACON, [], False),                          # ruling 34: no constructor log
                 (SLOT_IMPL, [], False),
                 (SLOT_ADMIN, [], False),
                 (SLOT_LEGACY_ADMIN, [], False),
                 (SLOT_ADMIN, [upgraded(TL, 1)], True),
                 (SLOT_BEACON, [upgraded(TL, 500, 0, BEACON_UPGRADED)], False),
                 (SLOT_BEACON, [upgraded(TL, 1, 0, BEACON_UPGRADED), upgraded(TL, 1, 3, BEACON_UPGRADED)], False),
                 (SLOT_IMPL, [upgraded(TL, 1), upgraded(TL, 1, 2)], False),
                 (SLOT_IMPL, [upgraded(TL, 1), upgraded(TL, 1, 2, BEACON_UPGRADED)], False),
                 (SLOT_LEGACY_IMPL, [upgraded(TL, 7)], False),
                 (SLOT_IMPL, [upgraded(TL, 1)], True),
                 (SLOT_BEACON, [upgraded(BEACON, 1, 0, BEACON_UPGRADED)], False),  # another contract's log
                 (SLOT_BEACON, [upgraded(TL, 1, 0, BEACON_UPGRADED), upgraded(BEACON, 1)], True),  # its constructor
                 (SLOT_BEACON, [upgraded(BEACON, 400)], False),     # the beacon itself upgraded in the range
                 (SLOT_BEACON, [upgraded(TL, 1, 0, BEACON_UPGRADED), upgraded(BEACON, 1), upgraded(BEACON, 1, 1)],
                  False))
        for slot, ups, want in cases:
            g = self.graph()
            em = PATTERNS[17](ctx(FakeChain(self.answers(holders), {(TL, slot): w(BEACON)}), TL, g,
                                  logs=self.logs(holders, ups)))
            out = self.check(g, em)
            self.assertEqual(self.tl(em)["roles_complete"], want, (slot, ups))
            self.assertEqual(routes.result(out, P + TARGET, "upgrade", count_default=False)["status"],
                             "count" if want else "at-most")
        # ruling 34: a beacon that is itself a proxy needs its own constructor log
        for ups, want in (([upgraded(TL, 1, 0, BEACON_UPGRADED)], False),
                          ([upgraded(TL, 1, 0, BEACON_UPGRADED), upgraded(BEACON, 1)], True),
                          ([upgraded(TL, 1, 0, BEACON_UPGRADED), upgraded(BEACON, 1), upgraded(BEACON, 9)], False)):
            chain = FakeChain(self.answers(holders), {(TL, SLOT_BEACON): w(BEACON), (BEACON, SLOT_IMPL): w(IMPL)})
            em = PATTERNS[17](ctx(chain, TL, self.graph(), logs=self.logs(holders, ups)))
            self.assertEqual(self.tl(em)["roles_complete"], want, ups)
        # a beacon behind a beacon is not followed; a beacon with no creation record or log cannot be checked
        chain = FakeChain(self.answers(holders), {(TL, SLOT_BEACON): w(BEACON), (BEACON, SLOT_BEACON): w(IMPL)})
        em = PATTERNS[17](ctx(chain, TL, self.graph(),
                              logs=self.logs(holders, [upgraded(TL, 1, 0, BEACON_UPGRADED), upgraded(BEACON, 1)])))
        self.assertFalse(self.tl(em)["roles_complete"])
        chain = FakeChain(self.answers(holders), {(TL, SLOT_BEACON): w(BEACON)})
        em = PATTERNS[17](ctx(chain, TL, self.graph(), logs=logsource.LogSource("blockscout", http_get=NoCreation(
            raw_grants(holders) + [upgraded(TL, 1, 0, BEACON_UPGRADED)], BEACON))))
        self.assertFalse(self.tl(em)["roles_complete"])
        # a beacon slot naming the timelock itself: a cyclic read, not complete
        chain = FakeChain(self.answers(holders), {(TL, SLOT_BEACON): w(TL)})
        em = PATTERNS[17](ctx(chain, TL, self.graph(), logs=self.logs(holders, [upgraded(TL, 1, 0, BEACON_UPGRADED)])))
        self.assertFalse(self.tl(em)["roles_complete"])
        # upgrade queries that fail or cannot be read whole: completeness is not claimed
        raw = [granted(TL, ROLE[n], x, i) for i, (n, x) in enumerate((n, x) for n, xs in holders.items() for x in xs)]
        for how in ("error", "cut", "cut-beacon"):
            em = PATTERNS[17](ctx(FakeChain(self.answers(holders), {(TL, SLOT_IMPL): w(IMPL)}), TL, self.graph(),
                                  logs=logsource.LogSource("blockscout", http_get=BadUpgradeLogs(
                                      raw + [upgraded(TL, 1)], how))))
            self.assertFalse(self.tl(em)["roles_complete"], how)
            em = PATTERNS[17](ctx(FakeChain(self.answers(holders)), TL, self.graph(),     # not a proxy: complete
                                  logs=logsource.LogSource("blockscout", http_get=BadUpgradeLogs(raw, how))))
            self.assertTrue(self.tl(em)["roles_complete"], how)
        # the deployment's own log is allowed in the deployment block, wherever that is
        for block, want in ((5, True), (6, False)):
            em = PATTERNS[17](ctx(FakeChain(self.answers(holders), {(TL, SLOT_IMPL): w(IMPL)}), TL, self.graph(),
                                  logs=logsource.LogSource("blockscout",
                                                           http_get=LateDeploy(raw + [upgraded(TL, block)]))))
            self.assertEqual(self.tl(em)["roles_complete"], want, block)
        # a malformed slot word may be a proxy: completeness is not claimed
        em = PATTERNS[17](ctx(FakeChain(self.answers(holders), {(TL, SLOT_BEACON): "0x" + "f" * 64}), TL, self.graph(),
                              logs=self.logs(holders, [upgraded(TL, 1, 0, BEACON_UPGRADED)])))
        self.assertFalse(self.tl(em)["roles_complete"])

    def test_log_faults_are_doubt(self):
        """Ruling 17: a log fault (rpc timeout, Blockscout error, no deployment block) is doubt, never an exception."""
        holders = {"PROPOSER_ROLE": [S2], "EXECUTOR_ROLE": [S2], "TIMELOCK_ADMIN_ROLE": [TL]}
        raw = [granted(TL, ROLE[n], x, i) for i, (n, x) in
               enumerate((n, x) for n, xs in holders.items() for x in xs)]

        class Timeout(FakeChain):
            def send(self, items):
                if items[0][0] == "eth_getLogs":
                    raise proxy.RpcError("timeout")
                return super().send(items)

        sources = (lambda c: logsource.LogSource("rpc", chain=c),
                   lambda c: logsource.LogSource("blockscout", http_get=LogTimeout(raw)),
                   lambda c: logsource.LogSource("blockscout", http_get=OtherCreation(raw)))
        for make in sources:
            g = self.graph()
            chain = Timeout(self.answers(holders))
            em = PATTERNS[17](ctx(chain, TL, g, logs=make(chain)))
            out = self.check(g, em)
            self.assertEqual((self.tl(em)["roles_complete"], self.tl(em)["proposers"]), (False, [P + S2]))
            res = routes.result(out, P + TARGET, "upgrade", count_default=False)
            self.assertEqual((res["status"], res["reasons"]), ("at-most", ["members-not-enumerable"]))
        # a failed trigger read still raises (ruling 9)
        with self.assertRaises(proxy.RpcError):
            PATTERNS[17](ctx(_Failing(), TL, self.graph()))

    def test_timelock_in_its_own_lists(self):
        """Ruling 12: a timelock as its own only proposer (or only executor, execution not open) hides who can act:
        kept in the list, no self edge, node not-resolved. Beside another proposer it hides nothing."""
        em, out = self.run17({"PROPOSER_ROLE": [TL], "EXECUTOR_ROLE": [S2], "TIMELOCK_ADMIN_ROLE": [TL]})
        t = self.tl(em)
        self.assertEqual((t["proposers"], t["status"], t["reasons"]),
                         ([P + TL], "not-resolved", [{"code": "unknown-interface"}]))
        self.assertFalse([e for e in em["edges"] if e["from"] == e["to"]])
        res = routes.result(out, P + TARGET, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["reasons"]), ("not-resolved", ["unknown-interface"]))
        em, _ = self.run17({"PROPOSER_ROLE": [S2], "EXECUTOR_ROLE": [TL], "TIMELOCK_ADMIN_ROLE": [TL]})
        self.assertEqual(self.tl(em)["status"], "not-resolved")
        em, _ = self.run17({"PROPOSER_ROLE": [S2], "EXECUTOR_ROLE": [TL], "TIMELOCK_ADMIN_ROLE": [TL]}, open_exec=True)
        self.assertEqual(self.tl(em)["status"], "resolved")
        em, out = self.run17({"PROPOSER_ROLE": [TL, S2], "EXECUTOR_ROLE": [S2], "TIMELOCK_ADMIN_ROLE": [TL]})
        self.assertEqual((self.tl(em)["proposers"], self.tl(em)["status"]), (sorted([P + TL, P + S2]), "resolved"))
        res = routes.result(out, P + TARGET, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["key_ids"]), ("count", [P + K2, P + K3]))

    def test_true_for_contrast(self):
        """Ruling 26: a role check true for the contrast sender proves nothing: node not-resolved, no edge from it."""
        holders = {"PROPOSER_ROLE": [S2], "EXECUTOR_ROLE": [S2], "TIMELOCK_ADMIN_ROLE": [TL, K1]}
        for role in ("TIMELOCK_ADMIN_ROLE", "PROPOSER_ROLE"):
            calls = self.answers(holders)
            calls[(TL, None, data(HAS, ROLE[role], DEAD))] = TRUE
            g = self.graph()
            em = PATTERNS[17](ctx(FakeChain(calls), TL, g, logs=self.logs(holders)))
            out = self.check(g, em)
            t = self.tl(em)
            self.assertEqual((t["status"], t["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
            field = "admins" if role == "TIMELOCK_ADMIN_ROLE" else "proposers"
            self.assertEqual(t[field], [])
            self.assertEqual([e for e in em["edges"] if e["to"] == P + TL] != [], role != "TIMELOCK_ADMIN_ROLE")
            self.assertNotEqual(routes.result(out, P + TARGET, "upgrade", count_default=False)["status"], "count")

    def test_call_fault_in_log_logic_raises(self):
        """Ruling 25: a role check sent while enumerating logs is a call read; its endpoint fault is raised."""
        holders = {"PROPOSER_ROLE": [S2, NEWCOMER], "EXECUTOR_ROLE": [S2], "TIMELOCK_ADMIN_ROLE": [TL]}

        class Down(FakeChain):
            def send(self, items):
                if any(NEWCOMER[2:] in p[0].get("data", "") for _, p in items):
                    raise proxy.RpcError("timeout")
                return super().send(items)
        with self.assertRaises(proxy.RpcError):
            PATTERNS[17](ctx(Down(self.answers(holders)), TL, self.graph(), logs=self.logs(holders)))

    def test_nominee_sources(self):
        """Holders come from logs, candidates and the timelock itself; the zero address is never a member."""
        # from logs only (not in the graph, not a candidate)
        holders = {"PROPOSER_ROLE": [S2, NEWCOMER], "EXECUTOR_ROLE": [S2, ZERO], "TIMELOCK_ADMIN_ROLE": [TL]}
        g = self.graph()
        em = PATTERNS[17](ctx(FakeChain(self.answers(holders)), TL, g, logs=self.logs(holders)))
        g2 = doc(*g["nodes"], account(NEWCOMER), edges=g["edges"])         # S12a's stub (ruling 20a)
        self.check(g2, em)
        t = self.tl(em)
        self.assertEqual((t["proposers"], t["executors"], t["roles_complete"]),
                         (sorted([P + S2, P + NEWCOMER]), [P + S2], True))
        self.assertNotIn(ZERO, str(em["nodes"]))
        # from candidates only, and the timelock itself with no logs (and not yet a node of the graph)
        holders = {"PROPOSER_ROLE": [NEWCOMER], "EXECUTOR_ROLE": [S2], "TIMELOCK_ADMIN_ROLE": [TL]}
        g3 = doc(*[n for n in g["nodes"] if n["id"] != P + TL])
        em = PATTERNS[17](ctx(FakeChain(self.answers(holders)), TL, g3, candidates=[NEWCOMER, ZERO]))
        self.check(g2, em)
        t = self.tl(em)
        self.assertEqual((t["proposers"], t["admins"], t["roles_complete"]), ([P + NEWCOMER], [P + TL], False))

    def test_unclear_role_answers(self):
        """Ruling 26, with complete logs: a hasRole answer that is not clearly 0 or 1 (for a nominee or the open
        probe), or a holder confirmed at the block with no grant log, makes the roles incomplete."""
        holders = {"PROPOSER_ROLE": [S2], "EXECUTOR_ROLE": [S2], "TIMELOCK_ADMIN_ROLE": [TL]}
        unclear = ((K1, "PROPOSER_ROLE", "0x" + "0" * 63 + "2"), (ZERO, "EXECUTOR_ROLE", "0x" + "0" * 63 + "2"),
                   (K1, "PROPOSER_ROLE", EMPTY), (K1, "PROPOSER_ROLE", None), (K1, "PROPOSER_ROLE", "0x01"),
                   (K1, "PROPOSER_ROLE", "0x" + "1" + "0" * 62 + "1"),
                   (K1, "PROPOSER_ROLE", TRUE))                 # held at the block, granted with no log
        for who, role, ans in unclear:
            calls = self.answers(holders)
            calls[(TL, None, data(HAS, ROLE[role], who))] = ans
            g = self.graph()
            em = PATTERNS[17](ctx(FakeChain(calls), TL, g, logs=self.logs(holders)))
            out = self.check(g, em)
            self.assertFalse(self.tl(em)["roles_complete"], (who, ans))
            self.assertNotEqual(routes.result(out, P + TARGET, "upgrade", count_default=False)["status"], "count")


class _Failing(FakeChain):
    """Every read fails on the network."""

    def __init__(self):
        super().__init__({})

    def send(self, items):
        raise proxy.RpcError("network down")


if __name__ == "__main__":
    unittest.main()
