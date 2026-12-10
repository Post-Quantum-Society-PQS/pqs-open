# SPDX-License-Identifier: Apache-2.0
"""Pattern pack C (exposure-scanner/patterns/pack_c.py): patterns 7, 8 and 31 (package S06c). Made-up addresses, a fake
chain and a fake log source only; no network."""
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

_spec = importlib.util.spec_from_file_location("s06c_pack_c", os.path.join(ROOT, "exposure-scanner", "patterns", "pack_c.py"))
pack_c = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pack_c)
REQUESTS = os.path.join(ROOT, "exposure-scanner", "x01-requests", "S06c.json")

SPEC = graph.load_spec()
BLOCK, BLOCK_HASH, DEPLOY = 1000, "0x" + "ab" * 32, 100
P = "eip155:1:"
PROXY, BRIDGE, GOV, AGENT, OTHER, IMPL, TL, OWNER, TARGET = ("0x" + c * 40 for c in "123456789")
REG, ODAO, SETP, SETS, SECU, M1, M2, M3 = tuple("0x" + c * 40 for c in "abcdef") + ("0x" + "1" * 39 + "2", "0x" + "1" * 39 + "3")
DEAD = powertest.CONTRAST
EMPTY, ZERO_WORD = "0x", "0x" + "0" * 64
DELAY_SLOT = "0xc21dbb3089fcb2c4f4c6a67854ab4db2b0f233ea4b21b21f912d52d18fc5db1f"
ACCEPTED = "0x" + keccak256(b"LogNewGovernorAccepted(address)").hex()
UPGRADED = "0x" + keccak256(b"ImplementationUpgraded(address,bytes)").hex()
ETHER = 10 ** 18
NOMINATED = "0x" + keccak256(b"LogNominatedGovernor(address)").hex()
CANCELLED = "0x" + keccak256(b"LogNominationCancelled()").hex()
NOM = "0x" + "7a" * 20


class FakeChain:
    """answers: {(to, from, calldata): result}; storage: {(address, slot): word}. Any call not listed reverts."""

    def __init__(self, answers, storage=None):
        self.answers, self.storage = answers, storage or {}

    def send(self, items):
        out = []
        for method, params in items:
            assert params[-1] == hex(BLOCK), "every read is pinned to the block"
            if method == "eth_call":
                c = params[0]
                out.append(self.answers.get((c["to"], c.get("from"), c["data"])))
            elif method == "eth_getStorageAt":
                out.append(self.storage.get((params[0], params[1]), ZERO_WORD))
            else:
                raise AssertionError(method)
        return out


class FakeLogs(logsource.LogSource):
    """A blockscout-shaped source: creation record at DEPLOY; `get` answers the given logs and coverage."""

    def __init__(self, coverage, logs=()):
        super().__init__("blockscout", http_get=self._http)
        self.coverage, self.logs = coverage, list(logs)

    def _http(self, url):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
        if q["module"] == "contract":
            return {"status": "1", "result": [{"contractAddress": q["contractaddresses"], "txHash": "0x" + "11" * 32}]}
        if q["module"] == "transaction":
            return {"status": "1", "result": {"blockNumber": str(DEPLOY)}}
        raise AssertionError(url)

    def get(self, address, topics, from_block, to_block):
        got = [e for e in self.logs if e["address"] == address and e["topics"][0] == topics[0]
               and from_block <= e["block"] <= to_block]
        return got, [[max(lo, from_block), min(hi, to_block)] for lo, hi in self.coverage]


def log(address, topic, data, block=200):
    return {"address": address, "block": block, "tx": "0x" + "22" * 32, "log_index": 0, "topics": [topic], "data": data}


def data(signature, *args):
    return sel(signature) + "".join(word(a) for a in args)


def ret(*values):
    return "0x" + "".join(word(v) for v in values)


def node(addr, kind="contract", **fields):
    n = {"id": P + addr, "kind": kind, "status": "resolved", "reasons": [], "label": None}
    if kind == "contract":
        n["proxy"] = None
    if kind == "account":
        n.update({"class": "not-seen", "delegate": None})
    n.update(fields)
    return n


def ctx_for(at, chain, g, candidates=(), logs=None, spec=SPEC):
    return {"chain": chain, "block": BLOCK, "block_hash": BLOCK_HASH, "node_id": P + at, "address": at,
            "graph": g, "spec": spec, "logs": logs, "candidates": list(candidates), "powertest": powertest}


def merged(g, em, spec=SPEC):
    """The global graph with an emission put in (nodes by id, edges by id, gated_powers on their nodes); validated."""
    out = copy.deepcopy(g)
    nodes = {n["id"]: n for n in out["nodes"]}
    for n in em["nodes"]:
        nodes[n["id"]] = copy.deepcopy(n)
    for nid, gp in em["gated_powers"].items():
        have = nodes[nid].setdefault("gated_powers", [])
        have.extend(x for x in gp if x not in have)
    edges = {e["id"]: e for e in out["edges"]}
    for e in em["edges"]:
        edges[e["id"]] = copy.deepcopy(e)
    out["nodes"] = sorted(nodes.values(), key=lambda n: n["id"])
    out["edges"] = sorted(edges.values(), key=lambda e: e["id"])
    graph.validate(out, spec)
    graph.validate_annotations(em["annotations"], out)
    return out


def check_records(test, em):
    ids = {e["id"] for e in em["edges"]}
    for r in em["evidence"]:
        test.assertEqual(r["argv"][0], "cast")
        test.assertEqual(r["argv"][-4:], ["-b", str(BLOCK), "-r", "$RPC_1"])
        test.assertTrue(set(r["supports"]) <= ids)
    rec_ids = {r["id"] for r in em["evidence"]}
    for a in em["annotations"].values():
        for ids_ in a.get("field_evidence", {}).values():
            test.assertTrue(set(ids_) <= rec_ids)


def edges_by(em):
    return {(e["from"], e["to"], e["power"]): e for e in em["edges"]}


def simulated_edge(frm, to, power, signature):
    return {"id": graph.edge_id(P + frm, P + to, power), "from": P + frm, "to": P + to, "power": power,
            "via": [signature], "delay_seconds": 0, "delay_is_floor": False, "condition": None, "bound": None,
            "power_basis": "simulated", "status": "established",
            "evidence": [{"kind": "simulated-call", "at": P + to, "signature": signature,
                          "args": ["0x" + "9" * 40], "from": P + frm, "contrast_from": DEAD}]}


# ---------------------------------------------------------------- pattern 7

LIMIT_ARG = "0x0000000000000000000000000000000000455448"


def p7_chain(delay=8 * 86400):
    a = {}
    for t in (PROXY, BRIDGE):
        for who in (GOV, AGENT, OTHER, DEAD):
            a[(t, None, data("proxyIsGovernor(address)", who))] = ret(1 if who == GOV else 0)
    a[(PROXY, None, data("implementation()"))] = ret(IMPL)
    a[(PROXY, GOV, data("addImplementation(address,bytes,bool)", IMPL, 96, 0, 0))] = EMPTY   # passes; contrast reverts
    a[(BRIDGE, AGENT, data("enableWithdrawalLimit(address)", LIMIT_ARG))] = EMPTY
    return FakeChain(a, {(PROXY, DELAY_SLOT): ret(delay), (BRIDGE, DELAY_SLOT): ret(delay)})


def p7_graph():
    return {"control_spec": "control-1",
            "nodes": [node(PROXY), node(BRIDGE), node(GOV, "account"), node(AGENT, "account"),
                      node(OTHER, "account")],
            "edges": []}


GAPPED = [[DEPLOY, 400], [500, BLOCK]]


class Pattern7(unittest.TestCase):
    def test_p7_governor_membership(self):
        g = p7_graph()
        em = pack_c.PATTERNS[7](ctx_for(PROXY, p7_chain(), g, [GOV, OTHER], FakeLogs(GAPPED)))
        e = edges_by(em)
        up = e[(P + GOV, P + PROXY, "upgrade")]
        self.assertEqual((up["status"], up["power_basis"]), ("established", "simulated"))
        self.assertEqual(sorted(x["kind"] for x in up["evidence"]), ["role-check", "simulated-call"])
        sim = [x for x in up["evidence"] if x["kind"] == "simulated-call"][0]
        self.assertEqual((sim["signature"], sim["from"], sim["contrast_from"]),
                         ("addImplementation(address,bytes,bool)", P + GOV, DEAD))
        # ACC-FIX F-3: gapped logs cannot show that no implementation is queued, so the slot's delay is not established
        self.assertEqual((up["delay_seconds"], up["delay_is_floor"]), (0, True))
        self.assertNotIn((P + OTHER, P + PROXY, "upgrade"), e)
        # gapped governor-event coverage: the governed power is gated, no node reason (R-LOG-4)
        self.assertEqual(em["gated_powers"], {P + PROXY: [{"power": "upgrade", "code": "members-not-enumerable"}]})
        self.assertEqual(em["nodes"], [])
        self.assertIn("Q-10", em["requests"])
        check_records(self, em)
        whole = merged(g, em)
        self.assertEqual(next(n for n in whole["nodes"] if n["id"] == P + PROXY)["status"], "resolved")
        res = routes.result(whole, P + PROXY, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["keys"], res["delay_seconds"]), ("at-most", 1, 0))   # ACC-FIX F-3
        self.assertEqual(res["reasons"], ["members-not-enumerable"])

        # agent -> bridge: simulated enableWithdrawalLimit -> rate-limit; agents are not enumerable
        g2 = p7_graph()
        em2 = pack_c.PATTERNS[7](ctx_for(BRIDGE, p7_chain(), g2, [GOV, AGENT, OTHER], FakeLogs(GAPPED)))
        e2 = edges_by(em2)
        rl = e2[(P + AGENT, P + BRIDGE, "rate-limit")]
        self.assertEqual((rl["status"], rl["power_basis"], rl["evidence"][0]["signature"]),
                         ("established", "simulated", "enableWithdrawalLimit(address)"))
        gov = e2[(P + GOV, P + BRIDGE, "upgrade")]      # no implementation read: the membership's default edge
        self.assertEqual((gov["power_basis"], gov["status"]), ("default", "established"))
        self.assertEqual(sorted(x["power"] for x in em2["gated_powers"][P + BRIDGE]), ["rate-limit", "upgrade"])
        self.assertEqual({x["code"] for x in em2["gated_powers"][P + BRIDGE]}, {"members-not-enumerable"})
        check_records(self, em2)
        merged(g2, em2)

    def test_p7_complete_coverage_counts(self):
        """Governor events from deployment to the block with no gap and no upgrade: no gate; the governor found
        only by its log is confirmed by proxyIsGovernor at the block. The slot delay lands on the edge."""
        logs = FakeLogs([[DEPLOY, BLOCK]], [log(PROXY, ACCEPTED, ret(GOV))])
        g = p7_graph()
        em = pack_c.PATTERNS[7](ctx_for(PROXY, p7_chain(), g, [], logs))
        self.assertEqual(em["gated_powers"], {})
        self.assertIn((P + GOV, P + PROXY, "upgrade"), edges_by(em))
        res = routes.result(merged(g, em), P + PROXY, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["display"]), ("count", "1 key after 192 h"))

    def test_p7_upgrade_in_range_is_incomplete(self):
        logs = FakeLogs([[DEPLOY, BLOCK]], [log(PROXY, ACCEPTED, ret(GOV)), log(PROXY, UPGRADED, "0x", 300)])
        em = pack_c.PATTERNS[7](ctx_for(PROXY, p7_chain(), p7_graph(), [], logs))
        self.assertEqual(em["gated_powers"], {P + PROXY: [{"power": "upgrade", "code": "members-not-enumerable"}]})

    def test_p7_no_logs_no_governor_found_keeps_doubt(self):
        """An incomplete list never reads as 'no route found' (R-LOG-4), even when nobody was found."""
        g = p7_graph()
        em = pack_c.PATTERNS[7](ctx_for(PROXY, p7_chain(), g, [OTHER], None))
        self.assertEqual(em["edges"], [])
        self.assertEqual(em["gated_powers"], {P + PROXY: [{"power": "upgrade", "code": "members-not-enumerable"}]})
        res = routes.result(merged(g, em), P + PROXY, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["reasons"]), ("not-resolved", ["members-not-enumerable"]))

    def test_p7_trigger(self):
        self.assertIsNone(pack_c.PATTERNS[7](ctx_for(PROXY, FakeChain({}), p7_graph(), [GOV])))

    def test_p7_logs_only_after_the_trigger(self):
        """Pilot 9 Dec: a log read that fails at every host failed pattern 7 on every contract. A contract that
        answers no check reads no log; one that answers still fails on the log read (read-failed, as before)."""
        class FailingLogs(FakeLogs):
            def get(self, *a):
                self.asked = True
                raise powertest.RpcError("all endpoints failed")
        logs = FailingLogs([[DEPLOY, BLOCK]])
        self.assertIsNone(pack_c.PATTERNS[7](ctx_for(PROXY, FakeChain({}), p7_graph(), [GOV], logs)))
        self.assertFalse(hasattr(logs, "asked"))
        with self.assertRaises(powertest.RpcError):
            pack_c.PATTERNS[7](ctx_for(PROXY, p7_chain(), p7_graph(), [GOV], logs))

    def test_p7_failed_trigger_is_read_failed(self):
        """A trigger eth_call that fails at every endpoint is read-failed doubt on that node, never
        "not governed". _Run.call -> chain.send raises; discover.py turns a pattern's RpcError into read-failed."""
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import test_ROWINDEP as ri
        t, gov = "0x%040x" % 0x7A7, "0x%040x" % 0x7A8
        tok = ri.Mapped(maps={"proxyIsGovernor(address)": {gov: 1}})
        for fail in ({sel("proxyIsGovernor(address)")}, set()):
            with self.subTest(fail=bool(fail)):
                out, _ = ri.run({t: tok}, [t], fail=fail, candidates=[P + gov])
                n = {x["id"]: x for x in out["rows"][t]["graph"]["nodes"]}[P + t]
                said = [x for x in out["log"] if x.startswith("read failed at %s%s: pattern 7" % (P, t))]
                self.assertEqual(bool(said), bool(fail), out["log"])
                self.assertEqual({"code": "read-failed"} in n.get("reasons", []), bool(fail), n)


# ---------------------------------------------------------------- pattern 8

def p8_chain(delay=30 * 3600, owner=OWNER):
    return FakeChain({(TL, None, data("owner()")): ret(owner), (TL, None, data("executionDelay()")): ret(delay)})


def p8_graph():
    return {"control_spec": "control-1", "nodes": [node(TL), node(OWNER, "account"), node(TARGET)],
            "edges": [simulated_edge(TL, TARGET, "upgrade", "upgradeTo(address)")]}


class Pattern8(unittest.TestCase):
    def test_p8_delayed_executor(self):
        g = p8_graph()
        em = pack_c.PATTERNS[8](ctx_for(TL, p8_chain(), g))
        (tl,) = em["nodes"]
        self.assertEqual((tl["kind"], tl["flavour"]), ("timelock", "delayed-executor"))
        self.assertEqual((tl["proposers"], tl["executors"], tl["admins"], tl["cancellers"]),
                         ([P + OWNER], [P + OWNER], [], []))
        # ruling 27: the owner can set the execution delay at once, so it binds nobody (overrides design 6.7)
        self.assertEqual((tl["delay_seconds"], tl["delay_is_floor"], tl["open_execution"], tl["roles_complete"]),
                         (0, False, False, False))   # ACC-FIX F-2: complete only for a listed code hash (none today)
        self.assertEqual(em["edges"], [])          # owner() is a field probe on this flavour (probes.json)
        check_records(self, em)
        res = routes.result(merged(g, em), P + TARGET, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["display"]),
                         ("at-most", "at most 1 key; not resolved: members-not-enumerable"))   # ACC-FIX F-2

    def test_p8_edge_when_not_a_field_probe(self):
        spec = copy.deepcopy(SPEC)
        spec["probes"]["getters"] = [x for x in spec["probes"]["getters"]
                                     if not (x["signature"] == "owner()" and x.get("flavour") == "delayed-executor")]
        g = p8_graph()
        em = pack_c.PATTERNS[8](ctx_for(TL, p8_chain(), g, spec=spec))
        (e,) = em["edges"]
        self.assertEqual((e["from"], e["to"], e["power"], e["power_basis"], e["status"]),
                         (P + OWNER, P + TL, "acts-as", "default", "established"))
        merged(g, em, spec)

    def test_p8_large_delay_still_emits_zero(self):
        em = pack_c.PATTERNS[8](ctx_for(TL, p8_chain(delay=2 ** 60), p8_graph()))
        self.assertEqual((em["nodes"][0]["delay_seconds"], em["nodes"][0]["delay_is_floor"]), (0, False))

    def test_p8_trigger(self):
        c = p8_chain()
        del c.answers[(TL, None, data("executionDelay()"))]
        self.assertIsNone(pack_c.PATTERNS[8](ctx_for(TL, c, p8_graph())))
        c = p8_chain()
        c.answers[(TL, None, data("owner()"))] = "0x" + "ff" * 32
        self.assertIsNone(pack_c.PATTERNS[8](ctx_for(TL, c, p8_graph())))


# ---------------------------------------------------------------- pattern 31

def key(name):
    return "0x" + keccak256(b"contract.address" + name.encode()).hex()


BOOT_KEY = "0x" + keccak256(b"dao.trustednodes.bootstrapmode.disabled").hex()


def p31_chain(quorum_votes=3 * 51 * ETHER // 100, count=3, members=(M1, M2, M3), bootstrap_disabled=True):
    a = {(REG, None, sel("getAddress(bytes32)") + key(n)[2:]): ret(addr) for n, addr in
         (("rocketDAONodeTrusted", ODAO), ("rocketDAONodeTrustedSettingsProposals", SETP),
          ("rocketDAOProtocolSettingsSecurity", SETS), ("rocketDAOSecurityUpgrade", SECU))}
    a[(ODAO, None, data("getMemberCount()"))] = ret(count)
    for i, m in enumerate(members):
        a[(ODAO, None, data("getMemberAt(uint256)", i))] = ret(m)
    a[(ODAO, None, data("getMemberQuorumVotesRequired()"))] = ret(quorum_votes)
    a[(SETP, None, data("getVoteDelayTime()"))] = ret(86400)
    a[(SETS, None, data("getUpgradeDelay()"))] = ret(7 * 86400)
    a[(SETS, None, data("getUpgradeVetoQuorum()"))] = ret(33 * ETHER // 100)
    if bootstrap_disabled is not None:
        a[(REG, None, sel("getBool(bytes32)") + BOOT_KEY[2:])] = ret(1 if bootstrap_disabled else 0)
    return FakeChain(a)


def p31_graph():
    return {"control_spec": "control-1",
            "nodes": [node(REG), node(ODAO), node(SETP), node(SETS), node(SECU),
                      node(M1, "account"), node(M2, "account"), node(M3, "account")], "edges": []}


class Pattern31(unittest.TestCase):
    def test_p31_delay_floor(self):
        """AT-T12: committee delay = vote delay + upgrade delay, a floor (R-DISC-11)."""
        g = p31_graph()
        em = pack_c.PATTERNS[31](ctx_for(REG, p31_chain(), g))
        q = next(n for n in em["nodes"] if n["id"] == P + ODAO)
        self.assertEqual((q["kind"], q["rule"], q["threshold"], q["members"], q["members_complete"], q["rule_basis"]),
                         ("quorum", "k-of-n", 2, [P + M1, P + M2, P + M3], False, "read"))   # X-02 (A3): was True
        e = edges_by(em)
        c = e[(P + ODAO, P + REG, "upgrade")]
        self.assertEqual((c["delay_seconds"], c["delay_is_floor"]), (8 * 86400, True))
        self.assertEqual((c["status"], c["power_basis"]), ("asserted", "default"))   # until Q-6 enters it
        for who in (ODAO, SETP, SETS, SECU):          # probe completeness for the listed getAddress(bytes32)
            x = e[(P + who, P + REG, "acts-as")]
            self.assertEqual((x["power_basis"], x["status"], x["evidence"][0]["signature"]),
                             ("default", "established", "getAddress(bytes32)"))
        self.assertTrue({"Q-6", "Q-10"} <= set(em["requests"]))
        self.assertEqual(em["gated_powers"], {P + REG: [{"power": "upgrade", "code": "power-not-established"},
                                                        {"power": "veto", "code": "power-not-established"}]})
        check_records(self, em)
        whole = merged(g, em)
        res = routes.result(whole, P + REG, "upgrade", count_default=False)
        self.assertEqual(res["status"], "not-resolved")                 # nothing counted before the entry exists
        # once the committee edge is established (made-up signature, case-file mode): nothing is removed; the
        # edge stops being asserted, so the ruling-28 gate for `upgrade` goes and the one for `veto` stays.
        entered = copy.deepcopy(whole)
        entered["edges"] = [dict(e, status="established", power_basis="simulated", evidence=[
            {"kind": "simulated-call", "at": P + REG, "signature": "testUpgrade()", "args": [],
             "from": P + ODAO, "contrast_from": DEAD}]) if e["id"] == c["id"] else e for e in entered["edges"]]
        reg = next(n for n in entered["nodes"] if n["id"] == P + REG)
        reg["gated_powers"] = [x for x in reg["gated_powers"] if x["power"] != "upgrade"]
        res = routes.result(entered, P + REG, "upgrade", count_default=False, case_file=True)
        # the committee's composed floor is the figure; the getAddress default edge keeps it "at most"
        self.assertEqual(res["display"], "at most 2 keys after 192 h (at least); not resolved: members-not-enumerable, power-not-established")  # X-02
        self.assertIn("delay is a floor", res["flags"])

    def test_p31_veto_quorum(self):
        em = pack_c.PATTERNS[31](ctx_for(REG, p31_chain(), p31_graph()))
        v = edges_by(em)[(P + SECU, P + REG, "veto")]
        self.assertEqual(v["bound"], {"kind": "other", "value": str(33 * ETHER // 100), "unit": "vote-fraction-1e18"})
        self.assertEqual(v["status"], "asserted")
        merged(p31_graph(), em)

    def test_p31_member_read_reverts_is_doubt_on_committee(self):
        em = pack_c.PATTERNS[31](ctx_for(REG, p31_chain(members=(M1,)), p31_graph()))
        q = next(n for n in em["nodes"] if n["id"] == P + ODAO)
        self.assertEqual((q["members"], q["members_complete"], q["status"]), ([P + M1], False, "not-resolved"))
        self.assertIn({"code": "unknown-interface"}, q["reasons"])
        self.assertIn((P + ODAO, P + REG, "acts-as"), edges_by(em))       # the edge that led to it stays
        merged(p31_graph(), em)
        em = pack_c.PATTERNS[31](ctx_for(REG, p31_chain(quorum_votes=4 * ETHER), p31_graph()))
        q = next(n for n in em["nodes"] if n["id"] == P + ODAO)
        self.assertEqual((q["status"], q["reasons"]), ("not-resolved", [{"code": "rule-not-established"}]))
        merged(p31_graph(), em)

    def test_p31_trigger(self):
        self.assertIsNone(pack_c.PATTERNS[31](ctx_for(REG, FakeChain({}), p31_graph())))


# ---------------------------------------------------------------- rulings 10 to 18 (14:45, 14:47)

class BrokenLogs(FakeLogs):
    def get(self, address, topics, from_block, to_block):
        raise logsource.LogError("timeout")


class Rulings(unittest.TestCase):
    def test_r17_log_fault_is_doubt(self):
        em = pack_c.PATTERNS[7](ctx_for(PROXY, p7_chain(), p7_graph(), [GOV], BrokenLogs([[DEPLOY, BLOCK]])))
        self.assertEqual(em["gated_powers"], {P + PROXY: [{"power": "upgrade", "code": "members-not-enumerable"}]})

    def test_r11_slot_delay_saturates(self):
        em = pack_c.PATTERNS[7](ctx_for(PROXY, p7_chain(delay=2 ** 60), p7_graph(), [GOV], FakeLogs([[DEPLOY, BLOCK]])))
        up = edges_by(em)[(P + GOV, P + PROXY, "upgrade")]
        self.assertEqual((up["delay_seconds"], up["delay_is_floor"]), (2 ** 53 - 1, True))
        merged(p7_graph(), em)

    def test_r12_owner_is_itself(self):
        g = p8_graph()
        em = pack_c.PATTERNS[8](ctx_for(TL, p8_chain(owner=TL), g))
        (tl,) = em["nodes"]
        self.assertEqual((tl["status"], tl["reasons"], tl["proposers"], em["edges"]),
                         ("not-resolved", [{"code": "unknown-interface"}], [], []))
        res = routes.result(merged(g, em), P + TARGET, "upgrade", count_default=False)
        self.assertEqual(res["status"], "not-resolved")

    def test_r13_zero_owner_and_first_word(self):
        g = p8_graph()
        em = pack_c.PATTERNS[8](ctx_for(TL, p8_chain(owner=0), g))
        (tl,) = em["nodes"]
        self.assertEqual((tl["proposers"], tl["roles_complete"]), ([], False))   # never "no route found"
        res = routes.result(merged(g, em), P + TARGET, "upgrade", count_default=False)
        self.assertNotEqual(res["status"], "none-found")
        c = p8_chain()
        c.answers[(TL, None, data("owner()"))] = ret(OWNER, 7)                  # two words: the first decides
        em = pack_c.PATTERNS[8](ctx_for(TL, c, p8_graph()))
        self.assertEqual(em["nodes"][0]["proposers"], [P + OWNER])

    def test_r11_threshold_too_large(self):
        em = pack_c.PATTERNS[31](ctx_for(REG, p31_chain(quorum_votes=2 ** 60 * ETHER), p31_graph()))
        q = next(n for n in em["nodes"] if n["id"] == P + ODAO)
        self.assertNotIn("threshold", q)
        self.assertEqual((q["status"], q["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
        merged(p31_graph(), em)

    def test_r12_registry_self_reference(self):
        c = p31_chain(members=(M1, REG, M3))
        c.answers[(REG, None, sel("getAddress(bytes32)") + key("rocketDAOSecurityUpgrade")[2:])] = ret(REG)
        em = pack_c.PATTERNS[31](ctx_for(REG, c, p31_graph()))
        self.assertFalse(any(e["from"] == e["to"] for e in em["edges"]))
        q = next(n for n in em["nodes"] if n["id"] == P + ODAO)
        self.assertEqual((q["members"], q["members_complete"]), ([P + M1], False))
        merged(p31_graph(), em)


# ---------------------------------------------------------------- review of S06c (rulings 19, 26 to 31)

class AcceptedOnly(FakeLogs):
    """Complete coverage for the governor events, a gap in the upgrade-event coverage."""

    def get(self, address, topics, from_block, to_block):
        got, cov = super().get(address, topics, from_block, to_block)
        return got, (cov if topics[0] == ACCEPTED else [[from_block, 300], [400, to_block]])


class BrokenDeploy(FakeLogs):
    def _http(self, url):
        raise logsource.LogError("timeout")


class Review(unittest.TestCase):
    def full_logs(self, *who):
        return FakeLogs([[DEPLOY, BLOCK]], [log(PROXY, ACCEPTED, ret(w)) for w in who])

    def test_r26_unclear_nominee_incomplete(self):
        for bad in ("0x", "0x" + "00" * 31, ret(2), "0x" + "ff" * 32):
            c = p7_chain()
            c.answers[(PROXY, None, data("proxyIsGovernor(address)", OTHER))] = bad
            em = pack_c.PATTERNS[7](ctx_for(PROXY, c, p7_graph(), [], self.full_logs(GOV, OTHER)))
            self.assertEqual(em["gated_powers"], {P + PROXY: [{"power": "upgrade", "code": "members-not-enumerable"}]},
                             bad)
            self.assertNotIn((P + OTHER, P + PROXY, "upgrade"), edges_by(em))     # strict bool: no edge
            res = routes.result(merged(p7_graph(), em), P + PROXY, "upgrade", count_default=False)
            self.assertNotEqual(res["status"], "none-found")

    def test_r26_governor_without_grant_log_incomplete(self):
        em = pack_c.PATTERNS[7](ctx_for(PROXY, p7_chain(), p7_graph(), [GOV], self.full_logs()))
        self.assertEqual(em["gated_powers"], {P + PROXY: [{"power": "upgrade", "code": "members-not-enumerable"}]})

    def test_r26_contrast_true(self):
        c = p7_chain()
        c.answers[(PROXY, None, data("proxyIsGovernor(address)", DEAD))] = ret(1)
        g = p7_graph()
        em = pack_c.PATTERNS[7](ctx_for(PROXY, c, g, [GOV], self.full_logs(GOV)))
        self.assertEqual(em["edges"], [])
        (n,) = em["nodes"]
        self.assertEqual((n["id"], n["status"], n["reasons"]), (P + PROXY, "not-resolved", [{"code": "unknown-interface"}]))
        merged(g, em)

    def test_r27_no_implementation_no_delay(self):
        for impl in (None, ret(0)):
            c = p7_chain()
            if impl is None:
                del c.answers[(PROXY, None, data("implementation()"))]
            else:
                c.answers[(PROXY, None, data("implementation()"))] = impl
            em = pack_c.PATTERNS[7](ctx_for(PROXY, c, p7_graph(), [GOV]))
            up = edges_by(em)[(P + GOV, P + PROXY, "upgrade")]
            self.assertEqual((up["delay_seconds"], up["delay_is_floor"]), (0, False))
            merged(p7_graph(), em)

    def test_unreadable_slot_is_floor_zero(self):
        c = p7_chain()
        c.storage[(PROXY, DELAY_SLOT)] = "0x12"
        up = edges_by(pack_c.PATTERNS[7](ctx_for(PROXY, c, p7_graph(), [GOV])))[(P + GOV, P + PROXY, "upgrade")]
        self.assertEqual((up["delay_seconds"], up["delay_is_floor"]), (0, True))

    def test_r17_deployment_block_log_error(self):
        em = pack_c.PATTERNS[7](ctx_for(PROXY, p7_chain(), p7_graph(), [GOV], BrokenDeploy([[DEPLOY, BLOCK]])))
        self.assertEqual(em["gated_powers"], {P + PROXY: [{"power": "upgrade", "code": "members-not-enumerable"}]})

    def test_upgrade_event_gap_incomplete(self):
        logs = AcceptedOnly([[DEPLOY, BLOCK]], [log(PROXY, ACCEPTED, ret(GOV))])
        em = pack_c.PATTERNS[7](ctx_for(PROXY, p7_chain(), p7_graph(), [], logs))
        self.assertEqual(em["gated_powers"], {P + PROXY: [{"power": "upgrade", "code": "members-not-enumerable"}]})

    def test_self_and_zero_never_candidates(self):
        c = p7_chain()
        for who in (PROXY, "0x" + "0" * 40):
            c.answers[(PROXY, None, data("proxyIsGovernor(address)", who))] = ret(1)
        em = pack_c.PATTERNS[7](ctx_for(PROXY, c, p7_graph(), [PROXY, "0x" + "0" * 40, GOV], self.full_logs(GOV)))
        self.assertEqual([(e["from"], e["power"]) for e in em["edges"]], [(P + GOV, "upgrade")])
        self.assertEqual(em["gated_powers"], {})
        merged(p7_graph(), em)

    def test_r31_rpc_error_raised_on_committee_hop(self):
        c = p31_chain()
        c.answers[(ODAO, None, data("getMemberCount()"))] = "zz"
        with self.assertRaises(powertest.RpcError):
            pack_c.PATTERNS[31](ctx_for(REG, c, p31_graph()))

    def test_r19_settings_hop_reverts(self):
        c = p31_chain()
        del c.answers[(SETP, None, data("getVoteDelayTime()"))]
        g = p31_graph()
        em = pack_c.PATTERNS[31](ctx_for(REG, c, g))
        n = next(x for x in em["nodes"] if x["id"] == P + SETP)
        self.assertEqual((n["status"], n["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
        self.assertIn((P + SETP, P + REG, "acts-as"), edges_by(em))
        self.assertEqual(edges_by(em)[(P + ODAO, P + REG, "upgrade")]["delay_seconds"], 7 * 86400)
        merged(g, em)

    def test_r27_bootstrap_mode(self):
        for state in (False, None):            # on, or unreadable
            em = pack_c.PATTERNS[31](ctx_for(REG, p31_chain(bootstrap_disabled=state), p31_graph()))
            up = edges_by(em)[(P + ODAO, P + REG, "upgrade")]
            self.assertFalse(up["delay_is_floor"])
            self.assertIn({"power": "upgrade", "code": "power-not-established"}, em["gated_powers"][P + REG])
            merged(p31_graph(), em)

    def test_member_cap(self):
        many = ["0x" + "%040x" % (0x5000 + i) for i in range(65)]
        g = p31_graph()
        g["nodes"] += [node(m, "account") for m in many]
        em = pack_c.PATTERNS[31](ctx_for(REG, p31_chain(count=65, members=many), g))
        q = next(n for n in em["nodes"] if n["id"] == P + ODAO)
        self.assertEqual((len(q["members"]), q["members_complete"], q["status"]), (64, False, "resolved"))
        merged(g, em)

    def test_registry_names_itself_as_committee(self):
        c = p31_chain()
        c.answers[(REG, None, sel("getAddress(bytes32)") + key("rocketDAONodeTrusted")[2:])] = ret(REG)
        em = pack_c.PATTERNS[31](ctx_for(REG, c, p31_graph()))
        r = next(n for n in em["nodes"] if n["id"] == P + REG)
        self.assertEqual((r["status"], r["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
        self.assertFalse(any(e["from"] == e["to"] for e in em["edges"]))
        merged(p31_graph(), em)


# ---------------------------------------------------------------- pack interface and request file

class Ruling32(unittest.TestCase):
    """Ruling 32 (b): an open nomination is a key; and the retest's unguarded lines."""

    def p7(self, chain, logs):
        g = p7_graph()
        g["nodes"].append(node(NOM, "account"))
        em = pack_c.PATTERNS[7](ctx_for(PROXY, chain, g, [GOV], logs))
        return g, em

    def nominated(self, *extra):
        return FakeLogs([[DEPLOY, BLOCK]], [log(PROXY, ACCEPTED, ret(GOV), 150), log(PROXY, NOMINATED, ret(NOM), 200),
                                            *extra])

    def test_open_nomination_gets_governor_edges(self):
        c = p7_chain()
        c.answers[(PROXY, NOM, data("proxyAcceptGovernance()"))] = EMPTY      # its own accept passes; dead reverts
        g, em = self.p7(c, self.nominated())
        e = edges_by(em)
        n = e[(P + NOM, P + PROXY, "upgrade")]
        self.assertEqual((n["delay_seconds"], n["delay_is_floor"]), (0, False))
        (sim,) = n["evidence"]
        self.assertEqual((sim["kind"], sim["signature"], sim["from"], sim["contrast_from"]),
                         ("simulated-call", "proxyAcceptGovernance()", P + NOM, DEAD))
        self.assertEqual(n["status"], "asserted")     # the accept function is in no list yet (Q-10): ruling 28 gate
        self.assertEqual(em["gated_powers"], {P + PROXY: [{"power": "upgrade", "code": "power-not-established"}]})
        self.assertEqual(e[(P + GOV, P + PROXY, "upgrade")]["delay_seconds"], 8 * 86400)
        check_records(self, em)
        merged(g, em)

    def test_unclear_accept_gates_t(self):
        for passes_for_dead in (False, True):
            c = p7_chain()
            if passes_for_dead:
                c.answers[(PROXY, NOM, data("proxyAcceptGovernance()"))] = EMPTY
                c.answers[(PROXY, DEAD, data("proxyAcceptGovernance()"))] = EMPTY
            g, em = self.p7(c, self.nominated())
            self.assertNotIn((P + NOM, P + PROXY, "upgrade"), edges_by(em))
            self.assertEqual(em["gated_powers"], {P + PROXY: [{"power": "upgrade", "code": "power-not-established"}]})
            merged(g, em)

    def test_closed_nominations_no_gate(self):
        for closing in (log(PROXY, CANCELLED, EMPTY, 250), log(PROXY, ACCEPTED, ret(NOM), 250)):
            c = p7_chain()
            c.answers[(PROXY, None, data("proxyIsGovernor(address)", NOM))] = ret(0)   # accepted, later removed
            g, em = self.p7(c, self.nominated(closing))
            self.assertEqual(em["gated_powers"], {})
            merged(g, em)

    def test_nomination_log_gap_incomplete(self):
        class Gapped(FakeLogs):
            def get(self, address, topics, from_block, to_block):
                got, cov = super().get(address, topics, from_block, to_block)
                return got, (cov if topics[0] != NOMINATED else [[from_block, 300], [400, to_block]])
        g, em = self.p7(p7_chain(), Gapped([[DEPLOY, BLOCK]], [log(PROXY, ACCEPTED, ret(GOV), 150)]))
        self.assertEqual(em["gated_powers"], {P + PROXY: [{"power": "upgrade", "code": "members-not-enumerable"}]})

    def test_repeated_member_not_resolved(self):
        g = p31_graph()
        em = pack_c.PATTERNS[31](ctx_for(REG, p31_chain(members=(M1, M2, M1)), g))
        q = next(n for n in em["nodes"] if n["id"] == P + ODAO)
        self.assertEqual(q["status"], "not-resolved")
        self.assertIn({"code": "unknown-interface"}, q["reasons"])
        merged(g, em)

    def test_empty_reads_are_doubt(self):
        for who, sig in ((ODAO, "getMemberCount()"), (ODAO, "getMemberQuorumVotesRequired()"),
                         (SETS, "getUpgradeVetoQuorum()")):
            c = p31_chain()
            c.answers[(who, None, data(sig))] = EMPTY
            g = p31_graph()
            em = pack_c.PATTERNS[31](ctx_for(REG, c, g))
            n = next(x for x in em["nodes"] if x["id"] == P + who)
            self.assertEqual(n["status"], "not-resolved", sig)
            self.assertIn({"code": "unknown-interface"}, n["reasons"], sig)
            merged(g, em)

    def test_bootstrap_gate_with_committee_edge_counted(self):
        """The bootstrap gate alone: the committee edge carries a fitting item (made-up listed function)."""
        spec = copy.deepcopy(SPEC)
        spec["probes"]["functions"].append({"signature": "testUpgrade()", "selector": sel("testUpgrade()"),
                                            "power": "upgrade", "args": [], "alternates": [], "source": "test"})
        item = {"kind": "simulated-call", "at": P + REG, "signature": "testUpgrade()", "args": [],
                "from": P + ODAO, "contrast_from": DEAD}
        orig = pack_c._Run.edge

        def edge(self, frm, to, power, it=None, *a, **kw):
            e = orig(self, frm, to, power, it, *a, **kw)
            if (frm, power) == (P + ODAO, "upgrade"):
                orig(self, frm, to, power, item)
            return e

        pack_c._Run.edge = edge
        try:
            for state, gate in ((True, False), (False, True), (None, True)):
                g = p31_graph()
                em = pack_c.PATTERNS[31](ctx_for(REG, p31_chain(bootstrap_disabled=state), g, spec=spec))
                self.assertEqual(edges_by(em)[(P + ODAO, P + REG, "upgrade")]["status"], "established")
                self.assertEqual({"power": "upgrade", "code": "power-not-established"} in em["gated_powers"][P + REG],
                                 gate, state)
        finally:
            pack_c._Run.edge = orig


class PackAndRequests(unittest.TestCase):
    def test_pack_interface(self):
        self.assertEqual(sorted(pack_c.PATTERNS), [7, 8, 31])
        for n, f in pack_c.PATTERNS.items():
            self.assertEqual(f.__name__, "pattern_%d" % n)

    def test_request_file(self):
        with open(REQUESTS, encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual((doc["format"], doc["package"]), ("x01-requests-1", "S06c"))
        self.assertEqual(sorted(doc), ["events", "format", "functions", "package", "probes", "requests"])
        self.assertTrue({"Q-6", "Q-10"} <= {r["id"] for r in doc["requests"]})
        for r in doc["requests"]:
            self.assertEqual(sorted(r), ["id", "item", "needed_by", "until_entered"])
        for p in doc["probes"] + doc["functions"]:
            self.assertEqual(sel(p["signature"]), p["selector"])
            self.assertTrue(p["source"].startswith("https://"))
        for ev in doc["events"]:
            self.assertEqual("0x" + keccak256(ev["signature"].encode()).hex(), ev["topic0"])
            self.assertTrue(ev["source"].startswith("https://"))


if __name__ == "__main__":
    unittest.main()
