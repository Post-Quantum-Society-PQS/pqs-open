# SPDX-License-Identifier: Apache-2.0
"""Pattern pack A (exposure-scanner/patterns/pack_a.py): patterns 20, 25 (pausing-manager forms) and 39 (package S06a).
Made-up addresses and a fake chain only; no network."""
import copy
import importlib.util
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import graph  # noqa: E402
import powertest  # noqa: E402
import routes  # noqa: E402
from classify import keccak256, sel, word  # noqa: E402
from rpc import RpcError  # noqa: E402

_spec = importlib.util.spec_from_file_location("s06a_pack_a", os.path.join(ROOT, "exposure-scanner", "patterns", "pack_a.py"))
pack_a = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pack_a)
REQUESTS = os.path.join(ROOT, "exposure-scanner", "x01-requests", "S06a.json")

SPEC = graph.load_spec()
BLOCK, BLOCK_HASH = 1000, "0x" + "ab" * 32
P = "eip155:1:"
TL, ACT, EXE, TARGET, OWNER = ("0x" + c * 40 for c in "12345")
MGR, HOLDER, EXECUTOR, MOTIONS, FACTORY, CALLER, TOKEN = ("0x" + c * 40 for c in "6789abc")
DEAD = powertest.CONTRAST
EMPTY, ZERO_WORD = "0x", "0x" + "0" * 64
MAX = 2 ** 53 - 1
MOTION_CODE = "0x6001600055"          # made-up runtime code of the contract that runs the objection vote
GOVERNED = {"0x" + keccak256(bytes.fromhex(MOTION_CODE[2:])).hex():
            {"url": "https://example.invalid/verified-source", "token": "governanceToken()"}}


def governed():
    """A fixture governor-table entry for the made-up motion contract (ruling 14)."""
    return mock.patch.dict(pack_a.GOVERNORS, GOVERNED)


class FakeChain:
    """answers: {(to, from, calldata): result}; any call not listed reverts (None). Pinned-block reads only."""

    def __init__(self, answers, storage=None, code=None):
        self.answers, self.storage, self.sent = answers, storage or {}, []
        self.code = {MOTIONS: MOTION_CODE} if code is None else code

    def send(self, items):
        out = []
        for method, params in items:
            self.sent.append((method, params))
            assert params[-1] == hex(BLOCK), "every read is pinned to the block"
            if method == "eth_call":
                c = params[0]
                out.append(self.answers.get((c["to"], c.get("from"), c["data"])))
            elif method == "eth_getCode":
                out.append(self.code.get(params[0], "0x"))
            elif method == "eth_getStorageAt":
                out.append(self.storage.get((params[0], params[1]), ZERO_WORD))
            else:
                raise AssertionError(method)
        return out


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


def ctx_for(at, chain, g, candidates=()):
    return {"chain": chain, "block": BLOCK, "block_hash": BLOCK_HASH, "node_id": P + at, "address": at,
            "graph": g, "spec": SPEC, "logs": None, "candidates": list(candidates), "powertest": powertest}


def merged(g, em):
    """The global graph with an emission put in: nodes replaced by id, edges merged by (from, to, power),
    gated_powers attached to their nodes. What the driver does; done here to check every emission validates."""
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
    graph.validate(out, SPEC)
    graph.validate_annotations(em["annotations"], out)
    return out


def check_records(test, em):
    """Every evidence record has a cmd-1 argv pinned to the block; every supported edge is in the emission."""
    ids = {e["id"] for e in em["edges"]}
    for r in em["evidence"]:
        test.assertIn(r["argv"][:2], (["cast", "call"], ["cast", "code"]))
        test.assertEqual(r["argv"][-4:], ["-b", str(BLOCK), "-r", "$RPC_1"])
        test.assertTrue(set(r["supports"]) <= ids)
    rec_ids = {r["id"] for r in em["evidence"]}
    for a in em["annotations"].values():
        for ids_ in a.get("field_evidence", {}).values():
            test.assertTrue(set(ids_) <= rec_ids)


def edges_by(em):
    return {(e["from"], e["to"], e["power"]): e for e in em["edges"]}


# ---------------------------------------------------------------- pattern 20

def p20_answers(act=ACT, exe=EXE):
    return {(TL, None, data("getAfterSubmitDelay()")): ret(3 * 86400),
            (TL, None, data("getAfterScheduleDelay()")): ret(2 * 86400),
            (TL, None, data("getEmergencyActivationCommittee()")): ret(act),
            (TL, None, data("getEmergencyExecutionCommittee()")): ret(exe)}


def p20_graph():
    owner_of_target = {"id": graph.edge_id(P + TL, P + TARGET, "upgrade"), "from": P + TL, "to": P + TARGET,
                       "power": "upgrade", "via": ["upgradeTo(address)"], "delay_seconds": 0, "delay_is_floor": False,
                       "condition": None, "bound": None, "power_basis": "simulated", "status": "established",
                       "evidence": [{"kind": "simulated-call", "at": P + TARGET, "signature": "upgradeTo(address)",
                                     "args": ["0x" + "9" * 40], "from": P + TL, "contrast_from": DEAD}]}
    return {"control_spec": "control-1",
            "nodes": [node(TL), node(ACT, "account"), node(EXE, "account"), node(TARGET), node(OWNER, "account")],
            "edges": [owner_of_target]}


class Pattern20(unittest.TestCase):
    def test_p20_delays_summed(self):
        g = p20_graph()
        em = pack_a.PATTERNS[20](ctx_for(TL, FakeChain(p20_answers()), g))
        (tl,) = em["nodes"]
        self.assertEqual((tl["id"], tl["kind"], tl["flavour"]), (P + TL, "timelock", "emergency-protected"))
        self.assertEqual((tl["delay_seconds"], tl["delay_is_floor"]), (5 * 86400, False))   # R-DISC-11
        self.assertEqual((tl["proposers"], tl["executors"], tl["roles_complete"]), ([], [], False))
        self.assertEqual(em["gated_powers"], {P + TL: [{"power": "acts-as", "code": "power-not-established"}]})
        self.assertEqual(em["requests"], ["Q-6"])
        e = edges_by(em)
        for c, sig in ((ACT, "getEmergencyActivationCommittee()"), (EXE, "getEmergencyExecutionCommittee()")):
            x = e[(P + c, P + TL, "veto")]   # probe completeness (CS 2.3): the getter's default edge
            self.assertEqual((x["power_basis"], x["status"], x["evidence"][0]["signature"]),
                             ("default", "established", sig))
        self.assertEqual(len(em["annotations"][P + TL]["field_evidence"]["delay_seconds"]), 2)
        check_records(self, em)
        whole = merged(g, em)
        # never counted before the catalogue entry exists: the gated doubt reaches what the timelock controls
        res = routes.result(whole, P + TARGET, "acts-as", count_default=False)
        self.assertEqual(res["status"], "not-resolved")
        self.assertIn("power-not-established", res["reasons"])

    def test_p20_committee_without_delay_never_counted(self):
        """Even with a proven proposer and executor the result stays 'at most': a committee might act without
        the after-schedule delay, which no catalogue entry has yet described."""
        g = p20_graph()
        em = pack_a.PATTERNS[20](ctx_for(TL, FakeChain(p20_answers()), g))
        em["nodes"][0].update(proposers=[P + OWNER], executors=[P + OWNER], roles_complete=True)
        res = routes.result(merged(g, em), P + TARGET, "acts-as", count_default=False)
        self.assertEqual((res["status"], res["keys"], res["delay_seconds"]), ("at-most", 1, 5 * 86400))
        self.assertEqual(res["reasons"], ["power-not-established"])

    def test_p20_same_committee_one_edge(self):
        em = pack_a.PATTERNS[20](ctx_for(TL, FakeChain(p20_answers(exe=ACT)), p20_graph()))
        (x,) = em["edges"]
        self.assertEqual(sorted(i["signature"] for i in x["evidence"]),
                         ["getEmergencyActivationCommittee()", "getEmergencyExecutionCommittee()"])
        merged(p20_graph(), em)

    def test_p20_no_committee_no_gate(self):
        em = pack_a.PATTERNS[20](ctx_for(TL, FakeChain(p20_answers(act=0, exe=0)), p20_graph()))
        self.assertEqual((em["edges"], em["gated_powers"], em["requests"]), ([], {}, []))
        merged(p20_graph(), em)

    def test_p20_committee_read_reverts_keeps_doubt(self):
        answers = p20_answers(exe=0)
        del answers[(TL, None, data("getEmergencyActivationCommittee()"))]
        em = pack_a.PATTERNS[20](ctx_for(TL, FakeChain(answers), p20_graph()))
        self.assertEqual(em["gated_powers"], {P + TL: [{"power": "acts-as", "code": "power-not-established"}]})

    def test_p20_trigger(self):
        answers = p20_answers()
        del answers[(TL, None, data("getAfterScheduleDelay()"))]
        self.assertIsNone(pack_a.PATTERNS[20](ctx_for(TL, FakeChain(answers), p20_graph())))
        answers = p20_answers()
        answers[(TL, None, data("getAfterSubmitDelay()"))] = EMPTY          # no code answers empty
        self.assertIsNone(pack_a.PATTERNS[20](ctx_for(TL, FakeChain(answers), p20_graph())))

    def p20_delay(self, submit, schedule):
        answers = p20_answers()
        answers[(TL, None, data("getAfterSubmitDelay()"))] = submit
        answers[(TL, None, data("getAfterScheduleDelay()"))] = schedule
        em = pack_a.PATTERNS[20](ctx_for(TL, FakeChain(answers), p20_graph()))
        merged(p20_graph(), em)
        self.assertEqual(em["gated_powers"], {P + TL: [{"power": "acts-as", "code": "power-not-established"}]})
        self.assertEqual(em["requests"], ["Q-6"])
        return em["nodes"][0]

    def test_p20_delay_saturates(self):
        """Ruling 11, CS ruling 31: above 2^53 - 1 the delay is 2^53 - 1 with delay_is_floor true."""
        tl = self.p20_delay("0x" + "f" * 64, ret(1))
        self.assertEqual((tl["delay_seconds"], tl["delay_is_floor"], tl["status"]), (MAX, True, "resolved"))
        tl = self.p20_delay(ret(MAX - 1), ret(1))                         # exactly 2^53 - 1: no floor
        self.assertEqual((tl["delay_seconds"], tl["delay_is_floor"]), (MAX, False))
        tl = self.p20_delay(ret(MAX), ret(1))                             # one past: saturates
        self.assertEqual((tl["delay_seconds"], tl["delay_is_floor"]), (MAX, True))

    def test_p20_long_answer_first_word(self):
        """Ruling 13: a whole number of words longer than one is decoded by its first word."""
        tl = self.p20_delay(ret(3 * 86400, 7), ret(2 * 86400))
        self.assertEqual((tl["delay_seconds"], tl["status"]), (5 * 86400, "resolved"))

    def test_p20_malformed_delay_is_doubt(self):
        """Ruling 13: a malformed answer gives doubt, never None or ValueError."""
        tl = self.p20_delay("0x" + "00" * 31, ret(1))                     # a cut word
        self.assertEqual((tl["kind"], tl["status"]), ("timelock", "not-resolved"))
        self.assertEqual(tl["reasons"], [{"code": "unknown-interface"}])
        self.assertNotIn("delay_seconds", tl)

    def test_p20_committee_is_timelock_no_self_edge(self):
        """Ruling 12: no edge from a node to itself; the committee doubt stays."""
        em = pack_a.PATTERNS[20](ctx_for(TL, FakeChain(p20_answers(exe=TL)), p20_graph()))
        self.assertEqual([(e["from"], e["to"]) for e in em["edges"]], [(P + ACT, P + TL)])
        self.assertEqual(em["gated_powers"], {P + TL: [{"power": "acts-as", "code": "power-not-established"}]})
        merged(p20_graph(), em)

    def test_p20_malformed_committee_is_doubt(self):
        answers = p20_answers(act=0, exe=0)
        answers[(TL, None, data("getEmergencyExecutionCommittee()"))] = "0x" + "01" * 12 + EXE[2:]
        em = pack_a.PATTERNS[20](ctx_for(TL, FakeChain(answers), p20_graph()))
        self.assertEqual(em["edges"], [])
        self.assertEqual(em["gated_powers"], {P + TL: [{"power": "acts-as", "code": "power-not-established"}]})


# ---------------------------------------------------------------- pattern 25 (pausing-manager forms)

def p25_answers(live=True, direct=True):
    a = {(MGR, None, data("getPauser(address)", TARGET)): ret(HOLDER),
         (MGR, None, data("isPauserLive(address)", HOLDER)): ret(1 if live else 0),
         (MGR, None, data("pauseDuration()")): ret(21 * 86400)}
    if direct:
        a[(TARGET, HOLDER, data("pause()"))] = EMPTY      # the holder's own pause() passes; the contrast reverts
    return a


def p25_graph():
    return {"control_spec": "control-1", "nodes": [node(TARGET), node(MGR), node(HOLDER, "account")], "edges": []}


class Pattern25(unittest.TestCase):
    def test_p25_pausing_manager(self):
        em = pack_a.PATTERNS[25](ctx_for(TARGET, FakeChain(p25_answers()), p25_graph(), [MGR, OWNER]))
        (e,) = em["edges"]
        self.assertEqual((e["from"], e["to"], e["power"]), (P + HOLDER, P + TARGET, "pause"))
        self.assertEqual([x["kind"] for x in e["evidence"]], ["getter", "simulated-call"])
        self.assertEqual(e["evidence"][0], {"kind": "getter", "at": P + MGR, "signature": "getPauser(address)",
                                            "value": HOLDER})
        sim = e["evidence"][1]
        self.assertEqual((sim["signature"], sim["from"], sim["contrast_from"]), ("pause()", P + HOLDER, DEAD))
        self.assertNotIn("commands", sim)   # S03a ruling 1: argv lives in the command records
        self.assertEqual((e["power_basis"], e["status"]), ("simulated", "established"))
        self.assertEqual(e["bound"], {"kind": "duration", "value": str(21 * 86400), "unit": "seconds"})
        self.assertEqual(em["gated_powers"], {P + TARGET: [{"power": "pause", "code": "power-not-established"}]})
        self.assertEqual(em["requests"], ["Q-10", "Q-6"])
        check_records(self, em)
        self.assertTrue(any(e["id"] in r["supports"] for r in em["evidence"]))
        res = routes.result(merged(p25_graph(), em), P + TARGET, "pause", count_default=False)
        self.assertEqual((res["status"], res["keys"]), ("at-most", 1))
        self.assertEqual(res["reasons"], ["power-not-established"])

    def test_p25_holder_default_only(self):
        """No direct pass: the holder's edge is the getter's default edge, asserted until the getter is listed."""
        em = pack_a.PATTERNS[25](ctx_for(TARGET, FakeChain(p25_answers(direct=False)), p25_graph(), [MGR]))
        (e,) = em["edges"]
        self.assertEqual((e["power_basis"], e["status"], [x["kind"] for x in e["evidence"]]),
                         ("default", "asserted", ["getter"]))
        res = routes.result(merged(p25_graph(), em), P + TARGET, "pause", count_default=False)
        self.assertEqual((res["status"], res["reasons"]), ("not-resolved", ["power-not-established"]))

    def test_p25_expired_pauser_no_edge_doubt_stays(self):
        em = pack_a.PATTERNS[25](ctx_for(TARGET, FakeChain(p25_answers(live=False)), p25_graph(), [MGR]))
        self.assertEqual(em["edges"], [])
        self.assertEqual(em["gated_powers"], {P + TARGET: [{"power": "pause", "code": "power-not-established"}]})
        merged(p25_graph(), em)

    def test_p25_trigger(self):
        self.assertIsNone(pack_a.PATTERNS[25](ctx_for(TARGET, FakeChain(p25_answers()), p25_graph(), [OWNER])))

    def test_p25_malformed_pauser_is_doubt(self):
        """Ruling 13: a malformed answer gives doubt (the gated pause), never an edge or an exception."""
        for bad in ("0x" + "ff" * 32, "0x" + "00" * 31, "0x123"):
            a = p25_answers()
            a[(MGR, None, data("getPauser(address)", TARGET))] = bad
            em = pack_a.PATTERNS[25](ctx_for(TARGET, FakeChain(a), p25_graph(), [MGR]))
            self.assertEqual(em["edges"], [])
            self.assertEqual(em["gated_powers"], {P + TARGET: [{"power": "pause", "code": "power-not-established"}]})
            merged(p25_graph(), em)

    def test_p25_long_answer_first_word(self):
        a = p25_answers()
        a[(MGR, None, data("getPauser(address)", TARGET))] = ret(HOLDER, OWNER)
        (e,) = pack_a.PATTERNS[25](ctx_for(TARGET, FakeChain(a), p25_graph(), [MGR]))["edges"]
        self.assertEqual(e["from"], P + HOLDER)

    def test_p25_target_not_a_candidate(self):
        a = p25_answers()
        a[(TARGET, None, data("getPauser(address)", TARGET))] = ret(HOLDER)
        chain = FakeChain(a)
        self.assertIsNone(pack_a.PATTERNS[25](ctx_for(TARGET, chain, p25_graph(), [P + TARGET])))
        self.assertEqual(chain.sent, [])

    def test_p25_zero_pauser_skipped(self):
        a = p25_answers()
        a[(MGR, None, data("getPauser(address)", TARGET))] = ret(0)
        self.assertIsNone(pack_a.PATTERNS[25](ctx_for(TARGET, FakeChain(a), p25_graph(), [MGR])))

    def test_p25_pauser_is_target_no_self_edge(self):
        """Ruling 12: never a target -> target edge, also when the target's own pause passes from itself."""
        a = p25_answers(direct=False)
        a[(MGR, None, data("getPauser(address)", TARGET))] = ret(TARGET)
        a[(MGR, None, data("isPauserLive(address)", TARGET))] = ret(1)
        a[(TARGET, TARGET, data("pause()"))] = EMPTY
        em = pack_a.PATTERNS[25](ctx_for(TARGET, FakeChain(a), p25_graph(), [MGR]))
        self.assertEqual(em["edges"], [])
        self.assertEqual(em["gated_powers"], {P + TARGET: [{"power": "pause", "code": "power-not-established"}]})
        merged(p25_graph(), em)

    def test_p25_getter_record_supports_edge(self):
        """The getPauser read supports the edge with or without a passing simulation."""
        for direct in (True, False):
            em = pack_a.PATTERNS[25](ctx_for(TARGET, FakeChain(p25_answers(direct=direct)), p25_graph(), [MGR]))
            (e,) = em["edges"]
            (rec,) = [r for r in em["evidence"] if r["argv"][3] == "getPauser(address)"]
            self.assertEqual(rec["supports"], [e["id"]])

    def test_p25_huge_duration_bound(self):
        """A bound is a decimal string: a duration past 2^53 - 1 still fits it."""
        a = p25_answers()
        a[(MGR, None, data("pauseDuration()"))] = "0x" + "f" * 64
        (e,) = pack_a.PATTERNS[25](ctx_for(TARGET, FakeChain(a), p25_graph(), [MGR]))["edges"]
        self.assertEqual(e["bound"]["value"], str(2 ** 256 - 1))


# ---------------------------------------------------------------- pattern 39

def p39_answers():
    factories = "0x" + word(32) + word(1) + word(FACTORY)
    return {(EXECUTOR, None, data("easyTrack()")): ret(MOTIONS),
            (MOTIONS, None, data("evmScriptExecutor()")): ret(EXECUTOR),
            (MOTIONS, None, data("motionDuration()")): ret(72 * 3600),
            (MOTIONS, None, data("getEVMScriptFactories()")): factories,
            (MOTIONS, None, data("governanceToken()")): ret(TOKEN),
            (FACTORY, None, data("trustedCaller()")): ret(CALLER)}


def p39_graph():
    return {"control_spec": "control-1",
            "nodes": [node(EXECUTOR), node(MOTIONS), node(FACTORY), node(CALLER, "account")], "edges": []}


class Pattern39(unittest.TestCase):
    def test_p39_vote_not_proven(self):
        """Ruling 14: without a governor-table entry the objection vote is no token-vote node: the motion contract
        is a contract, not-resolved with rule-not-established, and Q-18 is asked."""
        g = p39_graph()
        em = pack_a.PATTERNS[39](ctx_for(EXECUTOR, FakeChain(p39_answers()), g))
        self.assertEqual([n["kind"] for n in em["nodes"]], ["contract"])
        (m,) = em["nodes"]
        self.assertEqual((m["id"], m["status"], m["reasons"]),
                         (P + MOTIONS, "not-resolved", [{"code": "rule-not-established"}]))
        self.assertNotIn((P + TOKEN, P + EXECUTOR, "veto"), edges_by(em))
        self.assertEqual(em["requests"], ["Q-10", "Q-18", "Q-6"])
        self.assertIn((P + CALLER, P + FACTORY, "acts-as"), edges_by(em))
        check_records(self, em)
        merged(g, em)

    def test_p39_motion_until_q6(self):
        g = p39_graph()
        with governed():
            em = pack_a.PATTERNS[39](ctx_for(EXECUTOR, FakeChain(p39_answers()), g))
        self.assertEqual(em["gated_powers"], {P + EXECUTOR: [{"power": "acts-as", "code": "power-not-established"}]})
        self.assertEqual(em["requests"], ["Q-10", "Q-6"])
        e = edges_by(em)
        tc = e[(P + CALLER, P + FACTORY, "acts-as")]      # probe completeness for the listed trustedCaller()
        self.assertEqual((tc["power_basis"], tc["status"]), ("default", "established"))
        veto = e[(P + TOKEN, P + EXECUTOR, "veto")]
        self.assertEqual((veto["status"], veto["power_basis"]), ("asserted", "default"))   # governanceToken() unlisted
        (tv,) = [n for n in em["nodes"] if n["kind"] == "token-vote"]
        self.assertEqual((tv["id"], tv["token"], tv["voting_period_seconds"]), (P + TOKEN, P + TOKEN, 72 * 3600))
        check_records(self, em)
        res = routes.result(merged(g, em), P + EXECUTOR, "acts-as", count_default=False)
        self.assertEqual((res["status"], res["reasons"]), ("not-resolved", ["power-not-established"]))

    def test_p39_trigger_needs_both_links(self):
        a = p39_answers()
        a[(MOTIONS, None, data("evmScriptExecutor()"))] = ret(OWNER)
        self.assertIsNone(pack_a.PATTERNS[39](ctx_for(EXECUTOR, FakeChain(a), p39_graph())))
        a = p39_answers()
        del a[(EXECUTOR, None, data("easyTrack()"))]
        self.assertIsNone(pack_a.PATTERNS[39](ctx_for(EXECUTOR, FakeChain(a), p39_graph())))
        for dur in (None, EMPTY):                              # motionDuration() must answer
            a = p39_answers()
            a[(MOTIONS, None, data("motionDuration()"))] = dur
            with governed():
                self.assertIsNone(pack_a.PATTERNS[39](ctx_for(EXECUTOR, FakeChain(a), p39_graph())))

    def hop(self, key, answer):
        a = p39_answers()
        a[key] = answer
        em = pack_a.PATTERNS[39](ctx_for(EXECUTOR, FakeChain(a), p39_graph()))
        merged(p39_graph(), em)
        return {n["id"]: n for n in em["nodes"]}, em

    def test_p39_factory_read_doubt(self):
        """Ruling 19: a later hop that fails or answers badly leaves its node not-resolved."""
        key = (FACTORY, None, data("trustedCaller()"))
        for answer, code in ((None, "unknown-interface"), (EMPTY, "unknown-interface"), ("0x" + "00" * 31, "unknown-interface"),
                             ("0x" + "01" * 12 + CALLER[2:], "unknown-interface"), (ret(FACTORY), "unknown-interface")):
            nodes, em = self.hop(key, answer)
            f = nodes[P + FACTORY]
            self.assertEqual((f["kind"], f["status"], f["reasons"]), ("contract", "not-resolved", [{"code": code}]))
            self.assertEqual([k for k in edges_by(em) if k[2] == "acts-as"], [])
            self.assertEqual(em["gated_powers"], {P + EXECUTOR: [{"power": "acts-as", "code": "power-not-established"}]})

    def test_p39_factory_list_doubt(self):
        key = (MOTIONS, None, data("getEVMScriptFactories()"))
        for answer, code in ((None, "unknown-interface"), ("0x" + word(33) + word(1) + word(FACTORY), "unknown-interface")):
            nodes, _ = self.hop(key, answer)
            self.assertIn({"code": code}, nodes[P + MOTIONS]["reasons"])
            self.assertEqual(nodes[P + MOTIONS]["status"], "not-resolved")
        nodes, _ = self.hop(key, "0x" + word(32) + word(0))    # an empty list is an answer
        self.assertEqual(nodes[P + MOTIONS]["reasons"], [{"code": "rule-not-established"}])

    def test_rpc_error_passes_on_every_hop(self):
        """Ruling 31: an RpcError is never caught by the pack, also on a later hop and in the code-hash read."""
        class Failing(FakeChain):
            def __init__(self, bad, **kw):
                super().__init__(p39_answers(), **kw)
                self.bad = bad

            def send(self, items):
                if any(self.bad(m, p) for m, p in items):
                    raise RpcError("no endpoint answered")
                return super().send(items)

        for bad in (lambda m, p: m == "eth_call" and p[0]["data"] == data("trustedCaller()"),
                    lambda m, p: m == "eth_call" and p[0]["data"] == data("getEVMScriptFactories()"),
                    lambda m, p: m == "eth_getCode"):
            with self.assertRaises(RpcError):
                pack_a.PATTERNS[39](ctx_for(EXECUTOR, Failing(bad), p39_graph()))
        with self.assertRaises(RpcError):                       # a non-hex code answer is an endpoint fault
            pack_a.PATTERNS[39](ctx_for(EXECUTOR, FakeChain(p39_answers(), code={MOTIONS: "0xzz"}), p39_graph()))

    def test_no_read_failed_from_the_pack(self):
        for key in ((FACTORY, None, data("trustedCaller()")), (MOTIONS, None, data("getEVMScriptFactories()"))):
            nodes, _ = self.hop(key, None)
            self.assertNotIn("read-failed", json.dumps(nodes))

    def test_non_hex_answer_raises(self):
        """Ruling 23: a non-hex answer is an endpoint fault."""
        cases = ((20, TL, p20_answers(), (TL, None, data("getAfterSubmitDelay()")), p20_graph(), ()),
                 (25, TARGET, p25_answers(), (MGR, None, data("getPauser(address)", TARGET)), p25_graph(), [MGR]),
                 (39, EXECUTOR, p39_answers(), (FACTORY, None, data("trustedCaller()")), p39_graph(), ()))
        for n, at, a, key, g, cands in cases:
            a[key] = "0xzz"
            with self.assertRaises(RpcError):
                pack_a.PATTERNS[n](ctx_for(at, FakeChain(a), g, cands))

    def test_p39_hostile_factory_list(self):
        a = p39_answers()
        a[(MOTIONS, None, data("getEVMScriptFactories()"))] = "0x" + word(32) + word(2 ** 200) + word(FACTORY)
        em = pack_a.PATTERNS[39](ctx_for(EXECUTOR, FakeChain(a), p39_graph()))
        self.assertNotIn((P + CALLER, P + FACTORY, "acts-as"), edges_by(em))   # unreadable list: no factory
        self.assertEqual(em["gated_powers"], {P + EXECUTOR: [{"power": "acts-as", "code": "power-not-established"}]})
        merged(p39_graph(), em)

    def factories(self, answer):
        a = p39_answers()
        a[(MOTIONS, None, data("getEVMScriptFactories()"))] = answer
        chain = FakeChain(a)
        em = pack_a.PATTERNS[39](ctx_for(EXECUTOR, chain, p39_graph()))
        merged(p39_graph(), em)
        self.assertEqual(em["gated_powers"], {P + EXECUTOR: [{"power": "acts-as", "code": "power-not-established"}]})
        called = sorted({p[0]["to"] for m, p in chain.sent if m == "eth_call" and p[0]["data"] == data("trustedCaller()")})
        return edges_by(em), called

    def test_p39_factory_list_offset_checked(self):
        for off in (33, 2 ** 200, 96):        # not a word boundary; far outside; past the data
            edges, called = self.factories("0x" + word(off) + word(1) + word(FACTORY))
            self.assertNotIn((P + CALLER, P + FACTORY, "acts-as"), edges)
            self.assertEqual(called, [])

    def test_p39_zero_factory_skipped(self):
        edges, called = self.factories("0x" + word(32) + word(2) + word(0) + word(FACTORY))
        self.assertIn((P + CALLER, P + FACTORY, "acts-as"), edges)
        self.assertEqual(called, [FACTORY])                   # a zero address is never a caller (ruling 13)

    def test_p39_zero_trusted_caller_skipped(self):
        a = p39_answers()
        a[(FACTORY, None, data("trustedCaller()"))] = ret(0)
        em = pack_a.PATTERNS[39](ctx_for(EXECUTOR, FakeChain(a), p39_graph()))
        self.assertEqual([k for k in edges_by(em) if k[2] == "acts-as"], [])
        merged(p39_graph(), em)

    def test_p39_caller_is_factory_no_self_edge(self):
        a = p39_answers()
        a[(FACTORY, None, data("trustedCaller()"))] = ret(FACTORY)
        em = pack_a.PATTERNS[39](ctx_for(EXECUTOR, FakeChain(a), p39_graph()))
        self.assertTrue(all(e["from"] != e["to"] for e in em["edges"]))
        merged(p39_graph(), em)

    def test_p39_token_is_executor_no_self_edge(self):
        a = p39_answers()
        a[(MOTIONS, None, data("governanceToken()"))] = ret(EXECUTOR)
        with governed():
            em = pack_a.PATTERNS[39](ctx_for(EXECUTOR, FakeChain(a), p39_graph()))
        self.assertTrue(all(e["from"] != e["to"] for e in em["edges"]))
        self.assertEqual([n for n in em["nodes"] if n["id"] == P + EXECUTOR], [])
        merged(p39_graph(), em)

    def motion(self, answer):
        a = p39_answers()
        a[(MOTIONS, None, data("motionDuration()"))] = answer
        with governed():
            em = pack_a.PATTERNS[39](ctx_for(EXECUTOR, FakeChain(a), p39_graph()))
        merged(p39_graph(), em)
        self.assertEqual(em["gated_powers"], {P + EXECUTOR: [{"power": "acts-as", "code": "power-not-established"}]})
        (tv,) = [n for n in em["nodes"] if n["kind"] == "token-vote"]
        return tv

    def test_p39_motion_duration_bounds(self):
        """Ruling 11: a number past 2^53 - 1 that is not a delay leaves its field out, node not-resolved."""
        tv = self.motion(ret(MAX))
        self.assertEqual((tv["voting_period_seconds"], tv["status"]), (MAX, "resolved"))
        for bad in (ret(MAX + 1), "0x" + "00" * 31):
            tv = self.motion(bad)
            self.assertNotIn("voting_period_seconds", tv)
            self.assertEqual((tv["status"], tv["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
        self.assertEqual(self.motion(ret(3600, 5))["voting_period_seconds"], 3600)   # first word (ruling 13)


# ---------------------------------------------------------------- pack interface and request file

class PackAndRequests(unittest.TestCase):
    def test_pack_interface(self):
        self.assertEqual(sorted(pack_a.PATTERNS), [20, 25, 39])
        for n, f in pack_a.PATTERNS.items():
            self.assertEqual(f.__name__, "pattern_%d" % n)

    def test_request_file(self):
        with open(REQUESTS, encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual((doc["format"], doc["package"]), ("x01-requests-1", "S06a"))
        self.assertEqual(sorted(doc), ["events", "format", "functions", "package", "probes", "requests"])
        ids = {r["id"] for r in doc["requests"]}
        self.assertTrue({"Q-6", "Q-9", "Q-10", "Q-18"} <= ids)
        for r in doc["requests"]:
            self.assertEqual(sorted(r), ["id", "item", "needed_by", "until_entered"])
        for p in doc["probes"] + doc["functions"]:
            self.assertEqual(sel(p["signature"]), p["selector"])
            self.assertTrue(p["source"].startswith("https://"))


if __name__ == "__main__":
    unittest.main()
