# SPDX-License-Identifier: Apache-2.0
"""Pattern pack B (exposure-scanner/patterns/pack_b.py): patterns 18, 27, 28 and 29 (package S06b).

Made-up graphs and addresses; a fake chain answers per (to, from, calldata); no network.
Every emission is merged into a graph document and must pass graph.validate.
"""
import contextlib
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

_spec = importlib.util.spec_from_file_location(
    "pack_b", os.path.join(ROOT, "exposure-scanner", "patterns", "pack_b.py"))
pack_b = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pack_b)
PATTERNS = pack_b.PATTERNS

SPEC = graph.load_spec()
BLOCK, BLOCK_HASH = 1000, "0x" + "ab" * 32
P = "eip155:1:"
A = {c: "0x" + c * 40 for c in "123456789abcdef"}
TL, GOVR, TOKEN, ADMIN, PENDING, TARGET = A["1"], A["2"], A["3"], A["4"], A["5"], A["6"]
APP, KERNEL, ACL, MANAGER, HOLDER, OTHER = A["7"], A["8"], A["9"], A["a"], A["b"], A["c"]
EXEC, COUNCIL, HAT = A["d"], A["e"], A["f"]
ZERO = "0x" + "0" * 40
DEAD = powertest.CONTRAST
TRUE, FALSE, EMPTY = "0x" + "0" * 63 + "1", "0x" + "0" * 64, "0x"
EXECUTOR_ROLE = "0x" + keccak256(b"EXECUTOR_ROLE").hex()
APP_MANAGER_ROLE = "0x" + keccak256(b"APP_MANAGER_ROLE").hex()
APP_ROLE = "0x" + keccak256(b"MADE_UP_APP_ROLE").hex()     # a permission id in no list
SET_PERMISSION = "0x" + keccak256(b"SetPermission(address,address,bytes32,bool)").hex()
SET_APP = "0x" + keccak256(b"SetApp(bytes32,bytes32,address)").hex()
UPGRADED = "0x" + keccak256(b"Upgraded(address)").hex()
ANY = "0x" + "f" * 40                  # Aragon ACL ANY_ENTITY = address(-1)
ACL_APP_ID = "0x" + "ee" * 32
GOV_CODE = "0x6080604052"              # made-up runtime code of a made-up governor
GOV_CODES = {GOVR: GOV_CODE}
GOV_HASH = "0x" + keccak256(bytes.fromhex(GOV_CODE[2:])).hex()


@contextlib.contextmanager
def governor_entry(token_getter):
    """A fixture entry in the pack's governor table (ruling 14); the real table is empty."""
    pack_b.GOVERNORS[GOV_HASH] = {"url": "https://example.invalid/governor.sol", "token": token_getter}
    try:
        yield
    finally:
        del pack_b.GOVERNORS[GOV_HASH]


class FakeChain:
    """answers: {(to, from or None, calldata): result}; any call not listed reverts (None)."""

    def __init__(self, answers, codes=None):
        self.answers, self.codes, self.sent, self.slots = answers, codes or {}, [], {}

    def send(self, items):
        out = []
        for method, params in items:
            self.sent.append((method, params))
            assert params[-1] == hex(BLOCK), "every read is pinned to the block"
            if method == "eth_call":
                c = params[0]
                out.append(self.answers.get((c["to"], c.get("from"), c["data"])))
            elif method == "eth_getStorageAt":
                out.append(self.slots.get((params[0], params[1]), "0x" + "0" * 64))
            elif method == "eth_getCode":
                out.append(self.codes.get(params[0], "0x"))
            else:
                raise AssertionError(method)
        return out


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


def base_graph(*addrs, extra_nodes=()):
    return {"control_spec": "control-1",
            "nodes": [node(a, "account", **{"class": "not-seen", "delegate": None}) for a in addrs] + list(extra_nodes),
            "edges": []}


def ctx(chain, addr, g, logs=None, candidates=(), spec=SPEC):
    return {"chain": chain, "block": BLOCK, "block_hash": BLOCK_HASH, "node_id": P + addr, "address": addr,
            "graph": g, "spec": spec, "logs": logs, "candidates": list(candidates), "powertest": powertest}


def merge(g, em):
    """Put an emission into a graph document (nodes replaced by id, edges merged by id)."""
    g = copy.deepcopy(g)
    nodes = {n["id"]: n for n in g["nodes"]}
    nodes.update({n["id"]: n for n in em["nodes"]})
    edges = {e["id"]: e for e in g["edges"]}
    edges.update({e["id"]: e for e in em["edges"]})
    return {"control_spec": "control-1", "nodes": sorted(nodes.values(), key=lambda n: n["id"]),
            "edges": sorted(edges.values(), key=lambda e: e["id"])}


class PackB(unittest.TestCase):
    def check(self, g, em, spec=SPEC):
        self.assertEqual(sorted(em), ["annotations", "edges", "evidence", "gated_powers", "nodes", "requests"])
        out = merge(g, em)
        graph.validate(out, spec)
        for rec in em["evidence"]:
            self.assertIn(rec["argv"][1], ("call", "code", "storage"))
            self.assertEqual(rec["argv"][0], "cast")
            self.assertIn("-b", rec["argv"])
            self.assertEqual(rec["argv"][rec["argv"].index("-b") + 1], str(BLOCK))
        return out

    # ------------------------------------------------------------ pattern 18
    def compound_answers(self, admin=ADMIN, pending=PENDING):
        return {(TL, None, data("delay()")): w(172800), (TL, None, data("GRACE_PERIOD()")): w(14 * 86400),
                (TL, None, data("admin()")): w(admin), (TL, None, data("pendingAdmin()")): w(pending)}

    def test_p18_compound_timelock(self):
        g = base_graph(ADMIN, PENDING)
        em = PATTERNS[18](ctx(FakeChain(self.compound_answers()), TL, g))
        out = self.check(g, em)
        n = next(x for x in em["nodes"] if x["id"] == P + TL)
        self.assertEqual((n["kind"], n["flavour"], n["admins"], n["proposers"], n["executors"]),
                         ("timelock", "compound", [P + ADMIN], [], []))
        # ruling 32: the pending admin can accept alone; CS 4.3 allows one admin, so its power is doubt on T
        self.assertEqual(em["gated_powers"], {P + TL: [{"power": "acts-as", "code": "power-not-established"}]})
        self.assertEqual((n["open_execution"], n["roles_complete"], n["delay_seconds"], n["delay_is_floor"]),
                         (False, True, 172800, False))
        self.assertEqual(em["edges"], [])                       # the admin() hit is a field probe: no edge
        self.assertFalse([e for e in out["edges"] if e["from"] == P + ADMIN])
        self.assertEqual(em["annotations"][P + TL]["pending_admin"], P + PENDING)
        self.assertTrue(em["annotations"][P + TL]["field_evidence"]["delay_seconds"])

        # CS case 26: a governor admin (pattern 27) and an upgrade edge from the timelock
        with governor_entry("token()"):
            full = self.case26()
        res = routes.result(full, P + TARGET, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["display"], res["also_unresolved"]),
                         ("token-vote", "token vote after 48 h", []))
        # no governor table entry: the governor is a contract that is not resolved (ruling 14)
        res = routes.result(self.case26(), P + TARGET, "upgrade", count_default=False)
        self.assertEqual((res["status"], res["display"]), ("not-resolved", "not resolved: rule-not-established"))

    def case26(self):
        gov_answers = {(GOVR, None, data("votingPeriod()")): w(40320), (GOVR, None, data("token()")): w(TOKEN)}
        gem = PATTERNS[27](ctx(FakeChain(gov_answers, GOV_CODES), GOVR, base_graph()))
        em = PATTERNS[18](ctx(FakeChain(self.compound_answers(admin=GOVR, pending=ZERO)), TL, base_graph(PENDING)))
        up = {"kind": "simulated-call", "at": P + TARGET, "signature": "upgradeTo(address)", "args": [A["9"]],
              "from": P + TL, "contrast_from": DEAD}
        g = base_graph(PENDING, extra_nodes=[node(TARGET)])
        g["edges"] = [{"id": graph.edge_id(P + TL, P + TARGET, "upgrade"), "from": P + TL, "to": P + TARGET,
                       "power": "upgrade", "via": ["upgradeTo(address)"], "delay_seconds": 0, "delay_is_floor": False,
                       "condition": None, "bound": None, "power_basis": "simulated", "evidence": [up],
                       "status": "established"}]
        return self.check(merge(g, gem), em)

    def test_p18_trigger_needs_both_reads(self):
        answers = self.compound_answers()
        del answers[(TL, None, data("GRACE_PERIOD()"))]
        self.assertIsNone(PATTERNS[18](ctx(FakeChain(answers), TL, base_graph(ADMIN))))

    def test_p18_zero_admin_not_resolved(self):
        g = base_graph(PENDING)
        em = PATTERNS[18](ctx(FakeChain(self.compound_answers(admin=ZERO, pending=ZERO)), TL, g))
        self.check(g, em)
        n = em["nodes"][0]
        self.assertEqual((n["status"], n["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))

    def test_p18_zero_admin_pending_set(self):                 # ruling 32: the pending admin can accept alone
        em = PATTERNS[18](ctx(FakeChain(self.compound_answers(admin=ZERO)), TL, base_graph(PENDING)))
        n = em["nodes"][0]
        self.assertEqual((n["status"], n["admins"]), ("resolved", [P + PENDING]))
        self.assertEqual(em["annotations"][P + TL]["pending_admin"], P + PENDING)
        g = base_graph(PENDING, extra_nodes=[node(TARGET)])
        up = {"kind": "simulated-call", "at": P + TARGET, "signature": "upgradeTo(address)", "args": [A["9"]],
              "from": P + TL, "contrast_from": DEAD}
        g["edges"] = [{"id": graph.edge_id(P + TL, P + TARGET, "upgrade"), "from": P + TL, "to": P + TARGET,
                       "power": "upgrade", "via": ["upgradeTo(address)"], "delay_seconds": 0, "delay_is_floor": False,
                       "condition": None, "bound": None, "power_basis": "simulated", "evidence": [up],
                       "status": "established"}]
        res = routes.result(self.check(g, em), P + TARGET, "upgrade", count_default=False)
        self.assertNotIn(res["status"], ("none-found", "not-resolved"))
        self.assertIn("48 h", res["display"])

    # ------------------------------------------------------------ pattern 27
    FORMS = {
        "governor": ({(GOVR, None, data("votingPeriod()")): w(40320), (GOVR, None, data("token()")): w(TOKEN)}, "token()"),
        "bravo": ({(GOVR, None, data("votingPeriod()")): w(17280), (GOVR, None, data("comp()")): w(TOKEN)}, "comp()"),
        "aragon": ({(GOVR, None, data("voteTime()")): w(259200), (GOVR, None, data("token()")): w(TOKEN)}, "token()"),
        "chief": ({(GOVR, None, data("hat()")): w(HAT), (GOVR, None, data("GOV()")): w(TOKEN)}, "GOV()"),
    }

    def test_p27_token_vote(self):
        for name, (answers, getter) in self.FORMS.items():
            with self.subTest(form=name), governor_entry(getter):
                g = base_graph(HAT, extra_nodes=[node(TOKEN)])
                em = PATTERNS[27](ctx(FakeChain(answers, GOV_CODES), GOVR, g))
                self.check(g, em)
                n = next(x for x in em["nodes"] if x["id"] == P + GOVR)
                self.assertEqual((n["kind"], n["status"], n["token"]), ("token-vote", "resolved", P + TOKEN))
                self.assertEqual(n["voting_period_seconds"], 259200 if name == "aragon" else None)
                if name == "chief":
                    got = {(e["from"], e["power"], e["power_basis"]) for e in em["edges"]}
                    self.assertEqual(got, {(P + HAT, "acts-as", "default"), (P + TOKEN, "acts-as", "default")})
                    self.assertEqual(em["requests"], ["Q-10"])
                else:
                    self.assertEqual((em["edges"], em["requests"]), ([], []))
        self.assertIsNone(PATTERNS[27](ctx(FakeChain({}, GOV_CODES), GOVR, base_graph())))

    def test_p27_detector_without_table_entry(self):
        """Ruling 14: a detector hit alone gives a not-resolved contract and request Q-18, never a token vote."""
        for name, (answers, _) in self.FORMS.items():
            with self.subTest(form=name):
                g = base_graph(HAT, extra_nodes=[node(TOKEN)])
                em = PATTERNS[27](ctx(FakeChain(answers, GOV_CODES), GOVR, g))
                self.check(g, em)
                n = next(x for x in em["nodes"] if x["id"] == P + GOVR)
                self.assertEqual((n["kind"], n["status"], n["reasons"]),
                                 ("contract", "not-resolved", [{"code": "rule-not-established"}]))
                self.assertIn("Q-18", em["requests"])
                self.assertNotIn(P + HAT, str(em["edges"]))            # hat() is a getter of token-vote nodes only
        with governor_entry("token()"):                                # another code hash: no entry either
            em = PATTERNS[27](ctx(FakeChain(self.FORMS["governor"][0], {GOVR: "0x6000"}), GOVR, base_graph()))
            self.assertEqual(em["nodes"][0]["kind"], "contract")

    def test_p27_token_checks(self):
        with governor_entry("token()"):
            for token in (ZERO, None, "0x" + "ff" * 12 + TOKEN[2:]):
                answers = {(GOVR, None, data("votingPeriod()")): w(5)}
                if token is not None:
                    answers[(GOVR, None, data("token()"))] = token if token.startswith("0xff") else w(token)
                em = PATTERNS[27](ctx(FakeChain(answers, GOV_CODES), GOVR, base_graph()))
                self.check(base_graph(), em)
                self.assertEqual((em["nodes"][0]["kind"], em["nodes"][0]["reasons"]),
                                 ("token-vote", [{"code": "unknown-interface"}]))
        # Aragon form: voteTime() without a token() answer is no detector hit
        self.assertIsNone(PATTERNS[27](ctx(FakeChain({(GOVR, None, data("voteTime()")): w(5)}, GOV_CODES), GOVR,
                                           base_graph())))

    def test_p27_period_cap(self):
        answers = {(GOVR, None, data("voteTime()")): w(2 ** 53), (GOVR, None, data("token()")): w(TOKEN)}
        with governor_entry("token()"):
            em = PATTERNS[27](ctx(FakeChain(answers, GOV_CODES), GOVR, base_graph()))
        self.check(base_graph(), em)
        n = em["nodes"][0]
        self.assertEqual((n["status"], n["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
        self.assertNotIn("voting_period_seconds", n)

    def test_p27_hat_zero_or_self(self):
        for hat in (ZERO, GOVR):
            answers = {(GOVR, None, data("hat()")): w(hat), (GOVR, None, data("GOV()")): w(TOKEN)}
            with governor_entry("GOV()"):
                em = PATTERNS[27](ctx(FakeChain(answers, GOV_CODES), GOVR, base_graph(extra_nodes=[node(TOKEN)])))
            self.assertEqual([e["from"] for e in em["edges"]], [P + TOKEN])

    def test_getter_edge_only_for_edge_probes(self):
        em = pack_b._Em(ctx(FakeChain({}), TL, base_graph()))
        em.nodes[P + TL] = {"id": P + TL, "kind": "timelock", "flavour": "compound"}
        pack_b._getter_edge(em, "admin()", w(ADMIN), None)       # a field probe on a Compound-style timelock
        self.assertEqual(em.edges, {})
        em.nodes[P + TL] = {"id": P + TL, "kind": "timelock", "flavour": "oz"}
        pack_b._getter_edge(em, "admin()", w(ADMIN), None)       # the plain edge entry (CS ruling 7)
        self.assertEqual([e["power"] for e in em.edges.values()], ["acts-as"])

    # ------------------------------------------------------------ pattern 28
    def aragon_answers(self):
        has = "hasPermission(address,address,bytes32)"
        return {(APP, None, data("kernel()")): w(KERNEL), (KERNEL, None, data("acl()")): w(ACL),
                (ACL, None, data(has, HOLDER, APP, APP_ROLE)): TRUE,
                (ACL, None, data(has, OTHER, APP, APP_ROLE)): FALSE,
                (ACL, None, data("getPermissionParamsLength(address,address,bytes32)", OTHER, APP, APP_ROLE)): w(0),
                (ACL, None, data("appId()")): ACL_APP_ID,
                (ACL, None, data("getPermissionManager(address,bytes32)", APP, APP_ROLE)): w(MANAGER)}

    def aragon_logs(self, where, role, *entities, extra=(), at=ACL):
        return FakeLogs([{"address": ACL, "blockNumber": hex(100 + i), "transactionHash": "0x" + "%064x" % (i + 1),
                          "logIndex": "0x0", "data": "0x" + word(1),
                          "topics": [SET_PERMISSION, w(e), w(where), role]} for i, e in enumerate(entities)]
                        + list(extra), at=at)

    def test_p28_aragon_permission_established(self):
        g = base_graph(HOLDER, OTHER, MANAGER, extra_nodes=[node(KERNEL)])
        logs = logsource.LogSource("blockscout", http_get=self.aragon_logs(APP, APP_ROLE, HOLDER, OTHER))
        em = PATTERNS[28](ctx(FakeChain(self.aragon_answers()), APP, g, logs=logs))
        out = self.check(g, em)
        e = {(x["from"], x["power"]): x for x in out["edges"]}
        held = e[(P + HOLDER, "acts-as")]
        self.assertEqual((held["status"], held["power_basis"]), ("established", "default"))
        self.assertIn("role-check", [i["kind"] for i in held["evidence"]])
        self.assertIn("event-log", [i["kind"] for i in held["evidence"]])
        self.assertEqual(graph.edge_status(held, SPEC, out), "established")
        self.assertNotIn((P + OTHER, "acts-as"), e)                     # the log nominated; the check said false
        self.assertEqual(e[(P + MANAGER, "grant-roles")]["status"], "established")
        self.assertEqual(e[(P + KERNEL, "upgrade")]["evidence"][0]["signature"], "kernel()")
        self.assertEqual(em["gated_powers"], {})
        # complete log coverage from the ACL's creation: no gated powers
        self.assertEqual(next(n for n in em["nodes"] if n["id"] == P + APP).get("gated_powers", []), [])

    def test_p28_without_logs_gated(self):
        g = base_graph(HOLDER, OTHER, MANAGER, extra_nodes=[node(KERNEL)])
        em = PATTERNS[28](ctx(FakeChain(self.aragon_answers()), APP, g, candidates=[HOLDER, OTHER]))
        self.check(g, em)
        app = next(n for n in em["nodes"] if n["id"] == P + APP)
        self.assertEqual(app["status"], "resolved")
        self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, app["gated_powers"])
        self.assertEqual(em["gated_powers"][P + APP], app["gated_powers"])

    def test_p28_app_manager_upgrade(self):
        spec = copy.deepcopy(SPEC)       # test-only template for setApp (request Q-11 until X-01 gives one)
        entry = next(f for f in spec["probes"]["functions"] if f["signature"] == "setApp(bytes32,bytes32,address)")
        entry["args"] = ["0x" + "11" * 32, "0x" + "22" * 32, "$dead"]
        has = "hasPermission(address,address,bytes32)"
        set_app = data("setApp(bytes32,bytes32,address)", "0x" + "11" * 32, "0x" + "22" * 32, DEAD)
        answers = {(KERNEL, None, data("acl()")): w(ACL),
                   (ACL, None, data(has, HOLDER, KERNEL, APP_MANAGER_ROLE)): TRUE,
                   (KERNEL, HOLDER, set_app): EMPTY}
        g = base_graph(HOLDER, extra_nodes=[node(ACL)])
        em = PATTERNS[28](ctx(FakeChain(answers), KERNEL, g, candidates=[HOLDER], spec=spec))
        out = self.check(g, em, spec)
        self.assertIn((P + ACL, "acts-as"), [(e["from"], e["power"]) for e in out["edges"]])   # the acl() getter hit
        up = next(e for e in out["edges"] if e["from"] == P + HOLDER)
        self.assertEqual((up["power"], up["power_basis"], up["status"]), ("upgrade", "simulated", "established"))
        self.assertEqual(sorted(i["kind"] for i in up["evidence"]), ["role-check", "simulated-call"])
        self.assertNotIn("Q-11", em["requests"])
        # with the real list setApp has no template: the role-check default edge stays, request Q-11
        em = PATTERNS[28](ctx(FakeChain(answers), KERNEL, g, candidates=[HOLDER]))
        out = self.check(g, em)
        up = next(e for e in out["edges"] if e["from"] == P + HOLDER)
        self.assertEqual((up["power"], up["power_basis"]), ("upgrade", "default"))
        self.assertIn("Q-11", em["requests"])

    def test_p28_not_aragon(self):
        self.assertIsNone(PATTERNS[28](ctx(FakeChain({}), APP, base_graph())))

    # ------------------------------------------------------------ pattern 29
    def executor_answers(self, open_role=False):
        call = data("execute(address,uint256,bytes)", DEAD, 0) + word(0x60) + word(0)
        return {(EXEC, None, data("hasRole(bytes32,address)", EXECUTOR_ROLE, ZERO)): TRUE if open_role else FALSE,
                (EXEC, None, data("hasRole(bytes32,address)", EXECUTOR_ROLE, COUNCIL)): TRUE,
                (EXEC, None, data("hasRole(bytes32,address)", EXECUTOR_ROLE, OTHER)): FALSE,
                (EXEC, COUNCIL, call): EMPTY}

    def test_p29_council_executor(self):
        g = base_graph(OTHER, extra_nodes=[node(COUNCIL), node(EXEC)])
        em = PATTERNS[29](ctx(FakeChain(self.executor_answers()), EXEC, g, candidates=[COUNCIL, OTHER]))
        out = self.check(g, em)
        e = [x for x in out["edges"] if x["to"] == P + EXEC]
        self.assertEqual([(x["from"], x["power"], x["power_basis"]) for x in e], [(P + COUNCIL, "acts-as", "simulated")])
        self.assertEqual(sorted(i["kind"] for i in e[0]["evidence"]), ["role-check", "simulated-call"])
        ex = next(n for n in em["nodes"] if n["id"] == P + EXEC)
        self.assertEqual(ex["gated_powers"], [{"power": "acts-as", "code": "members-not-enumerable"}])
        res = routes.result(out, P + EXEC, "acts-as", count_default=False)
        self.assertEqual(res["status"], "not-resolved")      # the council is a contract with no controller here

    def test_p29_complete_logs_no_gated(self):
        logs = FakeLogs([{"address": EXEC, "blockNumber": hex(100), "transactionHash": "0x" + "%064x" % 7,
                          "logIndex": "0x0", "data": "0x",
                          "topics": [logsource.ROLE_GRANTED, EXECUTOR_ROLE, w(COUNCIL), w(ADMIN)]}], at=EXEC)
        src = logsource.LogSource("blockscout", http_get=logs)
        answers = self.executor_answers()
        answers[(EXEC, None, logsource.HAS_ROLE + EXECUTOR_ROLE[2:] + "0" * 24 + COUNCIL[2:])] = TRUE
        g = base_graph(extra_nodes=[node(COUNCIL), node(EXEC)])
        em = PATTERNS[29](ctx(FakeChain(answers), EXEC, g, logs=src))
        out = self.check(g, em)
        self.assertEqual(em["gated_powers"], {})
        self.assertEqual([(e["from"], e["power"]) for e in out["edges"]], [(P + COUNCIL, "acts-as")])

    def test_p29_open_executor_role(self):
        g = base_graph(OTHER, extra_nodes=[node(COUNCIL), node(EXEC)])
        em = PATTERNS[29](ctx(FakeChain(self.executor_answers(open_role=True)), EXEC, g, candidates=[COUNCIL]))
        out = self.check(g, em)
        self.assertNotIn(P + ZERO, str(out["edges"]))
        ex = next(n for n in em["nodes"] if n["id"] == P + EXEC)
        self.assertIn({"power": "acts-as", "code": "power-not-established"}, ex["gated_powers"])

    def test_p29_not_on_timelock_or_without_holder(self):
        # ruling 16: the kind a node has in the graph decides nothing; getMinDelay() does (test_p29_min_delay_...)
        g = base_graph(extra_nodes=[node(COUNCIL), node(EXEC, "timelock")])
        self.assertIsNotNone(PATTERNS[29](ctx(FakeChain(self.executor_answers()), EXEC, g, candidates=[COUNCIL])))
        g = base_graph(OTHER, extra_nodes=[node(EXEC)])
        self.assertIsNone(PATTERNS[29](ctx(FakeChain(self.executor_answers()), EXEC, g, candidates=[OTHER])))

    def test_malformed_answers_no_exception(self):
        bad = {(TL, None, data("delay()")): "0x" + "f" * 64, (TL, None, data("GRACE_PERIOD()")): w(1),
               (TL, None, data("admin()")): "0x" + "1" * 64}
        g = base_graph()
        em = PATTERNS[18](ctx(FakeChain(bad), TL, g))
        self.check(g, em)
        self.assertEqual(em["nodes"][0]["status"], "not-resolved")



def raw_log(addr, block, topics, n=50):
    return {"address": addr, "blockNumber": hex(block), "transactionHash": "0x" + "%064x" % (block + n),
            "logIndex": "0x0", "data": "0x", "topics": topics}


class PackBRulings(unittest.TestCase):
    """Rulings 11 to 17 and the mutants that survived review."""
    check, compound_answers, aragon_answers = PackB.check, PackB.compound_answers, PackB.aragon_answers
    aragon_logs, executor_answers = PackB.aragon_logs, PackB.executor_answers

    # ---- pattern 18
    def run18(self, **kw):
        answers = self.compound_answers()
        for k, v in kw.items():
            key = (TL, None, data(k + "()"))
            if v is None:
                answers.pop(key, None)
            else:
                answers[key] = v
        g = base_graph(ADMIN, PENDING)
        em = PATTERNS[18](ctx(FakeChain(answers), TL, g))
        out = self.check(g, em)
        graph.validate_annotations(em["annotations"], out)
        return em, em["nodes"][0]

    def test_p18_delay_saturates(self):
        em, n = self.run18(delay=w(2 ** 60))
        self.assertEqual((n["status"], n["delay_seconds"], n["delay_is_floor"]), ("resolved", 2 ** 53 - 1, True))

    def test_p18_bad_admin_not_resolved(self):
        for admin in (w(TL), "0x" + "ff" * 12 + ADMIN[2:], "0x" + "0" * 65, w(ADMIN) + "00", None, EMPTY):
            with self.subTest(admin=admin):
                em, n = self.run18(admin=admin)
                self.assertEqual((n["status"], n["kind"]), ("not-resolved", "timelock"))
                self.assertNotIn("admins", n)

    def test_p18_first_word_of_longer_answer(self):
        em, n = self.run18(admin=w(ADMIN) + "00" * 32)
        self.assertEqual((n["status"], n["admins"]), ("resolved", [P + ADMIN]))

    def test_p18_pending_zero_self_or_bad(self):
        em, n = self.run18(pendingAdmin=w(ZERO))
        self.assertEqual((n["status"], n["admins"], em["gated_powers"]), ("resolved", [P + ADMIN], {}))
        self.assertNotIn("pending_admin", em["annotations"][P + TL])
        for pending in (w(TL), "0x" + "ff" * 12 + PENDING[2:], "0x1234", EMPTY, None):   # rulings 12, 13
            with self.subTest(pending=pending):
                em, n = self.run18(pendingAdmin=pending)
                self.assertNotIn("pending_admin", em["annotations"][P + TL])
                self.assertEqual((n["status"], n["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
                self.assertNotIn("admins", n)

    def test_outcomes(self):
        em, n = self.run18(pendingAdmin=EMPTY)
        got = {r["argv"][3]: (r["outcome"], r["compare"]) for r in em["evidence"]}
        self.assertEqual(got["delay()"], ("value", "exact"))
        self.assertEqual(got["pendingAdmin()"], ("absent", "exact"))
        em, n = self.run18(pendingAdmin=None)
        got = {r["argv"][3]: (r["outcome"], r["compare"]) for r in em["evidence"]}
        self.assertEqual(got["pendingAdmin()"], ("revert", "revert"))

    def test_not_a_chain_answer(self):
        answers = self.compound_answers()
        answers[(TL, None, data("delay()"))] = 172800
        with self.assertRaises(powertest.RpcError):
            PATTERNS[18](ctx(FakeChain(answers), TL, base_graph(ADMIN)))

    # ---- pattern 28
    def run28(self, answers=None, entities=(HOLDER, OTHER), extra=(), at=ACL, http=None, candidates=(), slots=None):
        g = base_graph(HOLDER, OTHER, MANAGER, extra_nodes=[node(KERNEL)])
        src = logsource.LogSource("blockscout", http_get=http or self.aragon_logs(APP, APP_ROLE, *entities,
                                                                                  extra=extra, at=at))
        ch = FakeChain(answers or self.aragon_answers())
        ch.slots = slots or {}
        em = PATTERNS[28](ctx(ch, APP, g, logs=src, candidates=candidates))
        return em, self.check(g, em)

    def test_p28_conditional_grant(self):
        answers = self.aragon_answers()
        answers[(ACL, None, data("getPermissionParamsLength(address,address,bytes32)", OTHER, APP, APP_ROLE))] = w(2)
        em, out = self.run28(answers)
        self.assertEqual(em["gated_powers"], {P + APP: [{"power": "acts-as", "code": "power-not-established"}]})
        self.assertNotIn(P + OTHER, [e["from"] for e in out["edges"]])

    def test_p28_any_entity(self):
        answers = self.aragon_answers()
        has = "hasPermission(address,address,bytes32)"
        for who in (ANY, OTHER, ADMIN):
            answers[(ACL, None, data(has, who, APP, APP_ROLE))] = TRUE
        em, out = self.run28(answers, entities=(ANY, HOLDER), candidates=[ADMIN])
        self.assertEqual([e["from"] for e in out["edges"] if e["power"] == "acts-as"], [])
        self.assertNotIn(P + ANY, str(out["edges"]))
        self.assertEqual(em["gated_powers"], {P + APP: [{"power": "acts-as", "code": "power-not-established"}]})

    def test_p28_nominee_without_clear_answer(self):
        answers = self.aragon_answers()
        answers[(ACL, None, data("hasPermission(address,address,bytes32)", OTHER, APP, APP_ROLE))] = "0x" + "0" * 63 + "2"
        em, out = self.run28(answers)
        self.assertEqual(em["gated_powers"], {P + APP: [{"power": "acts-as", "code": "members-not-enumerable"}]})

    def test_p28_creation_of_another_contract_incomplete(self):
        em, out = self.run28(at=OTHER)
        self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, em["gated_powers"][P + APP])

    def test_p28_coverage_gap(self):
        base = self.aragon_logs(APP, APP_ROLE, HOLDER, OTHER)

        class GapSource(logsource.LogSource):
            def get(self, address, topics, lo, hi):
                entries, ranges = super().get(address, topics, lo, hi)
                return (entries, [[lo, 400]]) if topics[0] == SET_PERMISSION else (entries, ranges)
        g = base_graph(HOLDER, OTHER, MANAGER, extra_nodes=[node(KERNEL)])
        em = PATTERNS[28](ctx(FakeChain(self.aragon_answers()), APP, g, logs=GapSource("blockscout", http_get=base)))
        self.check(g, em)
        self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, em["gated_powers"][P + APP])

    def test_p28_log_fault_is_doubt(self):
        base = self.aragon_logs(APP, APP_ROLE, HOLDER)

        def bad(url):
            r = base(url)
            if "module=logs" in url and r["result"]:
                r = copy.deepcopy(r)
                r["result"][0]["transactionHash"] = "zz"
            return r
        em, out = self.run28(http=bad)
        self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, em["gated_powers"][P + APP])

        def timeout(url):
            return base(url) if "module=contract" in url or "module=transaction" in url else \
                {"status": "0", "message": "Query timeout", "result": None}
        em, out = self.run28(http=timeout)
        self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, em["gated_powers"][P + APP])

    def test_p28_acl_upgraded_in_range(self):
        for extra in ([raw_log(KERNEL, 500, [SET_APP, "0x" + "11" * 32, ACL_APP_ID])],
                      [raw_log(ACL, 500, [UPGRADED, w(OTHER)])]):
            with self.subTest(extra=extra[0]["address"]):
                em, out = self.run28(extra=extra)
                self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, em["gated_powers"][P + APP])
        # a SetApp at the ACL's creation block is its installation, not an upgrade
        em, out = self.run28(extra=[raw_log(KERNEL, 1, [SET_APP, "0x" + "11" * 32, ACL_APP_ID])])
        self.assertEqual(em["gated_powers"], {})
        # the ACL's app id cannot be read: an upgrade cannot be ruled out
        answers = self.aragon_answers()
        del answers[(ACL, None, data("appId()"))]
        em, out = self.run28(answers)
        self.assertIn(P + APP, em["gated_powers"])

    def test_p28_filters(self):
        answers = self.aragon_answers()
        has = "hasPermission(address,address,bytes32)"
        answers[(ACL, None, data(has, ZERO, APP, APP_ROLE))] = TRUE
        answers[(ACL, None, data(has, APP, APP, APP_ROLE))] = TRUE
        for mgr in (ZERO, APP):
            answers[(ACL, None, data("getPermissionManager(address,bytes32)", APP, APP_ROLE))] = w(mgr)
            em, out = self.run28(answers, entities=(HOLDER, ZERO, APP))
            self.assertEqual(sorted({e["from"] for e in out["edges"]}), [P + KERNEL, P + HOLDER])

    def test_p28_app_manager_on_an_app_not_simulated(self):
        spec = copy.deepcopy(SPEC)
        entry = next(f for f in spec["probes"]["functions"] if f["signature"] == "setApp(bytes32,bytes32,address)")
        entry["args"] = ["0x" + "11" * 32, "0x" + "22" * 32, "$dead"]
        has = "hasPermission(address,address,bytes32)"
        set_app = data("setApp(bytes32,bytes32,address)", "0x" + "11" * 32, "0x" + "22" * 32, DEAD)
        answers = {(APP, None, data("kernel()")): w(KERNEL), (KERNEL, None, data("acl()")): w(ACL),
                   (ACL, None, data(has, HOLDER, APP, APP_MANAGER_ROLE)): TRUE, (APP, HOLDER, set_app): EMPTY}
        g = base_graph(HOLDER, extra_nodes=[node(KERNEL)])
        em = PATTERNS[28](ctx(FakeChain(answers), APP, g, candidates=[HOLDER], spec=spec))
        out = self.check(g, em, spec)
        up = next(e for e in out["edges"] if e["from"] == P + HOLDER)
        self.assertEqual((up["power"], up["power_basis"]), ("upgrade", "default"))   # setApp lives on the kernel

    # ---- pattern 29
    def run29(self, answers, candidates=(COUNCIL,), logs=None, spec=SPEC):
        g = base_graph(OTHER, extra_nodes=[node(COUNCIL), node(EXEC)])
        em = PATTERNS[29](ctx(FakeChain(answers), EXEC, g, candidates=candidates, logs=logs, spec=spec))
        return em, (self.check(g, em, spec) if em else None)

    def test_p29_min_delay_means_timelock(self):
        answers = self.executor_answers()
        answers[(EXEC, None, data("getMinDelay()"))] = w(3600)
        self.assertIsNone(self.run29(answers)[0])

    def test_p29_trigger_reverts(self):
        answers = self.executor_answers()
        del answers[(EXEC, None, data("hasRole(bytes32,address)", EXECUTOR_ROLE, ZERO))]
        self.assertIsNone(self.run29(answers)[0])

    def test_p29_malformed_open_answer(self):
        answers = self.executor_answers()
        answers[(EXEC, None, data("hasRole(bytes32,address)", EXECUTOR_ROLE, ZERO))] = "0x" + "0" * 63 + "2"
        em, out = self.run29(answers)
        n = next(x for x in em["nodes"] if x["id"] == P + EXEC)
        self.assertEqual((n["status"], n["reasons"], em["edges"]), ("not-resolved", [{"code": "unknown-interface"}], []))

    def test_p29_open_without_holder(self):
        g = base_graph(extra_nodes=[node(EXEC)])
        em = PATTERNS[29](ctx(FakeChain(self.executor_answers(open_role=True)), EXEC, g))
        self.check(g, em)
        self.assertEqual(em["edges"], [])
        self.assertIn({"power": "acts-as", "code": "power-not-established"}, em["gated_powers"][P + EXEC])

    def test_p29_no_self_edge(self):
        answers = self.executor_answers()
        answers[(EXEC, None, data("hasRole(bytes32,address)", EXECUTOR_ROLE, EXEC))] = TRUE
        em, out = self.run29(answers, candidates=(COUNCIL, EXEC))
        self.assertEqual([e["from"] for e in em["edges"]], [P + COUNCIL])

    def test_p29_one_simulation_per_holder(self):
        spec = copy.deepcopy(SPEC)
        spec["probes"]["functions"].append({"signature": "execute(address,bytes)", "selector": sel("execute(address,bytes)"),
                                            "power": "acts-as", "args": ["$dead", "0x"], "alternates": [], "source": "test"})
        answers = self.executor_answers()
        answers[(EXEC, COUNCIL, data("execute(address,bytes)", DEAD) + word(0x40) + word(0))] = EMPTY
        em, out = self.run29(answers, spec=spec)
        e = em["edges"][0]
        self.assertEqual([i["kind"] for i in e["evidence"]].count("simulated-call"), 1)
        self.assertNotIn("Q-11", em["requests"])

    def executor_logs(self, extra=(), role_answer=TRUE, nominee=COUNCIL):
        logs = FakeLogs([raw_log(EXEC, 100, [logsource.ROLE_GRANTED, EXECUTOR_ROLE, w(nominee), w(ADMIN)])]
                        + list(extra), at=EXEC)
        answers = self.executor_answers()
        answers[(EXEC, None, logsource.HAS_ROLE + EXECUTOR_ROLE[2:] + "0" * 24 + nominee[2:])] = role_answer
        return answers, logsource.LogSource("blockscout", http_get=logs)

    def test_p29_upgraded_in_range(self):
        answers, src = self.executor_logs([raw_log(EXEC, 500, [UPGRADED, w(OTHER)])])
        em, out = self.run29(answers, candidates=(), logs=src)
        self.assertEqual(em["gated_powers"], {P + EXEC: [{"power": "acts-as", "code": "members-not-enumerable"}]})
        answers, src = self.executor_logs([raw_log(EXEC, 1, [UPGRADED, w(OTHER)])])   # at creation: not an upgrade
        self.assertEqual(self.run29(answers, candidates=(), logs=src)[0]["gated_powers"], {})

    def test_p29_log_fault_without_holder_is_doubt(self):
        answers, src = self.executor_logs(role_answer="0x" + "0" * 62 + "02")     # the only nominee: unclear
        g = base_graph(extra_nodes=[node(EXEC)])
        em = PATTERNS[29](ctx(FakeChain(answers), EXEC, g, logs=src))
        self.check(g, em)
        self.assertEqual((em["edges"], em["gated_powers"]),
                         ([], {P + EXEC: [{"power": "acts-as", "code": "members-not-enumerable"}]}))

    def test_p29_log_fault_is_doubt(self):
        answers, src = self.executor_logs(role_answer="0x" + "0" * 62 + "02", nominee=HAT)
        em, out = self.run29(answers, candidates=(COUNCIL,), logs=src)
        self.assertEqual(em["gated_powers"], {P + EXEC: [{"power": "acts-as", "code": "members-not-enumerable"}]})

    # ---- rulings 19, 22, 23, 25 and the second review's surviving mutants
    def test_p28_later_hop_acl(self):
        for v, code in ((None, "unknown-interface"), ("0x1234", "unknown-interface"), ("0x" + "ff" * 32, "unknown-interface"),
                        (w(ZERO), "unknown-interface"), (w(KERNEL), "unknown-interface")):
            with self.subTest(acl=v):
                a = {(APP, None, data("kernel()")): w(KERNEL)}
                if v:
                    a[(KERNEL, None, data("acl()"))] = v
                g = base_graph(extra_nodes=[node(KERNEL)])
                em = PATTERNS[28](ctx(FakeChain(a), APP, g))
                self.check(g, em)
                k = next(n for n in em["nodes"] if n["id"] == P + KERNEL)
                self.assertEqual((k["status"], k["reasons"]), ("not-resolved", [{"code": code}]))
                self.assertEqual([(e["from"], e["power"]) for e in em["edges"]], [(P + KERNEL, "upgrade")])
                self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, em["gated_powers"][P + APP])

    def test_p28_kernel_zero_or_self_is_kernel_mode(self):
        for k in (ZERO, APP):
            with self.subTest(kernel=k):
                a = {(APP, None, data("kernel()")): w(k), (APP, None, data("acl()")): w(ACL)}
                g = base_graph(extra_nodes=[node(ACL)])
                em = PATTERNS[28](ctx(FakeChain(a), APP, g))
                self.check(g, em)
                self.assertEqual([(e["from"], e["power"]) for e in em["edges"]], [(P + ACL, "acts-as")])
                self.assertNotIn(P + ZERO, [n["id"] for n in em["nodes"]])

    def test_p28_kernel_mode_acl_zero_or_self(self):
        for v in (ZERO, KERNEL):
            with self.subTest(acl=v):
                self.assertIsNone(PATTERNS[28](ctx(FakeChain({(KERNEL, None, data("acl()")): w(v)}), KERNEL,
                                                   base_graph())))

    def test_p28_manager_read_fails(self):
        for v in (None, "0x1234"):
            with self.subTest(manager=v):
                answers = self.aragon_answers()
                key = (ACL, None, data("getPermissionManager(address,bytes32)", APP, APP_ROLE))
                if v:
                    answers[key] = v
                else:
                    del answers[key]
                em, out = self.run28(answers)
                self.assertIn({"power": "grant-roles", "code": "power-not-established"}, em["gated_powers"][P + APP])
                self.assertNotIn("grant-roles", [e["power"] for e in out["edges"]])
                acl = next(n for n in em["nodes"] if n["id"] == P + ACL)
                self.assertEqual((acl["status"], acl["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))

    def test_later_hop_endpoint_fault_raises(self):           # ruling 31: only the driver sets read-failed
        a = {(APP, None, data("kernel()")): w(KERNEL), (KERNEL, None, data("acl()")): "not hex"}
        with self.assertRaises(powertest.RpcError):
            PATTERNS[28](ctx(FakeChain(a), APP, base_graph()))
        answers = self.aragon_answers()
        answers[(ACL, None, data("getPermissionManager(address,bytes32)", APP, APP_ROLE))] = "not hex"
        with self.assertRaises(powertest.RpcError):
            self.run28(answers)

    def test_ruling26_contrast_true(self):
        answers = self.aragon_answers()
        answers[(ACL, None, data("hasPermission(address,address,bytes32)", DEAD, APP, APP_ROLE))] = TRUE
        em, out = self.run28(answers)
        app = next(n for n in em["nodes"] if n["id"] == P + APP)
        self.assertEqual((app["status"], app["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
        self.assertNotIn("acts-as", [e["power"] for e in out["edges"] if e["to"] == P + APP])
        answers = self.executor_answers()
        answers[(EXEC, None, data("hasRole(bytes32,address)", EXECUTOR_ROLE, DEAD))] = TRUE
        em, out = self.run29(answers)
        n = next(x for x in em["nodes"] if x["id"] == P + EXEC)
        self.assertEqual((n["status"], n["reasons"], em["edges"]), ("not-resolved", [{"code": "unknown-interface"}], []))

    def test_ruling26_holder_without_grant_log(self):
        has = "hasPermission(address,address,bytes32)"
        answers = self.aragon_answers()
        answers[(ACL, None, data(has, MANAGER, APP, APP_MANAGER_ROLE))] = TRUE   # a graph node, no grant log
        em, out = self.run28(answers)
        self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, em["gated_powers"][P + APP])
        answers, src = self.executor_logs()
        answers[(EXEC, None, data("hasRole(bytes32,address)", EXECUTOR_ROLE, OTHER))] = TRUE
        em, out = self.run29(answers, candidates=(OTHER,), logs=src)
        self.assertEqual(em["gated_powers"], {P + EXEC: [{"power": "acts-as", "code": "members-not-enumerable"}]})

    def test_ruling28_asserted_edge_gated(self):
        em = pack_b._Em(ctx(FakeChain({}), APP, base_graph()))
        em.edge(P + HOLDER, P + APP, "mint", {"kind": "getter", "at": P + APP, "signature": "admin()", "value": HOLDER},
                "admin()")
        got = em.out()
        self.assertEqual(got["edges"][0]["status"], "asserted")
        self.assertEqual(got["gated_powers"], {P + APP: [{"power": "mint", "code": "power-not-established"}]})

    def test_p28_params_length_reverts(self):
        answers = self.aragon_answers()
        del answers[(ACL, None, data("getPermissionParamsLength(address,address,bytes32)", OTHER, APP, APP_ROLE))]
        em, out = self.run28(answers)
        self.assertEqual(em["gated_powers"], {P + APP: [{"power": "acts-as", "code": "power-not-established"}]})

    def test_role_power_needs_contract_kind(self):
        spec = copy.deepcopy(SPEC)
        spec["probes"]["roles"].insert(0, {"signature": "MADE_UP_APP_ROLE", "selector": None, "role": APP_ROLE,
                                           "default_power": "mint", "probe": "edge", "field": None,
                                           "node_kinds": ["timelock"], "source": "test"})
        self.assertEqual(pack_b._role_power(spec, APP_ROLE), "acts-as")

    def test_beacon_and_repeated_upgrade_logs(self):
        BU = "0x" + keccak256(b"BeaconUpgraded(address)").hex()
        for extra in ([raw_log(EXEC, 500, [BU, w(OTHER)])], [raw_log(EXEC, 2, [UPGRADED, w(OTHER)])],
                      [raw_log(EXEC, 1, [UPGRADED, w(OTHER)]), raw_log(EXEC, 1, [UPGRADED, w(ADMIN)], n=51)],
                      [raw_log(EXEC, 1, [UPGRADED, w(OTHER)]), raw_log(EXEC, 1, [BU, w(ADMIN)], n=51)]):
            with self.subTest(extra=extra):
                answers, src = self.executor_logs(extra)
                em, out = self.run29(answers, candidates=(), logs=src)
                self.assertEqual(em["gated_powers"], {P + EXEC: [{"power": "acts-as",
                                                                  "code": "members-not-enumerable"}]})
        for extra in ([raw_log(ACL, 500, [BU, w(OTHER)])],
                      [raw_log(ACL, 1, [UPGRADED, w(OTHER)]), raw_log(ACL, 1, [UPGRADED, w(ADMIN)], n=51)]):
            with self.subTest(acl=extra):
                em, out = self.run28(extra=extra)
                self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, em["gated_powers"][P + APP])
        answers, src = self.executor_logs([raw_log(EXEC, 1, [BU, w(OTHER)])])      # one, at creation: complete
        self.assertEqual(self.run29(answers, candidates=(), logs=src)[0]["gated_powers"], {})

    def test_upgrade_log_coverage_gap(self):
        answers, base = self.executor_logs()

        class GapSource(logsource.LogSource):
            def get(self, address, topics, lo, hi):
                entries, ranges = super().get(address, topics, lo, hi)
                return (entries, [[lo, 400]]) if topics[0] == UPGRADED else (entries, ranges)
        em, out = self.run29(answers, candidates=(), logs=GapSource("blockscout", http_get=base.http_get))
        self.assertEqual(em["gated_powers"], {P + EXEC: [{"power": "acts-as", "code": "members-not-enumerable"}]})

    def test_non_hex_answers_raise(self):
        ch = FakeChain({(GOVR, None, data("votingPeriod()")): w(5)}, codes={GOVR: "not hex"})
        with self.assertRaises(powertest.RpcError):
            PATTERNS[27](ctx(ch, GOVR, base_graph()))
        answers = self.aragon_answers()
        answers[(ACL, None, data("appId()"))] = "garbage"
        with self.assertRaises(powertest.RpcError):
            self.run28(answers)

    def test_odd_code_is_doubt(self):
        ch = FakeChain({(GOVR, None, data("votingPeriod()")): w(5)}, codes={GOVR: "0x123"})
        em = PATTERNS[27](ctx(ch, GOVR, base_graph()))
        self.assertEqual(em["nodes"][0]["reasons"], [{"code": "rule-not-established"}])

    def test_log_source_rpc_fault_is_doubt(self):
        answers, src = self.executor_logs()

        def down(url):
            raise powertest.RpcError("endpoint down")
        src.http_get = down
        em, out = self.run29(answers, logs=src)
        self.assertEqual(em["gated_powers"], {P + EXEC: [{"power": "acts-as", "code": "members-not-enumerable"}]})
        self.assertIs(src.http_get, down)

    def test_p29_min_delay_malformed(self):
        answers = self.executor_answers()
        answers[(EXEC, None, data("getMinDelay()"))] = "0x01"
        em, out = self.run29(answers)
        n = next(x for x in em["nodes"] if x["id"] == P + EXEC)
        self.assertEqual((n["status"], n["reasons"], em["edges"]), ("not-resolved", [{"code": "unknown-interface"}], []))

    # ---- ruling 22's beacon slot, ruling 34, and the rpc log backend's own faults
    def run29_slots(self, slots, extra=(), beacon_logs=()):
        answers, src = self.executor_logs(list(extra) + list(beacon_logs))
        src.http_get.others.add(HAT)
        g = base_graph(OTHER, extra_nodes=[node(COUNCIL), node(EXEC)])
        ch = FakeChain(answers)
        ch.slots = {(EXEC if a is None else a, s): v for (a, s), v in slots.items()}
        em = PATTERNS[29](ctx(ch, EXEC, g, candidates=(), logs=src))
        self.check(g, em)
        return em["gated_powers"]

    def test_ruling34_proxy_slot_without_upgrade_log(self):
        doubt = {P + EXEC: [{"power": "acts-as", "code": "members-not-enumerable"}]}
        for slot in (IMPL_SLOT, ZOS_IMPL_SLOT, ADMIN_SLOT, BEACON_SLOT):
            with self.subTest(slot=slot):
                self.assertEqual(self.run29_slots({(None, slot): w(OTHER)}), doubt)
        # an implementation slot with its Upgraded log at creation: complete
        self.assertEqual(self.run29_slots({(None, IMPL_SLOT): w(OTHER)}, [raw_log(EXEC, 1, [UPGRADED, w(OTHER)])]), {})
        # a malformed slot answer is doubt
        self.assertEqual(self.run29_slots({(None, IMPL_SLOT): "0x1234"}), doubt)

    def test_ruling22_beacon_upgraded(self):
        doubt = {P + EXEC: [{"power": "acts-as", "code": "members-not-enumerable"}]}
        at_creation = [raw_log(EXEC, 1, [BEACON_UPGRADED, w(HAT)])]
        # the beacon (HAT) logged an upgrade after its creation: the proxy's code changed
        self.assertEqual(self.run29_slots({(None, BEACON_SLOT): w(HAT)}, at_creation,
                                          [raw_log(HAT, 1, [UPGRADED, w(OTHER)], n=60),
                                           raw_log(HAT, 600, [UPGRADED, w(ADMIN)])]), doubt)
        # a beacon that is itself a proxy with no upgrade log at its creation
        self.assertEqual(self.run29_slots({(None, BEACON_SLOT): w(HAT), (HAT, IMPL_SLOT): w(OTHER)}, at_creation), doubt)
        # the beacon logged its implementation once, at creation: complete
        self.assertEqual(self.run29_slots({(None, BEACON_SLOT): w(HAT)}, at_creation,
                                          [raw_log(HAT, 1, [UPGRADED, w(OTHER)], n=60)]), {})

    def test_beacon_without_creation_record(self):
        answers, src = self.executor_logs([raw_log(EXEC, 1, [BEACON_UPGRADED, w(HAT)])])
        g = base_graph(OTHER, extra_nodes=[node(COUNCIL), node(EXEC)])
        ch = FakeChain(answers)
        ch.slots = {(EXEC, BEACON_SLOT): w(HAT)}
        em = PATTERNS[29](ctx(ch, EXEC, g, candidates=(), logs=src))
        self.assertEqual(em["gated_powers"], {P + EXEC: [{"power": "acts-as", "code": "members-not-enumerable"}]})

    def test_proxy_slot_of_another_node(self):
        # ruling 34 is about the node whose list is read (the ACL); the kernel's slot does not touch it
        em, out = self.run28(slots={(KERNEL, IMPL_SLOT): w(OTHER)})
        self.assertEqual(em["gated_powers"], {})
        em, out = self.run28(slots={(ACL, IMPL_SLOT): w(OTHER)})
        self.assertIn({"power": "acts-as", "code": "members-not-enumerable"}, em["gated_powers"][P + APP])

    def test_rpc_log_backend_fault_is_doubt(self):
        answers = self.executor_answers()

        class LogChain(FakeChain):
            def send(self, items):
                if items[0][0] == "eth_getLogs":
                    raise powertest.RpcError("log endpoint down")
                return super().send(items)
        ch = LogChain(answers)
        g = base_graph(OTHER, extra_nodes=[node(COUNCIL), node(EXEC)])
        em = PATTERNS[29](ctx(ch, EXEC, g, candidates=(COUNCIL,), logs=logsource.LogSource("rpc", chain=ch)))
        self.check(g, em)
        self.assertEqual(em["gated_powers"], {P + EXEC: [{"power": "acts-as", "code": "members-not-enumerable"}]})


def _slot(label, minus=1):
    return "0x%064x" % (int.from_bytes(keccak256(label.encode()), "big") - minus)


IMPL_SLOT, ADMIN_SLOT, BEACON_SLOT = (_slot("eip1967.proxy." + x) for x in ("implementation", "admin", "beacon"))
ZOS_IMPL_SLOT = _slot("org.zeppelinos.proxy.implementation", 0)
BEACON_UPGRADED = "0x" + keccak256(b"BeaconUpgraded(address)").hex()


class FakeLogs:
    """Blockscout-shaped http_get: a creation record at block 1 for `at` and the given raw logs."""

    def __init__(self, logs, at=ACL):
        self.logs, self.at, self.others = logs, at, set()     # others: more contracts created at block 1

    def __call__(self, url):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        if q["module"] == "contract":
            named = q["contractaddresses"] if q["contractaddresses"] in self.others else self.at
            return {"status": "1", "result": [{"contractAddress": named, "txHash": "0x" + "cc" * 32}]}
        if q["module"] == "transaction":
            return {"status": "1", "result": {"blockNumber": "1"}}
        lo, hi = int(q["fromBlock"]), int(q["toBlock"])
        topics = [q.get("topic%d" % i) for i in range(4)]
        found = [x for x in self.logs if x["address"] == q["address"] and lo <= int(x["blockNumber"], 16) <= hi
                 and all(t is None or x["topics"][i] == t for i, t in enumerate(topics))]
        return {"status": "1", "result": found} if found else {"status": "0", "message": "No records found",
                                                               "result": []}


if __name__ == "__main__":
    unittest.main()
