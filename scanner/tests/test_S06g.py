# SPDX-License-Identifier: Apache-2.0
"""Pattern pack G (exposure-scanner/patterns/pack_g.py): patterns 9, 21, 22, 23, 25 (all forms but the pausing manager),
26 and 35 (package S06g). Made-up addresses, a fake chain and a fake log service only; no network."""
import copy
import importlib.util
import os
import sys
import unittest
import urllib.parse
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import graph  # noqa: E402
import logsource  # noqa: E402
import powertest  # noqa: E402
import routes  # noqa: E402
import rpc  # noqa: E402
from classify import keccak256, sel, word  # noqa: E402

_spec = importlib.util.spec_from_file_location("s06g_pack_g", os.path.join(ROOT, "exposure-scanner", "patterns", "pack_g.py"))
pack_g = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pack_g)
PATTERNS = pack_g.PATTERNS

SPEC = graph.load_spec()
BLOCK, BLOCK_HASH = 1000, "0x" + "ab" * 32
P = "eip155:1:"
(T, OWNER, PENDING, ADMIN, H1, H2, G1, G2, BL, SC, PREG, PZ, MM, M1, M2) = ("0x" + c * 40 for c in "123456789abcdef")
IMPL, K, IMPL2 = "0x" + "ab" * 20, "0x" + "77" * 20, "0x" + "a2" * 20
ZERO = "0x" + "0" * 40
DEAD = powertest.CONTRAST
EMPTY, ZERO_WORD, TRUE, TWO = "0x", "0x" + "0" * 64, "0x" + "0" * 63 + "1", "0x" + "0" * 63 + "2"
ROLE = {r["signature"]: r["role"] for r in SPEC["probes"]["roles"]}
ROLE0, MINTER, PAUSER = ROLE["DEFAULT_ADMIN_ROLE"], ROLE["MINTER_ROLE"], ROLE["PAUSER_ROLE"]
ALL_ROLES = sorted(set(ROLE.values()))
CUSTOM = "0x" + keccak256(b"MADE_UP_ADMIN").hex()
UNLISTED = "0x" + "5a" * 32
CREATE_TX = "0x" + "c" * 64
CLONE = lambda a: "0x363d3d373d3d3d363d73" + a[2:] + "5af43d82803e903d91602b57fd5bf3"   # noqa: E731


class FakeChain:
    """answers: {(to, from or None, calldata): result}; then defaults {(to, selector): result}; then `fallback` for
    calls from no sender (None = revert). `fail`: calldata whose call raises RpcError."""

    def __init__(self, answers, code=None, logs=(), defaults=None, fallback=None, fail=(), max_reads=None):
        self.answers, self.code, self.logs = answers, code or {}, list(logs)
        self.defaults, self.fallback, self.fail = defaults or {}, fallback, set(fail)
        self.reads, self.max_reads = [], max_reads      # work count; past max_reads an unbounded loop fails fast

    def send(self, items):
        out = []
        for method, params in items:
            self.reads.append((method, params))
            if self.max_reads is not None and len(self.reads) > self.max_reads:
                raise AssertionError("more than %d reads" % self.max_reads)
            if method == "eth_getLogs":
                f = params[0]
                lo, hi = int(f["fromBlock"], 16), int(f["toBlock"], 16)
                out.append([dict(x) for x in self.logs if lo <= int(x["blockNumber"], 16) <= hi
                            and x["address"] == f["address"] and _matches(x, f["topics"])])
                continue
            assert params[-1] == hex(BLOCK), "every read is pinned to the block"
            if method == "eth_call":
                c = params[0]
                if c["data"] in self.fail:
                    raise rpc.RpcError("endpoint down")
                key = (c["to"], c.get("from"), c["data"])
                if key in self.answers:
                    out.append(self.answers[key])
                elif c.get("from") is None and (c["to"], c["data"][:10]) in self.defaults:
                    out.append(self.defaults[(c["to"], c["data"][:10])])
                else:
                    out.append(self.fallback if c.get("from") is None else None)
            elif method == "eth_getStorageAt":
                out.append(ZERO_WORD)
            elif method == "eth_getCode":
                out.append(self.code.get(params[0], "0x"))
            else:
                raise AssertionError(method)
        return out


def counting(fn, limit):
    """fn, counting its calls in .calls; past `limit` calls it fails fast (a work bound, not a clock)."""
    def f(*a, **k):
        f.calls += 1
        if f.calls > limit:
            raise AssertionError("more than %d calls to %s" % (limit, fn.__name__))
        return fn(*a, **k)
    f.calls = 0
    return f


def _matches(log, topics):
    return all(t is None or (i < len(log["topics"]) and log["topics"][i] == t) for i, t in enumerate(topics))


def raw_log(block, member, role=PAUSER, at=T, topic0=logsource.ROLE_GRANTED):
    return {"address": at, "blockNumber": hex(block), "transactionHash": "0x%064x" % block, "logIndex": "0x0",
            "topics": [topic0, role, "0x" + word(member), "0x" + word(ADMIN)], "data": "0x"}


def upgrade_log(block, topic0=None):
    log = raw_log(block, IMPL)
    log["topics"] = [topic0 or pack_g.UPGRADED, "0x" + word(IMPL)]
    return log


class FakeBlockscout:
    """Blockscout's keyless API, shaped as logsource reads it: T created at block 10."""

    def __init__(self, logs):
        self.logs = logs

    def __call__(self, url):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        if q["module"] == "contract":
            return {"status": "1", "message": "OK", "result": [{"contractAddress": T, "txHash": CREATE_TX}]}
        if q["module"] == "transaction":
            return {"status": "1", "message": "OK", "result": {"blockNumber": "10"}}
        lo, hi = int(q["fromBlock"]), int(q["toBlock"])
        topics = [q.get("topic%d" % i) for i in range(4)]
        found = [x for x in self.logs if lo <= int(x["blockNumber"], 16) <= hi and x["address"] == q["address"]
                 and _matches(x, topics)]
        return {"status": "1", "message": "OK", "result": found} if found else \
            {"status": "0", "message": "No records found", "result": []}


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


def base_graph(*extra):
    nodes = [node(T)] + [node(a, "account") for a in (OWNER, PENDING, ADMIN, H1, H2, G1, G2, BL, PZ, M1, M2, K)]
    nodes += [node(SC), node(PREG), node(MM)] + list(extra)
    return {"control_spec": "control-1", "nodes": nodes, "edges": []}


def ctx_for(chain, g=None, logs=None, candidates=(), at=T):
    return {"chain": chain, "block": BLOCK, "block_hash": BLOCK_HASH, "node_id": P + at, "address": at,
            "graph": g or base_graph(), "spec": SPEC, "logs": logs, "candidates": list(candidates),
            "powertest": powertest}


def merged(g, em):
    """What the driver does: nodes replaced by id, a stub for an edge end not yet in the graph (ruling 2), edges by
    id, gated_powers attached; then validated."""
    out = copy.deepcopy(g)
    nodes = {n["id"]: n for n in out["nodes"]}
    for e in em["edges"]:
        for x in (e["from"], e["to"]):
            nodes.setdefault(x, node(x.rsplit(":", 1)[1], "account"))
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


def check(test, em):
    test.assertEqual(sorted(em), ["annotations", "edges", "evidence", "gated_powers", "nodes", "requests"])
    ids = {e["id"] for e in em["edges"]}
    for r in em["evidence"]:
        test.assertEqual(r["argv"][0], "cast")
        test.assertIn("$RPC_1", r["argv"])
        test.assertTrue(set(r["supports"]) <= ids)
    for e in em["edges"]:
        test.assertNotEqual(e["from"], e["to"])                       # ruling 12: never a self-edge
        for x in e["evidence"]:
            test.assertNotIn("commands", x)


def by(em):
    return {(e["from"], e["to"], e["power"]): e for e in em["edges"]}


def status_of(em, addr):
    return next((n["status"], n["reasons"]) for n in em["nodes"] if n["id"] == P + addr)


def res(g, power, at=T):
    return routes.result(g, P + at, power, count_default=False)


def role_answers(form, holders=None):
    """An AccessControl token: ADMIN holds the default admin role, H1 and H2 hold MINTER_ROLE; every role's admin is
    the default admin role; H1's mint passes."""
    holders = holders if holders is not None else {ROLE0: [ADMIN], MINTER: [H1, H2]}
    a = {}
    for r in ALL_ROLES:
        hs = holders.get(r, [])
        if form == "enumerable":
            a[(T, None, data("getRoleMemberCount(bytes32)", r))] = ret(len(hs))
            for i, h in enumerate(hs):
                a[(T, None, data("getRoleMember(bytes32,uint256)", r, i))] = ret(h)
        else:
            a[(T, None, data("getRoleMembers(bytes32)", r))] = ret(0x20, len(hs), *hs)
        a[(T, None, data("getRoleAdmin(bytes32)", r))] = ROLE0
        for h in hs:
            a[(T, None, data("hasRole(bytes32,address)", r, h))] = TRUE
    a[(T, H1, data("mint(address,uint256)", DEAD, 1))] = EMPTY
    return a


def p23_ctx(logs, holders=(H1,), backend="blockscout", extra=None, graph_=None):
    """A non-enumerable AccessControl token; PAUSER_ROLE held by `holders`; every other check says false."""
    a = {(T, H1, data("pause()")): EMPTY}
    for h in holders:
        a[(T, None, data("hasRole(bytes32,address)", PAUSER, h))] = TRUE
    a.update(extra or {})
    defaults = {(T, sel(pack_g.HAS_ROLE)): ZERO_WORD, (T, sel("getRoleAdmin(bytes32)")): ROLE0}
    chain = FakeChain(a, logs=logs, defaults=defaults)
    src = logsource.LogSource("rpc", chain=chain) if backend == "rpc" else \
        logsource.LogSource("blockscout", http_get=FakeBlockscout(logs))
    return ctx_for(chain, graph_, logs=src)


class PackG(unittest.TestCase):
    def test_keys(self):
        self.assertEqual(sorted(PATTERNS), [9, 21, 22, 23, 25, 26, 35])

    def test_no_trigger_returns_none(self):
        for n in PATTERNS:
            self.assertIsNone(PATTERNS[n](ctx_for(FakeChain({}))), n)

    # ------------------------------------------------------------------ pattern 9
    def test_p9_pending_owner(self):
        answers = {(T, None, data("owner()")): ret(OWNER), (T, None, data("pendingOwner()")): ret(PENDING),
                   (T, OWNER, data("pause()")): EMPTY}
        c = ctx_for(FakeChain(answers))
        em = PATTERNS[9](c)
        check(self, em)
        edges = by(em)
        own = edges[(P + OWNER, P + T, "acts-as")]
        self.assertEqual((own["status"], own["power_basis"]), ("established", "default"))
        self.assertEqual(edges[(P + OWNER, P + T, "pause")]["power_basis"], "simulated")
        # ruling 32: the pending owner gets the owner's powers, no delay, by its own read
        for p in ("acts-as", "pause"):
            e = edges[(P + PENDING, P + T, p)]
            self.assertEqual((e["delay_seconds"], e["evidence"][0]["signature"]), (0, "pendingOwner()"))
        self.assertEqual(em["annotations"][P + T]["pending_owner"], P + PENDING)
        self.assertIn("Q-10", em["requests"])
        g = merged(c["graph"], em)
        self.assertEqual(res(g, "pause")["display"], "at most 1 key; not resolved: power-not-established")
        # no pending owner: no annotation, no pending edge
        answers[(T, None, data("pendingOwner()"))] = ZERO_WORD
        em = PATTERNS[9](ctx_for(FakeChain(answers)))
        self.assertNotIn("pending_owner", em["annotations"].get(P + T, {}))
        self.assertFalse([e for e in em["edges"] if e["from"] == P + PENDING])

    def test_p9_owner_zero_pending_set(self):
        a = {(T, None, data("owner()")): ZERO_WORD, (T, None, data("pendingOwner()")): ret(K)}
        c = ctx_for(FakeChain(a))
        em = PATTERNS[9](c)
        self.assertIn((P + K, P + T, "acts-as"), by(em))
        r = res(merged(c["graph"], em), "acts-as")
        self.assertNotEqual(r["status"], "none-found")                     # the pending owner's route

    def test_p9_malformed_owner_or_pending(self):
        for label, ow, pe in (("high bytes", "0x" + "ff" * 12 + OWNER[2:], ret(PENDING)),
                              ("revert", None, ret(PENDING)), ("cut", "0x" + word(OWNER)[:40], ret(PENDING)),
                              ("pending cut", ret(OWNER), "0x" + word(PENDING)[:40]),
                              ("pending is T", ret(OWNER), ret(T))):
            with self.subTest(label):
                a = {(T, None, data("pendingOwner()")): pe}
                if ow is not None:
                    a[(T, None, data("owner()"))] = ow
                c = ctx_for(FakeChain(a))
                em = PATTERNS[9](c)
                self.assertEqual(status_of(em, T), ("not-resolved", [{"code": "unknown-interface"}]))
                self.assertNotEqual(res(merged(c["graph"], em), "acts-as")["status"], "none-found")

    # ------------------------------------------------------------------ patterns 21, 22
    def test_p21_p22_role_holders(self):
        for n, form in ((21, "enumerable"), (22, "array")):
            with self.subTest(form=form):
                c = ctx_for(FakeChain(role_answers(form)))
                em = PATTERNS[n](c)
                check(self, em)
                edges = by(em)
                self.assertEqual(sorted(edges), sorted([(P + ADMIN, P + T, "grant-roles"),
                                                        (P + H1, P + T, "mint"), (P + H2, P + T, "mint")]))
                self.assertEqual(edges[(P + H1, P + T, "mint")]["power_basis"], "simulated")
                h2 = edges[(P + H2, P + T, "mint")]
                self.assertEqual((h2["power_basis"], h2["status"]), ("default", "established"))
                self.assertEqual({x["kind"] for x in h2["evidence"]}, {"role-check"})
                self.assertEqual(em["gated_powers"], {})
                self.assertIn("Q-10", em["requests"])
                g = merged(c["graph"], em)
                self.assertEqual(res(g, "mint")["display"], "1 key")
                self.assertEqual(res(g, "mint")["also_unresolved"], ["power-not-established"])

    def test_p21_p22_unconfirmed_member_leaves_doubt(self):
        for n, form in ((21, "enumerable"), (22, "array")):
            for answer in (None, TWO, ZERO_WORD):                        # revert, 2, false: not confirmed
                with self.subTest(form=form, answer=answer):
                    a = role_answers(form)
                    a[(T, None, data("hasRole(bytes32,address)", MINTER, H2))] = answer
                    c = ctx_for(FakeChain(a))
                    em = PATTERNS[n](c)
                    self.assertNotIn((P + H2, P + T, "mint"), by(em))
                    self.assertEqual(em["gated_powers"], {P + T: [{"power": "mint", "code": "members-not-enumerable"}]})
                    self.assertEqual(res(merged(c["graph"], em), "mint")["display"],
                                     "at most 1 key; not resolved: members-not-enumerable")

    def test_p21_huge_or_unreadable_count_is_doubt(self):
        for answer in (ret(2 ** 200), None):
            a = role_answers("enumerable")
            a[(T, None, data("getRoleMemberCount(bytes32)", MINTER))] = answer
            chain = FakeChain(a, max_reads=pack_g.MAX_MEMBERS)    # one role's member cap: the count is not walked
            c = ctx_for(chain)
            em = PATTERNS[21](c)
            self.assertLessEqual(len(chain.reads), pack_g.MAX_MEMBERS)
            self.assertIn({"power": "mint", "code": "members-not-enumerable"}, em["gated_powers"][P + T])
            merged(c["graph"], em)

    def test_p21_malformed_count_or_member(self):
        for key, bad in (((T, None, data("getRoleMemberCount(bytes32)", MINTER)), "0x" + "00" * 10),
                         ((T, None, data("getRoleMemberCount(bytes32)", MINTER)), "0x"),
                         ((T, None, data("getRoleMember(bytes32,uint256)", MINTER, 1)), "0x" + "ff" * 12 + H2[2:]),
                         ((T, None, data("getRoleMember(bytes32,uint256)", MINTER, 1)), None)):
            with self.subTest(bad=bad):
                a = role_answers("enumerable")
                a[key] = bad
                c = ctx_for(FakeChain(a))
                em = PATTERNS[21](c)
                self.assertEqual(status_of(em, T), ("not-resolved", [{"code": "unknown-interface"}]))
                self.assertEqual(res(merged(c["graph"], em), "mint")["status"], "not-resolved")

    def test_p22_revert_and_long_list_are_doubt(self):
        long_list = ["0x%040x" % (0x1000 + i) for i in range(257)]
        for answer in (None, ret(0x20, 257, *long_list)):
            a = role_answers("array")
            a[(T, None, data("getRoleMembers(bytes32)", MINTER))] = answer
            for h in long_list:
                a[(T, None, data("hasRole(bytes32,address)", MINTER, h))] = TRUE
            c = ctx_for(FakeChain(a))
            em = PATTERNS[22](c)
            self.assertFalse([e for e in em["edges"] if e["power"] == "mint"])
            self.assertEqual(em["gated_powers"], {P + T: [{"power": "mint", "code": "members-not-enumerable"}]})

    def test_malformed_role_array(self):
        hostile = ("0x" + word(0x20) + word(2 ** 200),                       # length 2**200, 64 bytes of data
                   "0x" + word(0x20) + word(1) + "00" * 12 + H1[2:12],        # a truncated address word
                   "0x" + word(0x20) + word(1) + "ff" * 12 + H1[2:],          # an address word with high bytes
                   ret(0x30, 1, H1), ret(0x400, 1, H1),                       # an offset off the word grid / past the end
                   "0x")                                                      # an empty answer
        for bad in hostile:
            for role in (ROLE0, MINTER):
                with self.subTest(bad=bad[:80], role=role[:10]):
                    a = role_answers("array")
                    a[(T, None, data("getRoleMembers(bytes32)", role))] = bad
                    c = ctx_for(FakeChain(a))
                    decode = counting(pack_g._address, pack_g.MAX_MEMBERS)   # the member cap: no huge array decoded
                    with mock.patch.object(pack_g, "_address", decode):
                        em = PATTERNS[22](c)
                    self.assertLessEqual(decode.calls, pack_g.MAX_MEMBERS)
                    if bad == "0x" and role == ROLE0:
                        self.assertIsNone(em)                                # absent on the trigger read (ruling 33)
                        continue
                    self.assertEqual(status_of(em, T), ("not-resolved", [{"code": "unknown-interface"}]))
                    g = merged(c["graph"], em)
                    self.assertEqual(res(g, "mint")["status"], "not-resolved")

    def test_fallback_answering_0x_is_not_enumerable(self):
        """Ruling 33: a fallback that answers `0x` to everything: 21 and 22 step aside, 23 reads the logs."""
        c = p23_ctx([raw_log(20, H1)])
        c["chain"].fallback = EMPTY
        self.assertIsNone(PATTERNS[21](c))
        self.assertIsNone(PATTERNS[22](c))
        em = PATTERNS[23](c)
        self.assertEqual(by(em)[(P + H1, P + T, "pause")]["power_basis"], "simulated")

    def test_role_admins_followed(self):
        """Ruling 33: MINTER_ROLE's admin is a made-up role held by K; K gets grant-roles; unread admin -> doubt."""
        a = role_answers("enumerable")
        a[(T, None, data("getRoleAdmin(bytes32)", MINTER))] = CUSTOM
        a[(T, None, data("getRoleMemberCount(bytes32)", CUSTOM))] = ret(1)
        a[(T, None, data("getRoleMember(bytes32,uint256)", CUSTOM, 0))] = ret(K)
        a[(T, None, data("hasRole(bytes32,address)", CUSTOM, K))] = TRUE
        a[(T, None, data("getRoleAdmin(bytes32)", CUSTOM))] = CUSTOM
        c = ctx_for(FakeChain(a))
        em = PATTERNS[21](c)
        check(self, em)
        e = by(em)[(P + K, P + T, "grant-roles")]
        self.assertEqual(e["status"], "asserted")                       # an unlisted role: asserted ...
        self.assertIn({"power": "grant-roles", "code": "power-not-established"}, em["gated_powers"][P + T])  # ... and doubt
        self.assertTrue(any("getRoleAdmin(bytes32)" in r["argv"] for r in em["evidence"]))
        # an admin role whose members cannot be read, and an admin that cannot be read at all
        for change in ({(T, None, data("getRoleMemberCount(bytes32)", CUSTOM)): None},
                       {(T, None, data("getRoleAdmin(bytes32)", MINTER)): None}):
            b = dict(a, **{})
            b.update(change)
            em = PATTERNS[21](ctx_for(FakeChain(b)))
            self.assertIn({"power": "grant-roles", "code": "power-not-established"}, em["gated_powers"][P + T])

    def test_pending_default_admin(self):
        a = role_answers("enumerable")
        a[(T, None, data("pendingDefaultAdmin()"))] = ret(K, 12345)    # (address, uint48): the first word
        c = ctx_for(FakeChain(a))
        em = PATTERNS[21](c)
        self.assertEqual(by(em)[(P + K, P + T, "grant-roles")]["delay_seconds"], 0)
        self.assertEqual(em["annotations"][P + T]["pending_admin"], P + K)
        merged(c["graph"], em)

    def test_unlisted_role_holder_asserted_and_gated(self):
        """Ruling 28: a holder of a role in T's `roles` that probes.json lacks: asserted edge plus doubt."""
        a = role_answers("enumerable")
        a[(T, None, data("getRoleMemberCount(bytes32)", UNLISTED))] = ret(1)
        a[(T, None, data("getRoleMember(bytes32,uint256)", UNLISTED, 0))] = ret(K)
        a[(T, None, data("hasRole(bytes32,address)", UNLISTED, K))] = TRUE
        a[(T, None, data("getRoleAdmin(bytes32)", UNLISTED))] = ROLE0
        g = base_graph()
        g["nodes"][0]["roles"] = [{"role": UNLISTED, "power": "upgrade", "power_basis": "default", "evidence": []}]
        c = ctx_for(FakeChain(a), g)
        em = PATTERNS[21](c)
        e = by(em)[(P + K, P + T, "upgrade")]
        self.assertEqual((e["status"], e["power_basis"]), ("asserted", "default"))
        self.assertIn({"power": "upgrade", "code": "power-not-established"}, em["gated_powers"][P + T])
        self.assertIn("Q-10", em["requests"])
        self.assertEqual(res(merged(g, em), "upgrade")["status"], "not-resolved")

    def test_simulate_keeps_only_holders(self):
        """A sender with an edge already in the graph that passes mint gets no edge in this emission."""
        g = base_graph()
        g["edges"] = [{"id": graph.edge_id(P + OWNER, P + T, "acts-as"), "from": P + OWNER, "to": P + T,
                       "power": "acts-as", "via": ["owner()"], "delay_seconds": 0, "delay_is_floor": False,
                       "condition": None, "bound": None, "power_basis": "default", "status": "established",
                       "evidence": [{"kind": "getter", "at": P + T, "signature": "owner()", "value": OWNER}]}]
        a = role_answers("enumerable")
        a[(T, OWNER, data("mint(address,uint256)", DEAD, 1))] = EMPTY
        em = PATTERNS[21](ctx_for(FakeChain(a), g))
        check(self, em)
        self.assertFalse([e for e in em["edges"] if e["from"] == P + OWNER])

    # ------------------------------------------------------------------ pattern 23
    def test_p23_complete_coverage(self):
        c = p23_ctx([raw_log(20, H1), raw_log(30, H2)])                     # H2 was revoked: hasRole says false
        em = PATTERNS[23](c)
        check(self, em)
        edges = by(em)
        self.assertEqual(sorted(edges), [(P + H1, P + T, "pause")])
        e = edges[(P + H1, P + T, "pause")]
        self.assertEqual(e["power_basis"], "simulated")
        self.assertIn("role-check", {x["kind"] for x in e["evidence"]})
        self.assertEqual(em["gated_powers"], {})
        g = merged(c["graph"], em)
        self.assertEqual(status_of({"nodes": g["nodes"]}, T), ("resolved", []))
        r = res(g, "pause")
        self.assertEqual((r["status"], r["display"]), ("count", "1 key"))

    def test_p23_gapped_coverage(self):
        c = p23_ctx([raw_log(20, H1)], backend="rpc")      # no creation record on rpc: never complete (R-LOG-2)
        em = PATTERNS[23](c)
        check(self, em)
        self.assertEqual(by(em)[(P + H1, P + T, "pause")]["power_basis"], "simulated")   # confirmed: stays certain
        self.assertEqual(em["gated_powers"], {P + T: [{"power": "pause", "code": "members-not-enumerable"}]})
        g = merged(c["graph"], em)
        self.assertEqual(status_of({"nodes": g["nodes"]}, T), ("resolved", []))          # no node reason
        r = res(g, "pause")
        self.assertEqual((r["status"], r["reasons"]), ("at-most", ["members-not-enumerable"]))
        self.assertEqual(r["display"], "at most 1 key; not resolved: members-not-enumerable")

    def test_p23_upgrades_make_it_incomplete(self):
        """R-LOG-4, rulings 17, 22, 25: an upgrade after deployment, a beacon upgrade, two logs at deployment."""
        for logs in ([upgrade_log(50)], [upgrade_log(500, pack_g.BEACON_UPGRADED)], [upgrade_log(10), upgrade_log(10)]):
            with self.subTest(n=len(logs)):
                c = p23_ctx([raw_log(20, H1)] + logs)
                em = PATTERNS[23](c)
                self.assertEqual(em["gated_powers"], {P + T: [{"power": "pause", "code": "members-not-enumerable"}]})
                self.assertEqual(res(merged(c["graph"], em), "pause")["status"], "at-most")
        em = PATTERNS[23](p23_ctx([raw_log(20, H1), upgrade_log(10)]))       # the proxy's first implementation
        self.assertEqual(em["gated_powers"], {})

    def test_p23_no_logs_tries_candidates(self):
        c = p23_ctx([])
        c["logs"] = None
        em = PATTERNS[23](c)
        self.assertEqual(by(em)[(P + H1, P + T, "pause")]["power_basis"], "simulated")
        self.assertEqual(em["gated_powers"], {P + T: [{"power": "pause", "code": "members-not-enumerable"}]})
        # nobody found, the role known from the sweep: never "no route found"
        g = base_graph()
        g["nodes"][0]["roles"] = [{"role": PAUSER, "power": "pause", "power_basis": "default", "evidence": []}]
        c = p23_ctx([], holders=(), graph_=g)
        c["logs"] = None
        em = PATTERNS[23](c)
        self.assertEqual(em["edges"], [])
        self.assertEqual(em["gated_powers"], {P + T: [{"power": "pause", "code": "members-not-enumerable"}]})
        self.assertNotEqual(res(merged(g, em), "pause")["status"], "none-found")

    def test_p23_candidate_without_grant_log(self):
        """Ruling 26: a member confirmed at the block with no grant log in the range: the logs miss grants."""
        c = p23_ctx([raw_log(20, H1)], holders=(H1, H2))
        em = PATTERNS[23](c)
        self.assertIn((P + H2, P + T, "pause"), by(em))
        self.assertEqual(em["gated_powers"], {P + T: [{"power": "pause", "code": "members-not-enumerable"}]})

    def test_p23_self_or_zero_nominee(self):
        for who in (T, ZERO):
            with self.subTest(who=who):
                c = p23_ctx([raw_log(20, H1), raw_log(25, who)],
                            extra={(T, None, data("hasRole(bytes32,address)", PAUSER, who)): TRUE})
                em = PATTERNS[23](c)
                check(self, em)
                self.assertEqual(em["gated_powers"], {P + T: [{"power": "pause", "code": "members-not-enumerable"}]})

    # ------------------------------------------------------------------ pattern 25
    def test_p25_guardian_forms(self):
        a = {(T, None, data("pauseGuardian()")): ret(G1), (T, None, data("blacklister()")): ret(BL),
             (T, G1, data("pause()")): EMPTY, (T, BL, data("blacklist(address)", DEAD)): EMPTY,
             (T, None, data("superchainConfig()")): ret(SC), (SC, None, data("guardian()")): ret(G2),
             (SC, G2, powertest._encode("pause(string)", [""])): EMPTY}
        c = ctx_for(FakeChain(a))
        em = PATTERNS[25](c)
        check(self, em)
        edges = by(em)
        self.assertEqual(edges[(P + G1, P + T, "pause")]["power_basis"], "simulated")
        self.assertEqual(edges[(P + BL, P + T, "freeze")]["power_basis"], "simulated")
        link = edges[(P + SC, P + T, "pause")]
        self.assertEqual((link["status"], link["power_basis"]), ("established", "standard"))
        self.assertEqual([x["registry_power"] for x in link["evidence"] if x["kind"] == "registry-link"], ["pause"])
        self.assertEqual(edges[(P + G2, P + SC, "acts-as")]["power_basis"], "default")      # guardian() probe
        self.assertEqual(edges[(P + G2, P + SC, "pause")]["power_basis"], "simulated")
        g = merged(c["graph"], em)
        self.assertEqual(res(g, "pause")["display"], "1 key")
        self.assertIn([P + G2], [w["keys"] for w in routes.ways(g, P + T, "pause", False) if not w["reasons"]])
        self.assertEqual(res(g, "freeze")["display"], "1 key")

    def test_p25_later_hop_bad_answer(self):
        """Ruling 31: guardian() on the registry reverts or is malformed: registry not resolved, link kept."""
        for gv in (None, "0x" + "ff" * 32, "0x"):
            with self.subTest(gv=gv):
                a = {(T, None, data("superchainConfig()")): ret(SC)}
                if gv is not None:
                    a[(SC, None, data("guardian()"))] = gv
                c = ctx_for(FakeChain(a))
                em = PATTERNS[25](c)
                self.assertIn((P + SC, P + T, "pause"), by(em))
                self.assertEqual(status_of(em, SC), ("not-resolved", [{"code": "unknown-interface"}]))
                self.assertEqual(res(merged(c["graph"], em), "pause")["status"], "not-resolved")
        chain = FakeChain({(T, None, data("superchainConfig()")): ret(SC)}, fail={data("guardian()")})
        with self.assertRaises(rpc.RpcError):                            # an endpoint fault is never caught
            PATTERNS[25](ctx_for(chain))

    def test_p25_malformed_getter_on_target(self):
        a = {(T, None, data("blacklister()")): "0x" + "ff" * 32, (T, None, data("pauseGuardian()")): ret(G1),
             (T, G1, data("pause()")): EMPTY}
        c = ctx_for(FakeChain(a))
        em = PATTERNS[25](c)
        self.assertEqual(status_of(em, T), ("not-resolved", [{"code": "unknown-interface"}]))
        self.assertNotEqual(res(merged(c["graph"], em), "freeze")["status"], "none-found")

    def test_p25_pauser_registry(self):
        a = {(T, None, data("pauserRegistry()")): ret(PREG), (PREG, None, data("isPauser(address)", PZ)): TRUE,
             (PREG, None, data("isPauser(address)", PREG)): TRUE,             # the registry naming itself
             (T, PZ, data("pause()")): EMPTY}
        chain = FakeChain(a, defaults={(PREG, sel("isPauser(address)")): ZERO_WORD})
        c = ctx_for(chain, candidates=[PZ])
        em = PATTERNS[25](c)
        check(self, em)
        edges = by(em)
        self.assertEqual(edges[(P + PREG, P + T, "pause")]["power_basis"], "standard")
        member = edges[(P + PZ, P + PREG, "pause")]
        self.assertEqual((member["power_basis"], member["evidence"][0]["kind"]), ("default", "role-check"))
        self.assertEqual(edges[(P + PZ, P + T, "pause")]["power_basis"], "simulated")
        self.assertEqual(em["gated_powers"], {P + PREG: [{"power": "pause", "code": "members-not-enumerable"}]})
        r = res(merged(c["graph"], em), "pause")
        self.assertEqual((r["status"], r["reasons"]), ("at-most", ["members-not-enumerable"]))
        # a registry whose own check answers badly is not resolved
        chain = FakeChain(a, defaults={(PREG, sel("isPauser(address)")): TWO})
        em = PATTERNS[25](ctx_for(chain, candidates=[PZ]))
        self.assertEqual(status_of(em, PREG)[0], "not-resolved")

    def test_self_reference_getters(self):
        """Ruling 12: pauser(), pauserRegistry() or masterMinter() equal to T: an emission with T not resolved."""
        for n, sig in ((25, "pauser()"), (25, "pauserRegistry()"), (26, "masterMinter()")):
            with self.subTest(sig=sig):
                c = ctx_for(FakeChain({(T, None, data(sig)): ret(T)}))
                em = PATTERNS[n](c)
                check(self, em)
                self.assertEqual(status_of(em, T), ("not-resolved", [{"code": "unknown-interface"}]))
                merged(c["graph"], em)

    # ------------------------------------------------------------------ pattern 26
    def test_p26_minter_by_simulation_only(self):
        a = {(T, None, data("masterMinter()")): ret(MM),
             (T, None, data("isMinter(address)", M1)): TRUE, (T, None, data("isMinter(address)", M2)): TRUE,
             (T, None, data("isMinter(address)", T)): TRUE, (T, None, data("isMinter(address)", ZERO)): TRUE,
             (T, None, data("minterAllowance(address)", M1)): ret(5000),
             (T, M1, data("mint(address,uint256)", DEAD, 1)): EMPTY}                  # M2's mint is not shown
        c = ctx_for(FakeChain(a), candidates=[M1, M2, T, ZERO])
        em = PATTERNS[26](c)
        check(self, em)
        edges = by(em)
        self.assertEqual(edges[(P + MM, P + T, "mint")]["power_basis"], "default")       # masterMinter() probe
        m1 = edges[(P + M1, P + T, "mint")]
        self.assertEqual((m1["power_basis"], m1["bound"]),
                         ("simulated", {"kind": "amount", "value": "5000", "unit": "token"}))
        self.assertEqual({x["kind"] for x in m1["evidence"]}, {"simulated-call"})
        self.assertNotIn((P + M2, P + T, "mint"), edges)                                   # never by isMinter alone
        self.assertFalse([r for r in em["evidence"] if r["argv"][3:5] in (["isMinter(address)", T],
                                                                           ["isMinter(address)", ZERO])])
        self.assertEqual(em["gated_powers"], {P + T: [{"power": "mint", "code": "members-not-enumerable"}]})
        g = merged(c["graph"], em)
        r = res(g, "mint")
        self.assertEqual((r["status"], r["keys"]), ("at-most", 1))
        self.assertEqual(r["bounds"], [{"edge": m1["id"], "bound": m1["bound"]}])

    def test_r11_large_allowance_still_validates(self):
        a = {(T, None, data("isMinter(address)", M1)): TRUE,
             (T, None, data("minterAllowance(address)", M1)): ret(2 ** 255),
             (T, M1, data("mint(address,uint256)", DEAD, 1)): EMPTY}
        c = ctx_for(FakeChain(a), candidates=[M1])
        em = PATTERNS[26](c)
        self.assertEqual(by(em)[(P + M1, P + T, "mint")]["bound"]["value"], str(2 ** 255))
        merged(c["graph"], em)

    # ------------------------------------------------------------------ pack rulings 12, 13, 16, 17
    def test_r12_self_reference_never_an_edge(self):
        a = {(T, None, data("owner()")): ret(T), (T, None, data("pendingOwner()")): ZERO_WORD}
        c = ctx_for(FakeChain(a))
        em = PATTERNS[9](c)
        check(self, em)
        self.assertEqual(status_of(em, T), ("not-resolved", [{"code": "unknown-interface"}]))
        self.assertNotEqual(res(merged(c["graph"], em), "acts-as")["status"], "none-found")
        a = role_answers("array")
        a[(T, None, data("getRoleMembers(bytes32)", MINTER))] = ret(0x20, 2, H1, T)
        a[(T, None, data("hasRole(bytes32,address)", MINTER, T))] = TRUE
        c = ctx_for(FakeChain(a))
        em = PATTERNS[22](c)
        check(self, em)
        self.assertEqual(em["gated_powers"], {P + T: [{"power": "mint", "code": "members-not-enumerable"}]})
        merged(c["graph"], em)

    def test_r13_first_word_and_zero_address(self):
        a = {(T, None, data("pauseGuardian()")): ret(G1, 7), (T, None, data("pauser()")): ZERO_WORD,
             (T, G1, data("pause()")): EMPTY}
        c = ctx_for(FakeChain(a))
        em = PATTERNS[25](c)
        self.assertEqual(sorted(by(em)), [(P + G1, P + T, "pause")])     # two words: the first; zero: none
        self.assertEqual(em["nodes"], [])
        merged(c["graph"], em)
        a = role_answers("array")
        a[(T, None, data("getRoleMembers(bytes32)", MINTER))] = ret(0x20, 2, H1, ZERO)
        em = PATTERNS[22](ctx_for(FakeChain(a)))
        self.assertEqual({e["from"] for e in em["edges"] if e["power"] == "mint"}, {P + H1})

    def test_r16_kind_from_reads_not_graph(self):
        a = role_answers("enumerable")
        a[(T, None, data("getMinDelay()"))] = ret(3600)                   # a timelock: pattern 17's
        self.assertIsNone(PATTERNS[21](ctx_for(FakeChain(a))))
        a = {(T, None, data("owner()")): ret(OWNER), (T, None, data("pendingOwner()")): ret(PENDING),
             (T, None, data("executionDelay()")): ret(60)}                # a delayed executor: pattern 8's
        self.assertIsNone(PATTERNS[9](ctx_for(FakeChain(a))))
        g = base_graph()
        g["nodes"][0] = node(T, "timelock", delay_seconds=60, delay_is_floor=False, proposers=[], executors=[],
                             admins=[], cancellers=[], open_execution=False, roles_complete=True,
                             flavour="delayed-executor")
        del a[(T, None, data("executionDelay()"))]
        em = PATTERNS[9](ctx_for(FakeChain(a), g))
        self.assertIn((P + OWNER, P + T, "acts-as"), by(em))

    def test_r17_log_fault_is_doubt(self):
        c = p23_ctx([raw_log(20, H1)], extra={(T, None, data("hasRole(bytes32,address)", PAUSER, H1)): TWO})
        em = PATTERNS[23](c)                                               # a role check neither 0 nor 1
        self.assertEqual(em["edges"], [])
        self.assertEqual(em["gated_powers"], {P + T: [{"power": "pause", "code": "members-not-enumerable"}]})
        self.assertEqual(res(merged(c["graph"], em), "pause")["status"], "not-resolved")

    # ------------------------------------------------------------------ pattern 35
    def test_p35_clone_fixed(self):
        for code in (CLONE(IMPL), "0x365f5f375f5f365f73" + IMPL[2:] + "5af43d5f5f3e5f3d91602a57fd5bf3"):
            c = ctx_for(FakeChain({}, code={T: code, IMPL: "0x6080604052"}))
            em = PATTERNS[35](c)
            check(self, em)
            self.assertEqual((em["nodes"], em["edges"], em["gated_powers"]), ([], [], {}))
            self.assertEqual(em["annotations"][P + T]["clone_of"], P + IMPL)
            self.assertEqual({r["argv"][1] for r in em["evidence"]}, {"code"})
            merged(c["graph"], em)
        self.assertIsNone(PATTERNS[35](ctx_for(FakeChain({}, code={T: "0xef0100" + "f4" * 20}))))   # pattern 36's
        self.assertIsNone(PATTERNS[35](ctx_for(FakeChain({}, code={T: "0x6080604052"}))))

    def test_p35_unhandled_forms_are_not_resolved(self):
        """Known limits: a clone of nothing, of itself, a clone chain or cycle, a target with no code, and short
        delegating code of a form not confirmed from source: T not resolved, never "no route found"."""
        cases = ({T: CLONE(ZERO)}, {T: CLONE(T)}, {T: CLONE(IMPL2), IMPL2: CLONE(T)}, {T: CLONE(IMPL)},
                 {T: "0x363d3d373d3d3d363d72" + "11" * 19 + "5af43d82803e903d91602a57fd5bf3"},
                 {T: "0x5f5f365f5f37365f73" + IMPL[2:] + "5af43d5f5f3e6029573d5ffd5b3d5ff3"},
                 {T: CLONE(IMPL) + "00"}, {T: CLONE(IMPL), IMPL: "0xef0100" + "11" * 20})
        for code in cases:
            with self.subTest(code=code[T][:30]):
                c = ctx_for(FakeChain({}, code=code))
                em = PATTERNS[35](c)
                self.assertEqual(status_of(em, T), ("not-resolved", [{"code": "unknown-interface"}]))
                self.assertEqual(res(merged(c["graph"], em), "acts-as")["status"], "not-resolved")

    # ------------------------------------------------------------------ retest holes
    def test_admin_role_with_its_own_power(self):
        """Ruling 33: MINTER_ROLE's admin is PAUSER_ROLE, held by K; nobody holds MINTER or the default admin role.
        K can grant itself MINTER: a grant-roles edge, never "no route found"."""
        for n in (21, 23):
            with self.subTest(pattern=n):
                if n == 21:
                    a = role_answers("enumerable", {PAUSER: [K]})
                    a[(T, None, data("getRoleAdmin(bytes32)", MINTER))] = PAUSER
                    c = ctx_for(FakeChain(a))
                else:
                    c = p23_ctx([raw_log(20, K)], holders=(K,),
                                extra={(T, None, data("getRoleAdmin(bytes32)", MINTER)): PAUSER})
                em = PATTERNS[n](c)
                check(self, em)
                self.assertIn((P + K, P + T, "grant-roles"), by(em))
                self.assertIn((P + K, P + T, "pause"), by(em))
                g = merged(c["graph"], em)
                for power in ("grant-roles", "mint"):
                    self.assertNotEqual(res(g, power)["status"], "none-found", power)

    def test_admin_role_with_its_own_power_unreadable(self):
        a = role_answers("enumerable", {PAUSER: [K]})
        a[(T, None, data("getRoleAdmin(bytes32)", MINTER))] = PAUSER
        a[(T, None, data("getRoleMemberCount(bytes32)", PAUSER))] = None
        em = PATTERNS[21](ctx_for(FakeChain(a)))
        self.assertIn({"power": "grant-roles", "code": "power-not-established"}, em["gated_powers"][P + T])
        self.assertIn({"power": "pause", "code": "members-not-enumerable"}, em["gated_powers"][P + T])

    def test_contrast_checks(self):
        """Ruling 26: a membership check true for the contrast sender proves nothing."""
        a = role_answers("enumerable")
        a[(T, None, data("hasRole(bytes32,address)", MINTER, DEAD))] = TRUE
        self.assertEqual(status_of(PATTERNS[21](ctx_for(FakeChain(a))), T)[0], "not-resolved")
        a = {(T, None, data("pauserRegistry()")): ret(PREG), (PREG, None, data("isPauser(address)", PZ)): TRUE,
             (PREG, None, data("isPauser(address)", DEAD)): TRUE}
        chain = FakeChain(a, defaults={(PREG, sel("isPauser(address)")): ZERO_WORD})
        em = PATTERNS[25](ctx_for(chain, candidates=[PZ]))
        self.assertEqual(status_of(em, PREG)[0], "not-resolved")
        self.assertNotIn((P + PZ, P + PREG, "pause"), by(em))
        a = {(T, None, data("isMinter(address)", M1)): TRUE, (T, None, data("isMinter(address)", DEAD)): TRUE,
             (T, M1, data("mint(address,uint256)", DEAD, 1)): EMPTY}
        em = PATTERNS[26](ctx_for(FakeChain(a), candidates=[M1]))
        self.assertEqual(status_of(em, T)[0], "not-resolved")

    def test_p23_unclear_candidate_check(self):
        c = p23_ctx([raw_log(20, H1)], extra={(T, None, data("hasRole(bytes32,address)", PAUSER, H2)): TWO})
        em = PATTERNS[23](c)
        self.assertEqual(em["gated_powers"], {P + T: [{"power": "pause", "code": "members-not-enumerable"}]})

    def test_admin_chain_past_the_role_cap(self):
        chain_roles = ["0x%064x" % (0xc0de00 + i) for i in range(pack_g.MAX_ROLES + 6)]
        a = role_answers("enumerable")
        a[(T, None, data("getRoleAdmin(bytes32)", MINTER))] = chain_roles[0]
        for i, r in enumerate(chain_roles):
            a[(T, None, data("getRoleMemberCount(bytes32)", r))] = ret(0)
            a[(T, None, data("getRoleAdmin(bytes32)", r))] = chain_roles[min(i + 1, len(chain_roles) - 1)]
        chain = FakeChain(a)
        em = PATTERNS[21](ctx_for(chain))
        admin_reads = [p for m, p in chain.reads if m == "eth_call"
                       and p[0]["data"].startswith(sel("getRoleAdmin(bytes32)"))]
        self.assertLessEqual(len(admin_reads), pack_g.MAX_ROLES)   # MAX_ROLES: one admin read per role, at most
        self.assertIn({"power": "grant-roles", "code": "power-not-established"}, em["gated_powers"][P + T])

    def test_p26_malformed_is_minter(self):
        a = {(T, None, data("isMinter(address)", M1)): "0x" + "ff" * 32}
        c = ctx_for(FakeChain(a), candidates=[M1])
        em = PATTERNS[26](c)
        self.assertEqual(status_of(em, T), ("not-resolved", [{"code": "unknown-interface"}]))
        merged(c["graph"], em)

    def test_upgrade_check_faults(self):
        """A log-source limit (ValueError) is a log fault: doubt. An endpoint fault (RpcError) is never caught."""
        class Faulty:
            def __init__(self, src, exc):
                self.src, self.exc = src, exc

            def __getattr__(self, name):
                return getattr(self.src, name)

            def get(self, address, topics, lo, hi):
                if topics and topics[0] in (pack_g.UPGRADED, pack_g.BEACON_UPGRADED):
                    raise self.exc
                return self.src.get(address, topics, lo, hi)
        for exc in (ValueError("range too wide"), rpc.RpcError("endpoint down")):
            with self.subTest(exc=type(exc).__name__):
                c = p23_ctx([raw_log(20, H1)])
                c["logs"] = Faulty(c["logs"], exc)
                if isinstance(exc, rpc.RpcError):
                    with self.assertRaises(rpc.RpcError):
                        PATTERNS[23](c)
                    continue
                em = PATTERNS[23](c)
                self.assertEqual(em["gated_powers"], {P + T: [{"power": "pause", "code": "members-not-enumerable"}]})


if __name__ == "__main__":
    unittest.main()
