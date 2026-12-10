# SPDX-License-Identifier: Apache-2.0
"""The discovery driver (exposure-scanner/discover.py; package S12a). Made-up addresses, tiny made-up pack files written
to a temp folder and a fake chain only; no network. The tests never depend on the real packs' behaviour, except the one
smoke test that the real pack files load."""
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import discover  # noqa: E402
import graph  # noqa: E402
import powertest  # noqa: E402
import routes  # noqa: E402
import sweep  # noqa: E402
from classify import sel  # noqa: E402
from rpc import RpcError  # noqa: E402

BLOCK, BLOCK_HASH = 1000, "0x" + "ab" * 32
P = "eip155:1:"
A, B, C, K, M1, M2, G, W, X, Y = ("0x" + c * 40 for c in "123456789a")
TRUE = "0x" + "0" * 63 + "1"


def solc_code(sigs):
    """A made-up solc-shaped runtime: a PUSH4/DUP2/EQ/PUSH2/JUMPI dispatcher and a CBOR trailer naming solc."""
    body = bytes.fromhex("608060405260043610600f575f80fd5b5f3560e01c")
    for s in sigs:
        body += b"\x80\x63" + bytes.fromhex(sel(s)[2:]) + b"\x14\x61\x00\x10\x57"
    body += bytes.fromhex("5f80fd")
    meta = b"\xa1\x64solc\x43\x00\x08\x14"
    return "0x" + (body + meta + len(meta).to_bytes(2, "big")).hex()


CONTRACT = solc_code(["name()"])
NAME = sel("name()")


class FakeChain:
    """code: {bare address: hex}, accounts are the rest ("0x"). Every eth_call reverts except a pack's trigger call
    (data `0x0000nnnn`) and name(), which answer true. `fail`: calldata or (address, calldata) pairs that raise RpcError, as
    rpc.Rpc does after every endpoint failed. `served` lists every read in order."""

    def __init__(self, code=None, nonces=None, fail=(), storage=None, script=None, block=BLOCK):
        self.code, self.nonces, self.fail = code or {}, nonces or {}, set(fail)
        self.storage, self.script, self.block = storage or {}, script or {}, block
        self.served = []

    def pin_block(self):
        return self.block, 0

    def batch(self, calls):
        return self.send([(m, list(p) + [hex(BLOCK)]) for m, p in calls])

    @staticmethod
    def keys(method, params):
        """`fail` and `script` keys of one read: calldata, (address, calldata), ("code"|"nonce"|"storage", address),
        ("storage", address, slot)."""
        if method == "eth_call":
            return [params[0]["data"], (params[0]["to"], params[0]["data"])]
        kind = {"eth_getCode": "code", "eth_getTransactionCount": "nonce", "eth_getStorageAt": "storage"}[method]
        return [(kind, params[0])] + ([("storage", params[0], params[1])] if kind == "storage" else [])

    def send(self, items):
        out = []
        for method, params in items:
            self.served.append((method, json.loads(json.dumps(params))))
            if method == "eth_chainId":
                out.append("0x1")
                continue
            if method == "eth_getBlockByNumber":
                out.append({"hash": BLOCK_HASH, "number": hex(BLOCK), "timestamp": "0x0"})
                continue
            assert params[-1] == hex(BLOCK), "every state read is pinned to the block"
            keys = self.keys(method, params)
            if any(k in self.fail for k in keys):
                raise RpcError("all endpoints failed")
            queued = next((self.script[k] for k in keys if self.script.get(k)), None)
            if queued:                                     # scripted answers, first one first
                r = queued.pop(0)
                if isinstance(r, Exception):
                    raise r
                out.append(r)
            elif method == "eth_call":
                out.append(TRUE if re.fullmatch(r"0x0000[0-9a-f]{4}", params[0]["data"]) or params[0]["data"] == NAME
                           else None)            # S03b ruling 14: name() answers, so CONTRACT's sweep is sure
            elif method == "eth_getCode":
                out.append(self.code.get(params[0], "0x"))
            elif method == "eth_getTransactionCount":
                out.append(self.nonces.get(params[0], "0x0"))
            else:
                out.append(self.storage.get((params[0], params[1]), "0x" + "0" * 64))
        return out

    def reads_of(self, method, address):
        return [p for m, p in self.served if m == method and
                (p[0].get("to") if isinstance(p[0], dict) else p[0]) == address]


SCRIPT_PACK = '''
import json, os, re
from rpc import RpcError
HERE = os.path.dirname(os.path.abspath(__file__))
CALLS = []

def _make(n):
    def pattern(ctx):
        with open(os.path.join(HERE, "emit_%d.json" % n)) as f:
            table = json.load(f)
        if ctx["address"] not in table:
            return None
        CALLS.append((n, ctx["node_id"]))
        r = ctx["chain"].send([("eth_call", [{"to": ctx["address"], "data": "0x%08x" % n}, hex(ctx["block"])])])[0]
        if r is not None and not (isinstance(r, str) and re.fullmatch(r"0x[0-9a-f]*", r)):
            raise RpcError("non-hex answer (pack ruling 23)")
        return None if r is None else table[ctx["address"]]
    return pattern

PATTERNS = {@N@: _make(@N@)}
'''


def em(nodes=(), edges=(), gated=None, ann=None, requests=()):
    return {"nodes": list(nodes), "edges": list(edges), "annotations": ann or {}, "gated_powers": gated or {},
            "evidence": [], "requests": list(requests)}


def getter_edge(frm, to, signature="owner()", power="acts-as"):
    f, t = P + frm, P + to
    return {"id": graph.edge_id(f, t, power), "from": f, "to": t, "power": power, "via": [signature],
            "delay_seconds": 0, "delay_is_floor": False, "condition": None, "bound": None, "power_basis": "default",
            "evidence": [{"kind": "getter", "at": t, "signature": signature, "value": f}], "status": "established"}


def node(addr, kind="contract", **fields):
    n = {"id": P + addr, "kind": kind, "status": "resolved", "reasons": [], "label": None}
    if kind == "contract":
        n["proxy"] = None
    n.update(fields)
    return n


def multisig(addr, members, threshold=1, **fields):
    # X-02/X-03 fix round, point 5: a read-basis list is never complete in scanner output (graph.validate scanner=True)
    base = dict(threshold=threshold, members=[P + m for m in members], members_complete=False, guard=None,
                guard_status="none", module_guard_status="none", rule_basis="read", flavour="safe")
    return node(addr, "multisig", **dict(base, **fields))


class Packs:
    """A temp pack folder: {pattern number: {bare address: emission}}."""

    def __init__(self, tables):
        self.dir = tempfile.mkdtemp(prefix="s12a-packs-")
        for n, table in tables.items():
            with open(os.path.join(self.dir, "pack_%d.py" % n), "w") as f:
                f.write(SCRIPT_PACK.replace("@N@", str(n)))
            with open(os.path.join(self.dir, "emit_%d.json" % n), "w") as f:
                json.dump(table, f)

    def __enter__(self):
        return self.dir

    def __exit__(self, *exc):
        shutil.rmtree(self.dir)


def run(chain, tables, rows, **kw):
    with Packs(tables) as d:
        return discover.discover_rows(chain, rows, block=BLOCK, block_hash=BLOCK_HASH, packs_dir=d, **kw)


def nodes_of(g):
    return {n["id"]: n for n in g["nodes"]}


class S12aTest(unittest.TestCase):
    def check_valid(self, out):
        graph.validate(out["global"])
        for rid, row in out["rows"].items():
            graph.validate(row["graph"])
            graph.validate_annotations(row["annotations"], row["graph"])
            for rec in row["evidence"]:
                self.assertIsInstance(rec["argv"], list, rid)

    # ------------------------------------------------------------- AT-T13, R-DISC-4
    def test_one_global_graph(self):
        chain = FakeChain(code={A: CONTRACT, B: CONTRACT, C: CONTRACT}, nonces={K: "0x5"})
        owners = {A: em(edges=[getter_edge(C, A)]), B: em(edges=[getter_edge(C, B)]),
                  C: em(edges=[getter_edge(K, C)])}
        out = run(chain, {1: owners}, [{"row_id": "r1", "target": P + A}, {"row_id": "r2", "target": P + B}])
        self.check_valid(out)
        g1, g2 = out["rows"]["r1"]["graph"], out["rows"]["r2"]["graph"]
        self.assertEqual(nodes_of(g1)[P + C], nodes_of(g2)[P + C])
        self.assertEqual(nodes_of(g1)[P + C], nodes_of(out["global"])[P + C])
        self.assertEqual(out["rows"]["r1"]["annotations"][P + K], out["rows"]["r2"]["annotations"][P + K])
        self.assertEqual(len(chain.reads_of("eth_getCode", C)), 1, "the shared node is read once")
        self.assertEqual(len([p for p in chain.reads_of("eth_call", C) if p[0]["data"] == "0x00000001"]), 1)
        self.assertNotIn(P + B, nodes_of(g1))          # each row is the part reachable upward from its target
        self.assertEqual(nodes_of(g1)[P + K]["class"], "visible")

    def test_cycle_terminates(self):
        chain = FakeChain(code={A: CONTRACT, B: CONTRACT})
        out = run(chain, {1: {A: em(edges=[getter_edge(B, A)]), B: em(edges=[getter_edge(A, B)])}},
                  [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertEqual(len(out["rows"]["r1"]["graph"]["edges"]), 2)

    # ------------------------------------------------------------- R-DISC-5
    def test_field_probes_make_no_edge(self):
        chain = FakeChain(code={W: CONTRACT})
        wrong = getter_edge(M1, W, "getOwners()")              # a field probe written as an edge
        out = run(chain, {10: {W: em(nodes=[multisig(W, [M1, M2])], edges=[wrong])}},
                  [{"row_id": "r1", "target": P + W}])
        self.check_valid(out)
        g = out["global"]
        self.assertEqual([e for e in g["edges"] if e["to"] == P + W], [])
        self.assertEqual(nodes_of(g)[P + W]["members"], [P + M1, P + M2])
        self.assertTrue(any("field probe" in line for line in out["log"]))

    # ------------------------------------------------------------- packs
    def test_packs_loaded_without_edit(self):
        chain = FakeChain(code={A: CONTRACT})
        out = run(chain, {99: {A: em(gated={P + A: [{"power": "mint", "code": "power-not-established"}]})}},
                  [{"row_id": "r1", "target": P + A}])
        self.assertIn({"power": "mint", "code": "power-not-established"},
                      nodes_of(out["global"])[P + A]["gated_powers"])
        with Packs({99: {}}) as d:
            self.assertEqual(sorted(discover.load_packs(d)), [99])

    def test_load_packs_refuses_duplicate(self):
        with Packs({5: {}}) as d:
            shutil.copy(os.path.join(d, "pack_5.py"), os.path.join(d, "pack_5b.py"))
            with self.assertRaisesRegex(ValueError, "pattern 5"):
                discover.load_packs(d)

    def test_real_packs_load(self):
        """Smoke: all nine real files load; pattern 25 has two functions (pack ruling 24); a made-up duplicate of
        any other number is refused."""
        d = os.path.join(ROOT, "exposure-scanner", "patterns")
        files = sorted(f for f in os.listdir(d) if f.endswith(".py") and not f.startswith("_"))
        self.assertEqual(len(files), 9, files)
        packs = discover.load_packs(d)
        self.assertEqual(len(packs[25]), 2)
        self.assertEqual(discover.SHARED_PATTERNS, {25})
        self.assertTrue(all(len(fns) == 1 for n, fns in packs.items() if n != 25))
        tmp = tempfile.mkdtemp(prefix="s12a-real-")
        try:
            for f in files:
                shutil.copy(os.path.join(d, f), tmp)
            other = min(n for n in packs if n != 25)
            with open(os.path.join(tmp, "zz_copy.py"), "w") as f:
                f.write("PATTERNS = {%d: lambda ctx: None}\n" % other)
            with self.assertRaisesRegex(ValueError, "pattern %d " % other):
                discover.load_packs(tmp)
        finally:
            shutil.rmtree(tmp)

    def test_shared_pattern_runs_each(self):
        """Pack ruling 24: both functions of a shared number run and their emissions merge."""
        chain = FakeChain(code={A: CONTRACT, B: CONTRACT, C: CONTRACT})
        with Packs({25: {A: em(edges=[getter_edge(B, A)])}}) as d:
            src = open(os.path.join(d, "pack_25.py")).read().replace("emit_%d.json\" % n", "emit_x.json\"")
            with open(os.path.join(d, "pack_25b.py"), "w") as f:
                f.write(src)
            with open(os.path.join(d, "emit_x.json"), "w") as f:
                json.dump({A: em(edges=[getter_edge(C, A)])}, f)
            self.assertEqual(len(discover.load_packs(d)[25]), 2)
            out = discover.discover_rows(chain, [{"row_id": "r1", "target": P + A}], block=BLOCK,
                                         block_hash=BLOCK_HASH, packs_dir=d)
        froms = {e["from"] for e in out["global"]["edges"] if e["to"] == P + A}
        self.assertEqual(froms, {P + B, P + C})

    # ------------------------------------------------------------- R-DISC-2
    def test_depth_limit(self):
        chainn = ["0x%040x" % (0x10100 + i) for i in range(11)]     # above the keyless range (R2-FLOOR F3)
        chain = FakeChain(code={a: CONTRACT for a in chainn})
        owners = {chainn[i]: em(edges=[getter_edge(chainn[i + 1], chainn[i])]) for i in range(10)}
        out = run(chain, {1: owners}, [{"row_id": "r1", "target": P + chainn[0]}])
        self.check_valid(out)
        ns = nodes_of(out["global"])
        self.assertEqual(ns[P + chainn[7]]["reasons"], [])
        self.assertEqual(ns[P + chainn[8]]["status"], "not-resolved")
        self.assertEqual([r["code"] for r in ns[P + chainn[8]]["reasons"]], ["depth-limit"])
        self.assertNotIn(P + chainn[9], ns)
        self.assertEqual(chain.reads_of("eth_call", chainn[8]), [], "a node at the depth limit is not read")

    # ------------------------------------------------------------- R-DISC-1 and pack ruling 9
    def test_read_failed_after_all_endpoints(self):
        chain = FakeChain(code={A: CONTRACT, B: CONTRACT}, fail={(A, "0x00000001")})
        out = run(chain, {1: {A: em(edges=[getter_edge(K, A)])}, 2: {A: em(edges=[getter_edge(B, A)])}},
                  [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        a = nodes_of(out["global"])[P + A]
        self.assertEqual(a["status"], "not-resolved")
        self.assertIn({"code": "read-failed"}, a["reasons"])
        self.assertIn(graph.edge_id(P + B, P + A, "acts-as"), {e["id"] for e in out["global"]["edges"]})
        self.assertNotIn(P + K, nodes_of(out["global"]))          # the failed pattern's emission is not used

    def test_code_read_failed(self):
        chain = FakeChain(code={A: CONTRACT}, fail={("code", B)})
        out = run(chain, {1: {A: em(edges=[getter_edge(B, A)])}}, [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        b = nodes_of(out["global"])[P + B]
        self.assertEqual((b["kind"], b["reasons"]), ("contract", [{"code": "read-failed"}]))

    # ------------------------------------------------------------- R-DISC-3
    def test_candidates_need_evidence(self):
        chain = FakeChain(code={A: CONTRACT})
        out = run(chain, {1: {}}, [{"row_id": "r1", "target": P + A, "candidates": [P + X]}])
        self.check_valid(out)
        self.assertNotIn(P + X, nodes_of(out["global"]))
        self.assertEqual(out["global"]["edges"], [])

    # ------------------------------------------------------------- R-DISC-12
    def test_every_read_has_argv(self):
        chain = FakeChain(code={A: CONTRACT, C: CONTRACT}, nonces={K: "0x2"})
        out = run(chain, {1: {A: em(edges=[getter_edge(C, A)]), C: em(edges=[getter_edge(K, C)])}},
                  [{"row_id": "r1", "target": P + A}])
        recs = out["rows"]["r1"]["evidence"]
        self.assertTrue(chain.served)
        for method, params in chain.served:
            sub = {"eth_call": "call", "eth_getCode": "code", "eth_getStorageAt": "storage",
                   "eth_getTransactionCount": "nonce", "eth_chainId": "chain-id", "eth_getBlockByNumber": "block"}[method]
            addr = params[0]["to"] if method == "eth_call" else \
                None if method in ("eth_chainId", "eth_getBlockByNumber") else params[0]
            found = []
            for r in recs:
                argv = r["argv"]
                if argv[:2] != ["cast", sub] or (addr and addr not in argv) or argv[-2:] != ["-r", "$RPC_1"]:
                    continue
                if method == "eth_call":
                    sig = argv[3]
                    args = argv[4:argv.index("--from")] if "--from" in argv else argv[4:argv.index("-b")]
                    data = sig if sig.startswith("0x") else powertest._encode(sig, args)
                    frm = argv[argv.index("--from") + 1] if "--from" in argv else None
                    if data != params[0]["data"] or frm != params[0].get("from"):
                        continue
                if method in ("eth_call", "eth_getCode", "eth_getStorageAt", "eth_getTransactionCount"):
                    flag = "-B" if sub in ("code", "nonce") else "-b"       # cmd-1's block flag per subcommand
                    if flag not in argv or argv[argv.index(flag) + 1] != str(BLOCK):
                        continue
                found.append(r)
            self.assertTrue(found, (method, params))

    # ------------------------------------------------------------- pack ruling 2 and 20c
    def test_stubs_and_gated_powers_on_other_nodes(self):
        chain = FakeChain(code={A: CONTRACT, B: CONTRACT, G: CONTRACT})
        gate1 = {P + G: [{"power": "pause", "code": "power-not-established"}]}
        gate2 = {P + G: [{"power": "mint", "code": "members-not-enumerable"}],
                 P + A: [{"power": "upgrade", "code": "power-not-established"}]}
        out = run(chain, {1: {A: em(edges=[getter_edge(G, A), getter_edge(B, A)], gated=gate1)},
                          2: {A: em(gated=gate2)}, 3: {B: em(nodes=[multisig(B, [M1])])}},
                  [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        ns = nodes_of(out["global"])
        self.assertEqual(ns[P + G]["gated_powers"], [{"power": "mint", "code": "members-not-enumerable"},
                                                     {"power": "pause", "code": "power-not-established"}])
        self.assertEqual(ns[P + A]["gated_powers"], [{"power": "upgrade", "code": "power-not-established"}])
        self.assertEqual(ns[P + B]["kind"], "multisig")        # an emitted node replaced the stub
        self.assertEqual(ns[P + M1]["kind"], "account")
        self.assertTrue(chain.reads_of("eth_getCode", G), "a stub is resolved: its code was read")

    # ------------------------------------------------------------- ruling 20a
    def test_list_field_ids_get_stubs(self):
        chain = FakeChain(code={A: CONTRACT, Y: CONTRACT})
        tl = node(A, "timelock", delay_seconds=60, delay_is_floor=False, proposers=[P + Y], executors=[P + K],
                  admins=[], cancellers=[], open_execution=False, roles_complete=True, flavour="oz")
        out = run(chain, {17: {A: em(nodes=[tl])}}, [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        ns = nodes_of(out["rows"]["r1"]["graph"])
        self.assertEqual(ns[P + Y]["kind"], "contract")
        self.assertEqual(ns[P + K]["kind"], "account")
        self.assertTrue(chain.reads_of("eth_getCode", Y))

    # ------------------------------------------------------------- ruling 20b
    def test_same_kind_merged(self):
        chain = FakeChain(code={W: CONTRACT})
        one = multisig(W, [M1], threshold=1)
        two = multisig(W, [M2], threshold=1, status="not-resolved", reasons=[{"code": "rule-not-established"}])
        out = run(chain, {10: {W: em(nodes=[one])}, 11: {W: em(nodes=[two])}}, [{"row_id": "r1", "target": P + W}])
        self.check_valid(out)
        w = nodes_of(out["global"])[P + W]
        self.assertNotIn("members", w)               # R2-FLOOR F1: [M1] against [M2] is a clash, never a union
        self.assertEqual((w["status"], w["reasons"]), ("not-resolved", [{"code": "rule-not-established"}]))
        out = run(FakeChain(code={W: CONTRACT}),
                  {10: {W: em(nodes=[one])}, 11: {W: em(nodes=[multisig(W, [M1], threshold=2, members_complete=False)])}},
                  [{"row_id": "r1", "target": P + W}])
        self.check_valid(out)
        w = nodes_of(out["global"])[P + W]
        self.assertEqual(w["reasons"], [{"code": "rule-not-established"}])     # F1: a rule field clash
        self.assertNotIn("threshold", w)
        self.assertIs(w["members_complete"], False)                            # F1 rule 2: by AND, no doubt
        self.assertTrue(any("threshold" in line for line in out["log"]))

    # ------------------------------------------------------------- pack rulings 4 and 18
    def test_kind_clashes(self):
        vote = node(G, "token-vote", token=P + X, quorum_votes=None, voting_period_seconds=None)
        ms = multisig(W, [M1])
        tl = node(W, "timelock", delay_seconds=0, delay_is_floor=False, proposers=[], executors=[], admins=[],
                  cancellers=[], open_execution=False, roles_complete=True, flavour="oz")
        for first, second in ((ms, tl), (tl, ms)):
            with self.subTest(first=first["kind"]):
                chain = FakeChain(code={A: CONTRACT, G: CONTRACT, W: CONTRACT})
                out = run(chain, {27: {A: em(nodes=[vote], edges=[getter_edge(G, A)])}, 28: {G: em(nodes=[node(G)])},
                                  10: {W: em(nodes=[first])}, 17: {W: em(nodes=[second])},
                                  29: {A: em(edges=[getter_edge(W, A)])}},
                          [{"row_id": "r1", "target": P + A}])
                self.check_valid(out)
                ns = nodes_of(out["global"])
                self.assertEqual(ns[P + G]["kind"], "contract")          # token-vote loses (rulings 4, 18)
                self.assertNotIn("token", ns[P + G])
                w = ns[P + W]
                self.assertEqual(w["kind"], first["kind"])               # one kind is needed: the first emitted
                self.assertEqual(w["status"], "not-resolved")
                self.assertIn({"code": "rule-not-established"}, w["reasons"])     # R2-FLOOR F1 rule 3
                self.assertFalse(set(routes._Ctx.reads(w)) & set(w))
                self.assertEqual(sum(("kind clash at " + P + W) in line for line in out["log"]), 1)
                self.assertEqual(sum(("kind clash at " + P + G) in line for line in out["log"]), 1)
                ids = {e["id"] for e in out["global"]["edges"]}
                self.assertIn(graph.edge_id(P + G, P + A, "acts-as"), ids)
                self.assertIn(graph.edge_id(P + W, P + A, "acts-as"), ids)

    def test_edge_merge_delay_and_floor(self):
        """Disagreeing delays: the shorter wins, as a floor (R2-FLOOR F4 i); condition null wins."""
        for short_floor in (True, False):
            with self.subTest(short_floor=short_floor):
                long_e = dict(getter_edge(B, A), delay_seconds=100, delay_is_floor=not short_floor,
                              condition={"kind": "other", "seconds": None})
                short_e = dict(getter_edge(B, A), delay_seconds=50, delay_is_floor=short_floor)
                out = run(FakeChain(code={A: CONTRACT, B: CONTRACT}),
                          {1: {A: em(edges=[long_e])}, 2: {A: em(edges=[short_e])}}, [{"row_id": "r1", "target": P + A}])
                self.check_valid(out)
                e = out["global"]["edges"][0]
                self.assertEqual((e["delay_seconds"], e["delay_is_floor"], e["condition"]), (50, True, None))

    # ------------------------------------------------------------- pack ruling 22
    def test_self_edge_dropped_and_doubt(self):
        import routes
        chain = FakeChain(code={A: CONTRACT})
        out = run(chain, {1: {A: em(edges=[getter_edge(A, A, power="upgrade", signature="owner()")])}},
                  [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertEqual(out["global"]["edges"], [])
        a = nodes_of(out["global"])[P + A]
        self.assertEqual(a["status"], "not-resolved")
        self.assertIn({"code": "unknown-interface"}, a["reasons"])
        self.assertTrue(any("self edge" in line for line in out["log"]))
        self.assertNotEqual(routes.result(out["global"], P + A, "upgrade", False)["status"], "none-found")

    # ------------------------------------------------------------- S03b rulings 6 to 8
    def test_no_edges_absence_not_proven(self):
        import routes
        chain = FakeChain(code={A: CONTRACT})
        # the sweep's own answer is not relied on here (sweep.py is being changed, S03b rulings 6 to 11)
        with mock.patch.object(sweep, "is_absent", return_value=False) as spy:
            out = run(chain, {1: {}}, [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertTrue(spy.called)
        reads, sw = spy.call_args[0]
        self.assertEqual(reads["controllers"], [])
        self.assertEqual(set(reads["slots"]), set(sweep.absence_reads_template(discover.graph.load_spec())["slots"]))
        self.assertIn("code_hash", sw)
        a = nodes_of(out["global"])[P + A]
        self.assertEqual((a["status"], a["reasons"]), ("not-resolved", [{"code": "unknown-interface"}]))
        self.assertNotEqual(routes.result(out["global"], P + A, "upgrade", False)["status"], "none-found")
        with mock.patch.object(sweep, "is_absent", return_value=True):       # the sweep's answer is taken
            out = run(FakeChain(code={A: CONTRACT}), {1: {}}, [{"row_id": "r1", "target": P + A}])
        self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [])
        self.assertEqual(routes.result(out["global"], P + A, "upgrade", False)["status"], "none-found")

    # ------------------------------------------------------------- S03b ruling 3
    def test_order_patterns_powertest_sweep(self):
        chain = FakeChain(code={A: CONTRACT})
        seen = []
        real_tp, real_sw = powertest.test_powers, sweep.sweep

        def tp(*a, **k):
            seen.append("test_powers")
            res = real_tp(*a, **k)
            seen.append(res)
            return res

        def sw(chain_, g, at, spec, block, implementations, power_outcomes):
            seen.append(("sweep", implementations, power_outcomes))
            return real_sw(chain_, g, at, spec, block, implementations, power_outcomes)

        def send(items, _orig=chain.send):
            if any(m == "eth_call" and p[0]["data"] == "0x00000001" for m, p in items):
                seen.append("pattern")
            return _orig(items)

        chain.send = send
        with mock.patch.object(powertest, "test_powers", tp), mock.patch.object(sweep, "sweep", sw):
            run(chain, {1: {A: em()}}, [{"row_id": "r1", "target": P + A}])
        self.assertEqual(seen[0], "pattern")
        self.assertEqual(seen[1], "test_powers")
        self.assertEqual(seen[3][0], "sweep")
        self.assertIs(seen[3][2], seen[2])                     # the sweep reads the power test's outcomes
        self.assertEqual(seen[3][1], [P + A])                  # a plain contract: its own code is the set

    # ------------------------------------------------------------- review round 3, item 1: absence after edge drops
    def test_absence_counts_only_counted_edges(self):
        """A field-probe-only, an asserted-only or a conditional-only edge does not stop `is_absent` being asked, and
        the node never ends resolved with no reason."""
        import routes
        cond = dict(getter_edge(K, A), condition={"kind": "other", "seconds": None})
        for name, e in (("field probe", getter_edge(K, A, "getOwners()")),
                        ("asserted", dict(getter_edge(K, A, "myBoss()"), status="asserted")),
                        ("conditional", cond)):
            with self.subTest(name), mock.patch.object(sweep, "is_absent", return_value=False) as spy:
                out = run(FakeChain(code={A: CONTRACT}), {1: {A: em(edges=[e])}}, [{"row_id": "r1", "target": P + A}])
                self.check_valid(out)
                self.assertTrue(spy.called)
                a = nodes_of(out["global"])[P + A]
                self.assertIn({"code": "unknown-interface"}, a["reasons"])
                self.assertEqual(a["status"], "not-resolved")
                for p in ("upgrade", "acts-as", "mint"):
                    self.assertNotEqual(routes.result(out["global"], P + A, p, False)["status"], "none-found")
        with mock.patch.object(sweep, "is_absent", return_value=False) as spy:    # a counted edge: not asked
            out = run(FakeChain(code={A: CONTRACT}), {1: {A: em(edges=[getter_edge(K, A)])}},
                      [{"row_id": "r1", "target": P + A}])
        self.assertFalse(spy.called)
        self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [])

    # ------------------------------------------------------------- item 2, ruling 23: a code answer must be hex
    def test_non_hex_code_is_an_endpoint_fault(self):
        for bad in (None, "", "zz", "0x123"):
            with self.subTest(bad=bad):
                chain = FakeChain(code={A: CONTRACT, B: CONTRACT}, script={("code", B): [bad, bad]})
                out = run(chain, {1: {A: em(edges=[getter_edge(B, A)])}}, [{"row_id": "r1", "target": P + A}])
                self.check_valid(out)
                b = nodes_of(out["global"])[P + B]
                self.assertEqual((b["kind"], b["reasons"]), ("contract", [{"code": "read-failed"}]))
                self.assertEqual(len(chain.reads_of("eth_getCode", B)), 2, "retried once, as an RpcError is")
                self.assertTrue(any("read failed at " + P + B in line for line in out["log"]))
        chain = FakeChain(code={A: CONTRACT, B: CONTRACT}, script={("code", B): [None]})     # the retry answers
        out = run(chain, {1: {A: em(edges=[getter_edge(B, A)])}, 2: {B: em(edges=[getter_edge(K, B)])}},
                  [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertEqual(nodes_of(out["global"])[P + B]["reasons"], [])
        self.assertIn(P + K, nodes_of(out["global"]))

    def test_rpc_error_is_retried_once(self):
        """Item 6: a pack's RpcError is retried, then is read-failed on the node being read, never a crash."""
        chain = FakeChain(code={A: CONTRACT, B: CONTRACT}, script={(B, "0x00000001"): [RpcError("one endpoint")]})
        out = run(chain, {1: {A: em(edges=[getter_edge(B, A)]), B: em(edges=[getter_edge(K, B)])}},
                  [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertEqual(nodes_of(out["global"])[P + B]["reasons"], [])
        self.assertIn(graph.edge_id(P + K, P + B, "acts-as"), {e["id"] for e in out["global"]["edges"]})
        chain = FakeChain(code={A: CONTRACT, B: CONTRACT}, fail={(B, "0x00000001")})
        out = run(chain, {1: {A: em(edges=[getter_edge(B, A)]), B: em(edges=[getter_edge(K, B)])},
                          2: {B: em(edges=[getter_edge(C, B)])}}, [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        ns = nodes_of(out["global"])
        self.assertIn({"code": "read-failed"}, ns[P + B]["reasons"])
        self.assertEqual(ns[P + A]["reasons"], [])
        self.assertIn(P + A, nodes_of(out["rows"]["r1"]["graph"]))

    def test_non_hex_call_answer_is_retried_at_the_chain(self):
        """A bad call answer is never cached: the retry reaches the chain; twice bad is read-failed, never a record."""
        key = (B, "0x00000001")
        tables = {1: {A: em(edges=[getter_edge(B, A)]), B: em(edges=[getter_edge(K, B)])}}
        chain = FakeChain(code={A: CONTRACT, B: CONTRACT}, script={key: ["0xZZ", TRUE]})
        out = run(chain, tables, [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertEqual(nodes_of(out["global"])[P + B]["reasons"], [])
        self.assertEqual(len([p for p in chain.reads_of("eth_call", B) if p[0]["data"] == key[1]]), 2)
        chain = FakeChain(code={A: CONTRACT, B: CONTRACT}, script={key: ["0xZZ", "0xZZ"]})
        out = run(chain, tables, [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertIn({"code": "read-failed"}, nodes_of(out["global"])[P + B]["reasons"])
        self.assertEqual(len([p for p in chain.reads_of("eth_call", B) if p[0]["data"] == key[1]]), 2)
        self.assertFalse([r for r in out["rows"]["r1"]["evidence"] if "0xZZ" in json.dumps(r)])

    def test_sweep_failure_keeps_power_test_edges(self):
        real_tp = powertest.test_powers

        def tp(*a, **k):
            res = real_tp(*a, **k)
            return dict(res, edges=res["edges"] + [getter_edge(K, A)])

        def sw(*a, **k):
            raise RpcError("all endpoints failed")

        with mock.patch.object(powertest, "test_powers", tp), mock.patch.object(sweep, "sweep", sw):
            out = run(FakeChain(code={A: CONTRACT}), {1: {}}, [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [{"code": "read-failed"}])
        self.assertIn(graph.edge_id(P + K, P + A, "acts-as"), {e["id"] for e in out["global"]["edges"]})

    ADMIN_SLOT = "0x" + "b5" * 32
    ADMIN_PACK = '''
import graph
A, K, SLOT = "%s", "%s", "%s"

def edge(frm, to, power, item):
    return {"id": graph.edge_id(frm, to, power), "from": frm, "to": to, "power": power, "via": [], "delay_seconds": 0,
            "delay_is_floor": False, "condition": None, "bound": None, "power_basis": "default", "evidence": [item],
            "status": "established"}

def p(ctx):
    if ctx["address"] != A:
        return None
    r = ctx["chain"].send([("eth_getStorageAt", [A, SLOT, hex(ctx["block"])])])[0]
    t, k = ctx["node_id"], "eip155:1:" + K
    edges = [edge(k, t, "acts-as", {"kind": "getter", "at": t, "signature": "owner()", "value": k})]
    if r and len(r) == 66 and int(r, 16):          # the lenient reading the review found: None looks like no admin
        f = "eip155:1:0x" + r[-40:]
        edges.append(edge(f, t, "upgrade", {"kind": "slot", "at": t, "slot": "eip1967.proxy.admin", "value": f}))
    return {"nodes": [], "edges": edges, "annotations": {}, "gated_powers": {}, "evidence": [], "requests": []}

PATTERNS = {5: p}
'''

    def admin_run(self, script):
        chain = FakeChain(code={A: CONTRACT}, nonces={K: "0x1", B: "0x1"},
                          storage={(A, self.ADMIN_SLOT): "0x" + "0" * 24 + B[2:]}, script=script)
        d = tempfile.mkdtemp(prefix="s12a-admin-")
        try:
            with open(os.path.join(d, "admin.py"), "w") as f:
                f.write(self.ADMIN_PACK % (A, K, self.ADMIN_SLOT))
            out = discover.discover_rows(chain, [{"row_id": "r1", "target": P + A}], block=BLOCK,
                                         block_hash=BLOCK_HASH, packs_dir=d)
        finally:
            shutil.rmtree(d)
        self.check_valid(out)
        return out

    def test_bad_state_answers_raise_in_the_driver(self):
        """Ruling 23 once, in the driver: a null or non-hex storage, code or nonce answer is an RpcError, retried;
        a reader that would take None for "empty" never sees it (the review's admin-slot case, made-up names)."""
        import routes
        admin = graph.edge_id(P + B, P + A, "upgrade")
        for bad in (None, "zz"):
            with self.subTest("storage once", bad=bad):
                out = self.admin_run({("storage", A, self.ADMIN_SLOT): [bad]})
                self.assertIn(admin, {e["id"] for e in out["global"]["edges"]})
                self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [])
            with self.subTest("storage twice", bad=bad):
                out = self.admin_run({("storage", A, self.ADMIN_SLOT): [bad, bad]})
                a = nodes_of(out["global"])[P + A]
                self.assertEqual((a["status"], a["reasons"]), ("not-resolved", [{"code": "read-failed"}]))
                self.assertEqual(routes.result(out["global"], P + A, "upgrade", True)["status"], "not-resolved")
            with self.subTest("nonce once", bad=bad):
                out = self.admin_run({("nonce", A): [bad]})
                self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [])
                self.assertIn(admin, {e["id"] for e in out["global"]["edges"]})
            with self.subTest("nonce twice", bad=bad):
                out = self.admin_run({("nonce", A): [bad, bad]})
                self.assertIn({"code": "read-failed"}, nodes_of(out["global"])[P + A]["reasons"])
            with self.subTest("code once", bad=bad):
                out = self.admin_run({("code", A): [bad]})
                self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [])
                self.assertIn(admin, {e["id"] for e in out["global"]["edges"]})
            with self.subTest("code twice", bad=bad):
                out = self.admin_run({("code", A): [bad, bad]})
                self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [{"code": "read-failed"}])

    def test_storage_word_must_be_32_bytes(self):
        """A storage answer of another length is an endpoint fault (`0x`, 31 or 33 bytes), never an empty slot: the
        admin route the slot names is kept on a retry, or the node is read-failed; never dropped from a clean node."""
        import routes
        admin = graph.edge_id(P + B, P + A, "upgrade")
        for bad in ("0x", "0x" + "00" * 11 + B[2:], "0x" + "00" * 13 + B[2:]):
            with self.subTest("once", n=len(bad)):
                out = self.admin_run({("storage", A, self.ADMIN_SLOT): [bad]})
                self.assertIn(admin, {e["id"] for e in out["global"]["edges"]})
                self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [])
            with self.subTest("twice", n=len(bad)):
                out = self.admin_run({("storage", A, self.ADMIN_SLOT): [bad, bad]})
                a = nodes_of(out["global"])[P + A]
                self.assertEqual((a["status"], a["reasons"]), ("not-resolved", [{"code": "read-failed"}]))
                self.assertEqual(routes.result(out["global"], P + A, "upgrade", True)["status"], "not-resolved")

    @unittest.skipUnless(os.path.exists(os.path.join(ROOT, "index", "rerun.py")), "needs index/rerun.py")
    def test_records_conform_to_cmd1(self):
        """Every record passes index/rerun.py's own checks: an `exit` on every item, reverts recorded as cast prints
        them, `-B` on `cast code` and `cast nonce`."""
        import importlib.util
        spec = importlib.util.spec_from_file_location("pqs_index_rerun_s12a", os.path.join(ROOT, "index", "rerun.py"))
        rerun = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rerun)
        chain = FakeChain(code={A: CONTRACT, C: CONTRACT}, nonces={K: "0x2", C: "0x1"})
        out = run(chain, {1: {A: em(edges=[getter_edge(C, A)]), C: em(edges=[getter_edge(K, C)])}},
                  [{"row_id": "r1", "target": P + A}])
        recs = out["rows"]["r1"]["evidence"]
        subs = {r["argv"][1] for r in recs}
        self.assertTrue({"call", "code", "nonce", "storage"} <= subs, subs)
        self.assertTrue([r for r in recs if r["outcome"] == "revert"])
        for r in recs:
            self.assertIn("exit", r)
            if r["argv"][1] in ("code", "nonce"):
                self.assertNotIn("-b", r["argv"])
        self.assertEqual(rerun._precheck({"block": BLOCK, "evidence": recs}, "cast 1.8.7", set()), [])

    def test_batch_with_one_bad_answer(self):
        """The good answers of a batch are cached and recorded before the raise; the retry asks only for the bad one."""
        chain = FakeChain(code={A: CONTRACT}, nonces={A: "0x7"}, script={("storage", A, "0x1"): [None]})
        once = discover._Once(chain, BLOCK)
        items = [("eth_getTransactionCount", [A, hex(BLOCK)]), ("eth_getStorageAt", [A, "0x1", hex(BLOCK)])]
        with self.assertRaises(RpcError):
            once.send(items)
        self.assertEqual([m for m, _, _ in once.served], ["eth_getTransactionCount"])
        self.assertEqual(once.send(items), ["0x7", "0x" + "0" * 64])
        self.assertEqual(len(chain.reads_of("eth_getTransactionCount", A)), 1)
        self.assertEqual(len(chain.reads_of("eth_getStorageAt", A)), 2)
        self.assertEqual(once.send([("eth_call", [{"to": A, "data": "0x1234"}, hex(BLOCK)])]), [None])  # a revert

    def test_power_test_and_sweep_retried_and_disputed_kept(self):
        why = {"code": "disputed", "source": "https://x.test/s"}
        for name, target in (("power test", powertest), ("sweep", sweep)):
            attr = "test_powers" if target is powertest else "sweep"
            real, failed = getattr(target, attr), []

            def flaky(*a, _real=real, **k):
                if not failed:
                    failed.append(1)
                    raise RpcError("one endpoint")
                return _real(*a, **k)

            with self.subTest(name), mock.patch.object(target, attr, flaky):
                out = run(FakeChain(code={A: CONTRACT}), {1: {A: em(edges=[getter_edge(K, A)])}},
                          [{"row_id": "r1", "target": P + A}])
                self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [])
        real = powertest.test_powers
        with mock.patch.object(powertest, "test_powers", lambda *a, **k: dict(real(*a, **k), disputed=[why])):
            out = run(FakeChain(code={A: CONTRACT}), {1: {A: em(edges=[getter_edge(K, A)])}},
                      [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [why])

    def test_read_failed_on_each_driver_read(self):
        """Nonce, power test and sweep, absence reads, account reads: an RpcError after the retry is read-failed."""
        owned = {1: {A: em(edges=[getter_edge(K, A)])}}
        for name, fail in (("nonce", ("nonce", A)), ("power test", ("storage", A))):
            with self.subTest(name):
                out = run(FakeChain(code={A: CONTRACT}, fail={fail}), owned, [{"row_id": "r1", "target": P + A}])
                self.check_valid(out)
                self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [{"code": "read-failed"}])
        out = run(FakeChain(code={A: CONTRACT}, fail={("nonce", K)}), owned, [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertEqual(nodes_of(out["global"])[P + K]["reasons"], [{"code": "read-failed"}])
        self.assertTrue(any("account reads" in line for line in out["log"]))
        slot = "0x" + "ee" * 32
        real = sweep.absence_reads_template

        def template(spec):
            t = real(spec)
            t["slots"][slot] = None
            return t

        with mock.patch.object(sweep, "absence_reads_template", template):
            out = run(FakeChain(code={A: CONTRACT}, fail={("storage", A, slot)}), {1: {}},
                      [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [{"code": "read-failed"}])
        self.assertTrue(any("absence reads" in line for line in out["log"]))

    # ------------------------------------------------------------- item 3: bound
    def test_edge_merge_bound(self):
        five, six = {"kind": "amount", "unit": None, "value": "5"}, {"kind": "amount", "unit": None, "value": "6"}
        for b1, b2, want in ((five, None, None), (None, five, None), (five, six, None), (five, five, five)):
            with self.subTest(b1=b1, b2=b2):
                out = run(FakeChain(code={A: CONTRACT, B: CONTRACT}),
                          {1: {A: em(edges=[dict(getter_edge(B, A), bound=b1)])},
                           2: {A: em(edges=[dict(getter_edge(B, A), bound=b2)])}}, [{"row_id": "r1", "target": P + A}])
                self.check_valid(out)
                self.assertEqual(out["global"]["edges"][0]["bound"], want)
                self.assertEqual(any("bound" in line for line in out["log"]), b1 != b2)

    # ------------------------------------------------------------- item 4: overrides
    def test_override_applied_to_its_row_only(self):
        chain = FakeChain(code={A: CONTRACT, B: CONTRACT}, nonces={K: "0x1"})
        tables = {1: {A: em(edges=[getter_edge(B, A)]), B: em(edges=[getter_edge(K, B)])}}
        why = {"node": P + B, "code": "disputed", "source": "https://x.test/a"}
        out = run(chain, tables, [{"row_id": "r1", "target": P + A,
                                   "override": {"row_id": "r1", "add_reasons": [why], "add_edges": []}},
                                  {"row_id": "r2", "target": P + B}])
        self.assertEqual(nodes_of(out["rows"]["r1"]["graph"])[P + B]["reasons"],
                         [{"code": "disputed", "source": "https://x.test/a"}])
        self.assertEqual(nodes_of(out["rows"]["r2"]["graph"])[P + B]["reasons"], [])
        self.assertEqual(nodes_of(out["global"])[P + B]["reasons"], [])
        bad = run(FakeChain(code={A: CONTRACT, B: CONTRACT}), tables,      # ROW-INDEP R-3: that row fails
                  [{"row_id": "r1", "target": P + A, "override": {"row_id": "r2", "add_reasons": [why], "add_edges": []}}])
        self.assertIsInstance(bad["failed"]["r1"], ValueError)
        self.assertRegex(str(bad["failed"]["r1"]), "row_id")
        self.assertNotIn("r1", bad["rows"])

    # ------------------------------------------------------------- item 5, ruling 28
    def test_asserted_edge_gates_its_power(self):
        import routes
        asserted = dict(getter_edge(K, A, "myBoss()"), status="asserted")
        out = run(FakeChain(code={A: CONTRACT}), {1: {A: em(edges=[asserted])}}, [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        a = nodes_of(out["global"])[P + A]
        self.assertIn({"power": "acts-as", "code": "power-not-established"}, a["gated_powers"])
        self.assertEqual(routes.result(out["global"], P + A, "acts-as", False)["status"], "not-resolved")
        with mock.patch.object(sweep, "is_absent", return_value=True):     # even when absence is proven
            out = run(FakeChain(code={A: CONTRACT}), {1: {A: em(edges=[asserted])}}, [{"row_id": "r1", "target": P + A}])
        self.assertNotEqual(routes.result(out["global"], P + A, "acts-as", False)["status"], "none-found")
        # a power the node's own CS 4.3 rule counts is not gated (a wallet's acts-as)
        ms = multisig(W, [M1])
        out = run(FakeChain(code={W: CONTRACT}), {10: {W: em(nodes=[ms], edges=[dict(getter_edge(K, W, "myBoss()"))])}},
                  [{"row_id": "r1", "target": P + W}])
        self.check_valid(out)
        self.assertNotIn("acts-as", [g["power"] for g in nodes_of(out["global"])[P + W].get("gated_powers", [])])
        # a counted edge is not gated
        out = run(FakeChain(code={A: CONTRACT}), {1: {A: em(edges=[getter_edge(K, A)])}}, [{"row_id": "r1", "target": P + A}])
        self.assertEqual(nodes_of(out["global"])[P + A]["gated_powers"], [])

    # ------------------------------------------------------------- item 6, ruling 31 and ruling 18's carry
    def test_two_kind_merge_reasons_and_fields(self):
        spec = graph.load_spec()
        why = {"code": "disputed", "source": "https://x.test/a"}
        loser = node(W, reasons=[{"code": "unknown-interface"}, {"code": "rule-not-established"}, why],
                     status="not-resolved")
        log = []
        got = discover._merge_nodes(P + W, [loser, multisig(W, [M1])], spec, log)
        self.assertEqual((got["kind"], got["reasons"], got["status"]), ("multisig", [why], "not-resolved"))
        self.assertNotIn("proxy", got)                       # not a field the winner allows
        unsure = multisig(W, [M1], status="not-resolved", reasons=[{"code": "members-not-enumerable"}])
        got = discover._merge_nodes(P + W, [unsure, loser], spec, [])
        self.assertEqual({r["code"] for r in got["reasons"]},
                         {"members-not-enumerable", "unknown-interface", "rule-not-established", "disputed"})
        clean = node(W, reasons=[{"code": "unknown-interface"}], status="not-resolved")
        got = discover._merge_nodes(P + W, [multisig(W, [M1]), clean], spec, [])
        self.assertEqual((got["reasons"], got["status"]), ([], "resolved"))
        # contract beats token-vote: fields the contract allows are carried (roles), the others are not (token)
        role = [{"role": "0x" + "00" * 32, "members": [], "complete": True, "basis": "read"}]
        vote = node(W, "token-vote", token=P + X, quorum_votes=None, voting_period_seconds=None, roles=role,
                    reasons=[why], status="not-resolved")
        vote.pop("proxy", None)
        plain = node(W)
        got = discover._merge_nodes(P + W, [vote, plain], spec, [])
        self.assertEqual((got["kind"], got["roles"], got["reasons"]), ("contract", role, [why]))
        self.assertNotIn("token", got)

    # ------------------------------------------------------------- surviving mutants
    def test_load_packs_refuses_non_function(self):
        d = tempfile.mkdtemp(prefix="s12a-bad-")
        try:
            with open(os.path.join(d, "p.py"), "w") as f:
                f.write("PATTERNS = {7: 'not a function'}\n")
            with self.assertRaisesRegex(ValueError, "PATTERNS"):
                discover.load_packs(d)
        finally:
            shutil.rmtree(d)

    def test_self_edge_doubt_on_a_controlled_node(self):
        out = run(FakeChain(code={A: CONTRACT, B: CONTRACT}),
                  {1: {A: em(edges=[getter_edge(B, A)]), B: em(edges=[getter_edge(K, B), getter_edge(B, B, power="upgrade")])}},
                  [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        ns = nodes_of(out["global"])
        self.assertEqual(ns[P + B]["reasons"], [{"code": "unknown-interface"}])
        self.assertEqual(ns[P + A]["reasons"], [])

    def test_gated_powers_id_gets_a_stub(self):
        chain = FakeChain(code={A: CONTRACT, G: CONTRACT})
        out = run(chain, {1: {A: em(edges=[getter_edge(K, A)], gated={P + G: [{"power": "pause", "code": "power-not-established"}]})}},
                  [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertEqual(nodes_of(out["global"])[P + G]["gated_powers"], [{"power": "pause", "code": "power-not-established"}])
        self.assertTrue(chain.reads_of("eth_getCode", G))

    def test_senders_found_later_are_tested(self):
        """R-DISC-6: C is tested before X's pattern names K as C's controller; C's powers are tried from K too."""
        chain = FakeChain(code={A: CONTRACT, C: CONTRACT, X: CONTRACT})
        out = run(chain, {1: {A: em(edges=[getter_edge(C, A), getter_edge(X, A)]), X: em(edges=[getter_edge(K, C)])}},
                  [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertTrue([p for p in chain.reads_of("eth_call", C) if p[0].get("from") == K])

    @staticmethod
    def power_edges(extra):
        """The real power test, plus made-up edges `extra(at, senders)` -> [edge] (a stand-in for a passing call)."""
        real = powertest.test_powers

        def tp(chain, g, at, *a, **k):
            res = real(chain, g, at, *a, **k)
            return dict(res, edges=res["edges"] + extra(at, set(powertest.senders(g, at))))
        return mock.patch.object(powertest, "test_powers", tp)

    def test_rerun_adds_a_node_that_is_visited(self):
        """R-DISC-6: C's rerun (K found later) proves D; D's own pack runs and D's owner E and E's owner M1 follow."""
        D, E = "0x" + "d" * 40, "0x" + "e" * 40
        chain = FakeChain(code={A: CONTRACT, C: CONTRACT, X: CONTRACT, D: CONTRACT, E: CONTRACT})
        calls = []

        def extra(at, senders):
            calls.append(at)
            return [getter_edge(D, C)] if at == P + C and P + K in senders else []

        tables = {1: {A: em(edges=[getter_edge(C, A), getter_edge(X, A)]), X: em(edges=[getter_edge(K, C)]),
                      D: em(edges=[getter_edge(E, D)]), E: em(edges=[getter_edge(M1, E)])}}
        with self.power_edges(extra):
            out = run(chain, tables, [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertTrue([q for q in chain.reads_of("eth_call", D) if q[0]["data"] == "0x00000001"], "D's pack ran")
        ids = {e["id"] for e in out["rows"]["r1"]["graph"]["edges"]}
        for frm, to in ((D, C), (E, D), (M1, E)):
            self.assertIn(graph.edge_id(P + frm, P + to, "acts-as"), ids)
        self.assertEqual(nodes_of(out["global"])[P + D]["reasons"], [])
        self.assertLess(calls.count(P + C), 5, "the rerun stops once the senders stop changing")

    def test_rerun_cycle_ends(self):
        D = "0x" + "d" * 40
        chain = FakeChain(code={A: CONTRACT, D: CONTRACT})

        def extra(at, senders):
            return [getter_edge(D, A)] if at == P + A else [getter_edge(A, D)] if at == P + D else []

        with self.power_edges(extra):
            out = run(chain, {1: {}}, [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        ids = {e["id"] for e in out["global"]["edges"]}
        self.assertEqual(ids, {graph.edge_id(P + D, P + A, "acts-as"), graph.edge_id(P + A, P + D, "acts-as")})

    def test_power_test_sender_gets_a_stub(self):
        """A sender only the power test names gets a stub like any (rulings 2, 4): visited, with doubt when nothing
        is known about it, never a resolved node with no reason."""
        D = "0x" + "d" * 40

        def extra(at, senders):
            return [getter_edge(D, A), getter_edge(K, A)] if at == P + A else []

        chain = FakeChain(code={A: CONTRACT, D: CONTRACT})
        with self.power_edges(extra):
            out = run(chain, {1: {}}, [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        ns = nodes_of(out["global"])
        self.assertEqual((ns[P + D]["kind"], ns[P + D]["status"], ns[P + D]["reasons"]),
                         ("contract", "not-resolved", [{"code": "unknown-interface"}]))
        self.assertEqual(ns[P + K]["kind"], "account")
        self.assertTrue(chain.reads_of("eth_getCode", D))

    def test_sweep_unknown_interface_is_doubt(self):
        real = sweep.sweep
        with mock.patch.object(sweep, "sweep", lambda *a: dict(real(*a), unknown_interface=True)):
            out = run(FakeChain(code={A: CONTRACT}), {1: {A: em(edges=[getter_edge(K, A)])}},
                      [{"row_id": "r1", "target": P + A}])
        self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [{"code": "unknown-interface"}])

    def test_edge_into_account_dropped(self):
        out = run(FakeChain(code={A: CONTRACT}), {1: {A: em(edges=[getter_edge(A, K), getter_edge(B, A)])}},
                  [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertEqual({e["to"] for e in out["global"]["edges"]}, {P + A})
        self.assertEqual(sum("edge into an account dropped" in line for line in out["log"]), 1)
        self.assertEqual(nodes_of(out["global"])[P + K]["kind"], "account")

    def test_subgraph_follows_code_hash_items(self):
        e = getter_edge(B, A)
        e["evidence"].append({"kind": "code-hash", "at": P + Y, "enabled_on": P + C, "hash": "0x" + "11" * 32,
                              "catalogue_id": "made-up"})
        g = {"control_spec": "control-1", "nodes": [node(A), node(B), node(C), node(Y), node(X)], "edges": [e]}
        self.assertEqual({n["id"] for n in discover.subgraph(g, P + A)["nodes"]}, {P + A, P + B, P + C, P + Y})

    def test_delegated_code_is_an_account(self):
        deleg = "0xef0100" + C[2:]
        out = run(FakeChain(code={A: CONTRACT, B: deleg, C: CONTRACT}), {1: {A: em(edges=[getter_edge(B, A)])}},
                  [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        b = nodes_of(out["global"])[P + B]
        self.assertEqual((b["kind"], b["delegate"]), ("account", P + C))

    def test_implementation_passed_to_sweep(self):
        impl_slot = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
        chain = FakeChain(code={A: CONTRACT, Y: CONTRACT}, storage={(A, impl_slot): "0x" + "0" * 24 + Y[2:]})
        seen, real = [], sweep.sweep

        def spy(chain_, g, at, spec, block, implementations, tp):
            seen.append((at, implementations))
            return real(chain_, g, at, spec, block, implementations, tp)

        with mock.patch.object(sweep, "sweep", spy):
            run(chain, {1: {}}, [{"row_id": "r1", "target": P + A}])
        self.assertIn((P + A, [P + Y]), seen)

    def test_emitted_account_reasons_kept(self):
        acc = node(K, "account", **{"class": "not-seen", "delegate": None})
        acc.update(status="not-resolved", reasons=[{"code": "unknown-interface"}])
        out = run(FakeChain(code={A: CONTRACT}), {1: {A: em(nodes=[acc], edges=[getter_edge(K, A)])}},
                  [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertEqual(nodes_of(out["global"])[P + K]["reasons"], [{"code": "unknown-interface"}])

    def test_account_emitted_at_code_dropped(self):
        acc = node(B, "account", **{"class": "not-seen", "delegate": None})
        acc.pop("proxy", None)
        out = run(FakeChain(code={A: CONTRACT, B: CONTRACT}),
                  {1: {A: em(nodes=[acc], edges=[getter_edge(B, A)])}, 2: {B: em(edges=[getter_edge(K, B)])}},
                  [{"row_id": "r1", "target": P + A}])
        self.check_valid(out)
        self.assertEqual(nodes_of(out["global"])[P + B]["kind"], "contract")
        self.assertTrue(any("account emitted" in line for line in out["log"]))

    def test_packs_run_on_every_contract_node(self):
        """Pack ruling 32 one hop up: T's owner R is a two-step ownable contract whose pending owner K gets an edge
        into R from a stand-in pattern 9; the driver runs that pattern on R, not only on the target."""
        T, R = A, C
        pending = getter_edge(K, R, "pendingOwner()")
        chain = FakeChain(code={T: CONTRACT, R: CONTRACT})
        with Packs({1: {T: em(edges=[getter_edge(R, T)])}, 9: {R: em(edges=[pending])}}) as d:
            out = discover.discover_rows(chain, [{"row_id": "r1", "target": P + T}], block=BLOCK,
                                         block_hash=BLOCK_HASH, packs_dir=d)
        self.check_valid(out)
        self.assertEqual([p[0]["data"] for p in chain.reads_of("eth_call", R) if p[0]["data"].startswith("0x0000")],
                         ["0x00000009"], "pattern 9 ran on R")
        self.assertIn(P + K, nodes_of(out["rows"]["r1"]["graph"]))
        self.assertIn(graph.edge_id(P + K, P + R, "acts-as"), {e["id"] for e in out["rows"]["r1"]["graph"]["edges"]})

    def test_pinned_block_checked(self):
        with self.assertRaisesRegex(ValueError, "pinned"):
            run(FakeChain(code={A: CONTRACT}, block=BLOCK + 1), {1: {}}, [{"row_id": "r1", "target": P + A}])

    # ------------------------------------------------------------- discover() wrapper
    def test_discover_single(self):
        chain = FakeChain(code={A: CONTRACT}, nonces={K: "0x1"})
        with Packs({1: {A: em(edges=[getter_edge(K, A)])}}) as d:
            out = discover.discover(chain, A, packs_dir=d)
        self.assertEqual(sorted(out), ["annotations", "evidence", "graph"])
        graph.validate(out["graph"])
        self.assertEqual(nodes_of(out["graph"])[P + K]["class"], "visible")


class SweepDoubtTest(unittest.TestCase):
    """S03b ruling 14: a sweep that is not sure (`sweep.swept` false) gives the node `unknown-interface` even when a
    counted edge enters it, so no power of T comes out "none-found". Made-up code and addresses."""
    PAUSE = getter_edge(K, A, "pauser()", power="pause")      # one counted edge from an account

    def out(self, code, script=None, sweep_result=None, owner=None):
        chain = FakeChain(code={A: code}, script=script or {})
        rows = [{"row_id": "r1", "target": P + A}]
        tables = {1: {A: em(edges=[self.PAUSE])}}
        real = sweep.sweep
        fake = (lambda *a, **k: dict(real(*a, **k), **sweep_result)) if sweep_result else real
        with mock.patch.object(sweep, "sweep", fake), mock.patch.dict(sweep.OWNERLESS, owner or {}):
            out = run(chain, tables, rows)
        S12aTest.check_valid(self, out)
        return out

    def assert_doubted(self, out):
        import routes
        a = nodes_of(out["global"])[P + A]
        self.assertIn({"code": "unknown-interface"}, a["reasons"])
        self.assertEqual(a["status"], "not-resolved")
        for p in routes.POWERS:
            self.assertNotEqual(routes.result(out["global"], P + A, p, False)["status"], "none-found", p)

    def answered(self, *sigs):
        return {(A, sel(s)): [TRUE] * 8 for s in sigs}

    def test_unsure_sweep_with_a_counted_edge(self):
        """A review case: roles_swept false, unknown_interface false, no gated powers."""
        out = self.out(CONTRACT, self.answered("name()"),
                       {"roles_swept": False, "roles_swept_but_walk": False, "unknown_interface": False,
                        "gated_powers": []})
        self.assert_doubted(out)

    def test_outside_dictionary_revert(self):
        self.assert_doubted(self.out(CONTRACT, {(A, NAME): [None] * 8}))   # name() reverts for the contrast

    def test_unlisted_delegate_code(self):
        code = CONTRACT[:-24] + "5f5f5f5f5f5af4" + CONTRACT[-24:]   # ... GAS DELEGATECALL before the trailer
        self.assert_doubted(self.out(code, self.answered("name()")))

    def test_swept_node_unchanged(self):
        out = self.out(CONTRACT, self.answered("name()"))
        self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [])

    def test_r13_waiver_stands_in(self):
        from classify import keccak256
        h = "0x" + keccak256(bytes.fromhex(CONTRACT[2:])).hex()
        entry = {"chain": "eip155:1", "code_hash": h, "waives": ["fallback-effects"], "waiver_reason": "made-up",
                 "analyses": [{"by": "agent-alpha", "path_or_text": "made-up 1", "conclusion": "no-privileged-path",
                               "storage": "any"},
                              {"by": "agent-beta", "path_or_text": "made-up 2", "conclusion": "no-privileged-path",
                               "storage": "any"}],
                 "signoff": {"by": "lead", "utc": "2026-12-07T10:00:00Z"}}
        walk = {"roles_swept": False, "roles_swept_but_walk": True, "walk_reasons": ["fallback-effects"]}
        out = self.out(CONTRACT, self.answered("name()"), walk, {h: entry})
        self.assertEqual(nodes_of(out["global"])[P + A]["reasons"], [])
        out = self.out(CONTRACT, self.answered("name()"), walk)            # no entry: doubted
        self.assert_doubted(out)



class CompleteListNeedsSource(unittest.TestCase):
    """X-02/X-03 fix round, point 5: scanner output may say a member list is complete only with rule_basis source."""

    def test_read_basis_complete_list_is_refused(self):
        bad = multisig(W, [M1], members_complete=True)
        got = run(FakeChain(code={W: CONTRACT}), {10: {W: em(nodes=[bad])}}, [{"row_id": "r1", "target": P + W}])
        self.assertRegex(str(got["failed"]["r1"]), "members_complete: true only with rule_basis source")  # R-3
        self.assertIsInstance(got["failed"]["r1"], ValueError)
        self.assertEqual(got["rows"], {})
        out = run(FakeChain(code={W: CONTRACT}), {10: {W: em(nodes=[multisig(W, [M1])])}},
                  [{"row_id": "r1", "target": P + W}])
        g = out["global"]
        nodes_of(g)[P + W]["members_complete"] = True
        graph.validate(g)                                  # case files, reconcile, overrides: not held to it
        with self.assertRaises(ValueError):
            graph.validate(g, scanner=True)


if __name__ == "__main__":
    unittest.main()
