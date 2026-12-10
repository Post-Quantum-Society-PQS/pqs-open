# SPDX-License-Identifier: Apache-2.0
"""The Safe pattern pack (exposure-scanner/patterns/safe.py; package S07a). No network: a fake chain models
made-up wallets.

Safe source used to confirm the reads (read-only, 7 December 2026), repository safe-global/safe-smart-account:
- v1.0.0  contracts/base/ModuleManager.sol: only getModules() (full list); no paginated getter, no guard, no
  fallback handler. https://raw.githubusercontent.com/safe-global/safe-smart-account/v1.0.0/contracts/base/ModuleManager.sol
- v1.1.1, v1.2.0, v1.3.0 contracts/base/ModuleManager.sol: getModulesPaginated(address start, uint256 pageSize)
  returns (address[] array, address next) from SENTINEL_MODULES = address(0x1); `next` is the first module NOT
  returned (a later call from `next` starts after it). getModules() returns only the first 10 there.
- v1.4.1, v1.5.0 contracts/base/ModuleManager.sol: same view; `next` is the last element returned when more follow,
  0x1 at the end; reverts GS105 for a start that is not the sentinel or an enabled module.
- v1.3.0, v1.4.1, v1.5.0 contracts/base/GuardManager.sol: GUARD_STORAGE_SLOT
  0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8 = keccak256("guard_manager.guard.address").
- v1.5.0 contracts/base/ModuleManager.sol: MODULE_GUARD_STORAGE_SLOT
  0xb104e0b93118902c651344349b610029d694cfdec91c589c91ebafbcd0289947 = keccak256("module_manager.module_guard.address").
- v1.1.1, v1.3.0, v1.5.0 contracts/base/FallbackManager.sol: FALLBACK_HANDLER_STORAGE_SLOT
  0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5; the fallback forwards with CALL (never
  DELEGATECALL), so the handler runs in its own context and cannot start a Safe transaction.
- VERSION strings "1.0.0", "1.1.1", "1.2.0", "1.3.0" (GnosisSafe.sol), "1.4.1", "1.5.0" (Safe.sol).
- Legacy multisig: https://raw.githubusercontent.com/gnosis/MultiSigWallet/master/contracts/MultiSigWallet.sol
  (`uint public required`, `uint public transactionCount`, `getOwners() returns (address[])`).
"""
import copy
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import importlib.util  # noqa: E402

import graph  # noqa: E402
import powertest  # noqa: E402
import routes  # noqa: E402
import sweep  # noqa: E402
from classify import keccak256, sel  # noqa: E402
from rpc import RpcError  # noqa: E402

_spec = importlib.util.spec_from_file_location("s07a_safe", os.path.join(ROOT, "exposure-scanner", "patterns", "safe.py"))
safe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(safe)
PATTERNS = safe.PATTERNS

SPEC = graph.load_spec()
BLOCK, BLOCK_HASH = 1000, "0x" + "ab" * 32
P = "eip155:1:"
SENTINEL = "0x" + "0" * 39 + "1"
ZERO = "0x" + "0" * 40
GUARD_SLOT = "0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8"
MGUARD_SLOT = "0xb104e0b93118902c651344349b610029d694cfdec91c589c91ebafbcd0289947"
FALLBACK_SLOT = "0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5"


def a(n):
    """A made-up lower-case address from a number."""
    return "0x" + ("%040x" % (0xa0000 + n))


SAFE, INNER, O1, O2, O3, M1, M2, DEPUTY, TARGET, GUARD, MGUARD, HANDLER = (a(i) for i in range(1, 13))
DEPUTY_CODE, OTHER_CODE = "0x6001600101", "0x6002600201"


def w(x):
    return "%064x" % x


def enc_uint(x):
    return "0x" + w(x)


def enc_addr(x):
    return "0x" + w(int(x, 16))


def enc_addrs(xs):
    return "0x" + w(32) + w(len(xs)) + "".join(w(int(x, 16)) for x in xs)


def enc_page(xs, nxt):
    return "0x" + w(64) + w(int(nxt, 16)) + w(len(xs)) + "".join(w(int(x, 16)) for x in xs)


def enc_str(s):
    b = s.encode()
    return "0x" + w(32) + w(len(b)) + b.ljust(-(-len(b) // 32) * 32, b"\0").hex()


class FakeChain:
    """Answers eth_call by (to, calldata) from `calls`, storage by (address, slot), code by address. A callable
    answer is called with the calldata. RpcError answers are raised. Unlisted calls revert (None)."""

    def __init__(self, calls=None, storage=None, code=None):
        self.calls, self.storage, self.code, self.sent = calls or {}, storage or {}, code or {}, []

    def send(self, items):
        out = []
        for method, params in items:
            self.sent.append((method, params))
            assert params[-1] == hex(BLOCK), "every read is pinned to the block"
            if method == "eth_call":
                c = params[0]
                ans = self.calls.get((c["to"], c["data"][:10]))
                ans = ans(c["data"]) if callable(ans) else ans
            elif method == "eth_getStorageAt":
                ans = self.storage.get((params[0], params[1]), "0x" + "0" * 64)
            elif method == "eth_getCode":
                ans = self.code.get(params[0], "0x")
            else:
                raise AssertionError(method)
            if isinstance(ans, Exception):
                raise ans
            out.append(ans)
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


def paginated(modules, style):
    """getModulesPaginated over a linked list, as the source of each version computes it."""
    def answer(data):
        start = "0x" + data[10 + 24:10 + 64]
        size = int(data[10 + 64:10 + 128], 16)
        chain = [SENTINEL] + list(modules)
        nxt = {chain[i]: chain[(i + 1) % len(chain)] for i in range(len(chain))}
        if style == "1.4" and start != SENTINEL and start not in modules:
            return None
        page, cur = [], nxt.get(start, ZERO)
        while cur not in (ZERO, SENTINEL) and len(page) < size:
            page.append(cur)
            cur = nxt[cur]
        if style == "1.4" and cur != SENTINEL:
            cur = page[-1]
        return enc_page(page, cur)
    return answer


def safe_calls(addr, owners, threshold, version="1.5.0", modules=(), style=None, nonce=7):
    style = style or ("1.4" if version in ("1.4.1", "1.5.0") else "1.3")
    calls = {(addr, sel("getThreshold()")): enc_uint(threshold), (addr, sel("getOwners()")): enc_addrs(owners),
             (addr, sel("nonce()")): enc_uint(nonce), (addr, sel("VERSION()")): enc_str(version)}
    if version == "1.0.0":
        calls[(addr, sel("getModules()"))] = enc_addrs(list(modules))
    else:
        calls[(addr, sel("getModulesPaginated(address,uint256)"))] = paginated(list(modules), style)
    return calls


def chain_for(owners=(O1, O2, O3), threshold=2, version="1.5.0", modules=(), storage=None, code=None, extra=None,
              style=None):
    calls = safe_calls(SAFE, list(owners), threshold, version, modules, style)
    calls.update(extra or {})
    return FakeChain(calls, {(SAFE, k): v for k, v in (storage or {}).items()}, code)


def ctx(chain, spec=SPEC, addr=SAFE):
    return {"chain": chain, "block": BLOCK, "block_hash": BLOCK_HASH, "node_id": P + addr, "address": addr,
            "graph": {"control_spec": "control-1", "nodes": [], "edges": []}, "spec": spec, "logs": None,
            "candidates": [], "powertest": powertest}


def stub(nid, kind="account"):
    n = {"id": nid, "kind": kind, "status": "resolved", "reasons": [], "label": None}
    n.update({"class": "not-seen", "delegate": None} if kind == "account" else {"proxy": None})
    return n


def document(emissions, contracts=()):
    """The emissions in one graph document; every node they name but do not emit is a stub (an account, or a
    contract for `contracts`), as discovery would add it after its own reads."""
    nodes, edges = {}, {}
    for em in emissions:
        if em is None:
            continue
        for n in em["nodes"]:
            nodes[n["id"]] = n
        for e in em["edges"]:
            edges[e["id"]] = e
    named = set()
    for n in nodes.values():
        named.update(n.get("members", []))
        named.update([n["guard"]] if n.get("guard") else [])
    for e in edges.values():
        named.update([e["from"], e["to"]])
    for nid in named - set(nodes):
        nodes[nid] = stub(nid, "contract" if nid in contracts else "account")
    return {"control_spec": "control-1", "nodes": sorted(nodes.values(), key=lambda n: n["id"]),
            "edges": sorted(edges.values(), key=lambda e: e["id"])}


def run(c, numbers=(10, 11, 12, 13, 14, 15, 40, 41)):
    return {n: PATTERNS[n](c) for n in numbers}


def the_safe(em, nid=P + SAFE):
    return next(n for n in em["nodes"] if n["id"] == nid)


def codes(node):
    return sorted(r["code"] for r in node["reasons"])


def catalogue_spec():
    spec = copy.deepcopy(SPEC)
    spec["modules"] = {"control": "control-1", "count": 1, "items": [{
        "code_hash": "0x" + keccak256(bytes.fromhex(DEPUTY_CODE[2:])).hex(), "module_type": "deputy-pause",
        "edges": [{"from_getter": "deputy()", "to": "superchainConfig()", "power": "pause",
                   "bound": {"kind": "duration", "unit": "seconds", "value_getter": "pauseExpiry()", "value_on": "to"}}],
        "source": "made-up fixture"}]}
    return spec


class Base(unittest.TestCase):
    def check_valid(self, results, contracts=()):
        """Every emission passes graph.validate inside a graph document, and its annotations validate."""
        wallet = results.get(10) or results.get(15)     # the wallet node the other emissions name
        for n, em in results.items():
            if em is None:
                continue
            self.assertEqual(sorted(em), ["annotations", "edges", "evidence", "gated_powers", "nodes", "requests"])
            doc = document([wallet, em], contracts)
            graph.validate(doc, self.spec)
            graph.validate_annotations(em["annotations"], doc)
            for r in em["evidence"]:
                self.assertTrue(r["argv"][0] == "cast" and "-b" in r["argv"] and r["argv"][-2:] == ["-r", "$RPC_1"])
        doc = document(list(results.values()), contracts)
        graph.validate(doc, self.spec)
        return doc

    spec = SPEC


class SafeTests(Base):
    def test_owners_are_field_probe(self):
        res = run(ctx(chain_for()))
        em = res[10]
        node = the_safe(em)
        self.assertEqual(em["edges"], [])
        self.assertEqual(node["members"], [P + O1, P + O2, P + O3])
        self.assertIs(node["members_complete"], False)     # X-02 (A1): was True
        self.assertEqual((node["threshold"], node["flavour"], node["rule_basis"]), (2, "safe", "read"))
        self.assertEqual((node["guard"], node["guard_status"], node["module_guard_status"]), (None, "none", "none"))
        self.assertEqual(node["status"], "resolved")
        self.assertEqual(em["annotations"][P + SAFE]["executed"], 7)
        self.assertEqual(em["annotations"][P + SAFE]["version"], "1.5.0")
        doc = self.check_valid(res)
        self.assertEqual(routes.result(doc, P + SAFE, "move-funds", count_default=False)["display"],
                         "at most 2 keys; not resolved: members-not-enumerable")   # X-02: was "2 keys"

    def test_owners_lower_case(self):
        upper = "0x" + "AB" * 20
        c = chain_for(owners=(O1, upper))
        self.assertEqual(the_safe(PATTERNS[10](ctx(c)))["members"], [P + O1, P + upper.lower()])

    def test_catalogued_deputy_and_unknown_module(self):
        self.spec = catalogue_spec()
        extra = {(M1, sel("deputy()")): enc_addr(DEPUTY), (M1, sel("superchainConfig()")): enc_addr(TARGET),
                 (TARGET, sel("pauseExpiry()")): enc_uint(86400)}
        c = chain_for(modules=(M1, M2), code={M1: DEPUTY_CODE, M2: OTHER_CODE}, extra=extra)
        res = run(ctx(c, self.spec))
        e11 = res[11]
        self.assertEqual(len(e11["edges"]), 1)
        e = e11["edges"][0]
        self.assertEqual((e["from"], e["to"], e["power"], e["power_basis"], e["status"]),
                         (P + DEPUTY, P + TARGET, "pause", "standard", "established"))
        self.assertEqual(e["bound"], {"kind": "duration", "value": "86400", "unit": "seconds"})
        item = e["evidence"][0]
        self.assertEqual((item["kind"], item["at"], item["catalogue_id"], item["enabled_on"]),
                         ("code-hash", P + M1, "deputy-pause", P + SAFE))
        m1 = next(n for n in e11["nodes"] if n["id"] == P + M1)
        self.assertEqual((m1["kind"], m1["module_type"], m1["status"]), ("module", "deputy-pause", "resolved"))
        all_edges = [x for em in res.values() if em for x in em["edges"]]
        self.assertFalse([x for x in all_edges if x["from"] == P + M1], "no acts-as from a catalogued module")
        e12 = res[12]
        m2 = next(n for n in e12["nodes"] if n["id"] == P + M2)
        self.assertEqual((m2["module_type"], m2["status"], codes(m2)), ("unknown", "not-resolved", ["module-not-analysed"]))
        (u,) = e12["edges"]
        self.assertEqual((u["from"], u["to"], u["power"], u["power_basis"], u["status"]),
                         (P + M2, P + SAFE, "acts-as", "standard", "established"))
        self.assertIn("Q-8", e12["requests"])
        doc = self.check_valid(res, contracts={P + TARGET})
        # routes read the lists themselves: give them the fixture catalogue for this check only
        with mock.patch.object(graph, "load_spec", lambda *a, **k: self.spec), \
                mock.patch.object(graph, "_DEFAULT_SPEC", self.spec):
            self.assertEqual(routes.result(doc, P + TARGET, "pause", count_default=False)["display"], "1 key")
            r = routes.result(doc, P + SAFE, "acts-as", count_default=False)
            self.assertEqual((r["status"], r["reasons"]), ("at-most", ["members-not-enumerable", "module-not-analysed"]))  # X-02
            # a module guard not analysed on the wallet: the catalogue edge carries the doubt where it points (CS 4.2)
            node = next(n for n in doc["nodes"] if n["id"] == P + SAFE)
            node["module_guard_status"] = "not-analysed"
            r = routes.result(doc, P + TARGET, "pause", count_default=False)
            self.assertEqual((r["status"], r["reasons"]), ("not-resolved", ["guard-not-analysed"]))

    def test_catalogued_module_unreadable_getter_is_unknown(self):
        self.spec = catalogue_spec()
        c = chain_for(modules=(M1,), code={M1: DEPUTY_CODE}, extra={(M1, sel("deputy()")): enc_addr(ZERO)})
        res = run(ctx(c, self.spec))
        self.assertIsNone(res[11])
        m1 = next(n for n in res[12]["nodes"] if n["id"] == P + M1)
        self.assertEqual(m1["module_type"], "unknown")
        self.check_valid(res)

    def test_modules_pagination(self):
        mods = [a(100 + i) for i in range(23)]
        for version in ("1.3.0", "1.4.1", "1.5.0", "1.1.1"):
            c = chain_for(version=version, modules=mods)
            res = run(ctx(c))
            self.assertEqual(the_safe(res[10])["status"], "resolved", version)
            self.assertEqual(res[10]["annotations"][P + SAFE]["modules"], [P + m for m in mods], version)
            starts = [p[0]["data"][10 + 24:10 + 64] for m, p in c.sent if m == "eth_call"
                      and p[0]["data"].startswith(sel("getModulesPaginated(address,uint256)"))]
            self.assertEqual("0x" + starts[0], SENTINEL)
            sizes = {p[0]["data"][10 + 64:] for m, p in c.sent if m == "eth_call"
                     and p[0]["data"].startswith(sel("getModulesPaginated(address,uint256)"))}
            self.assertEqual(sizes, {w(10)})
            self.assertEqual(len(res[12]["nodes"]), 23)
            self.check_valid(res)

    def test_cut_module_page_is_doubt(self):
        cut = {(SAFE, sel("getModulesPaginated(address,uint256)")): enc_page([a(100), a(101)], a(102))}
        zero_next = {(SAFE, sel("getModulesPaginated(address,uint256)")): enc_page([a(100)], ZERO)}
        cycle = {(SAFE, sel("getModulesPaginated(address,uint256)")): enc_page([a(100 + i) for i in range(10)], a(100))}
        for extra in (cut, zero_next, cycle):
            res = run(ctx(chain_for(extra=extra)))
            node = the_safe(res[10])
            self.assertEqual((node["status"], codes(node)), ("not-resolved", ["unknown-interface"]))
            doc = self.check_valid(res)
            r = routes.result(doc, P + SAFE, "acts-as", count_default=False)
            self.assertEqual(r["status"], "at-most")    # the 2-key route stays, with the doubt beside it
            self.assertIn("unknown-interface", r["reasons"])

    def test_malformed_module_page(self):
        sig = (SAFE, sel("getModulesPaginated(address,uint256)"))
        bad = ["0x", "0x" + w(64) + w(1) + w(2 ** 200) + w(0x1234),
               enc_page([a(100)], SENTINEL)[:-2], "0x" + w(64) + w(1) + w(1) + "ff" * 12 + "11" * 20]
        for answer in bad:
            decode = counting(safe._addr_int, safe.MAX_PAGES * safe.PAGE)   # the module cap: no huge array decoded
            with mock.patch.object(safe, "_addr_int", decode):
                res = run(ctx(chain_for(extra={sig: answer})))
            self.assertLessEqual(decode.calls, safe.MAX_PAGES * safe.PAGE)
            self.assertEqual(codes(the_safe(res[10])), ["unknown-interface"])
            self.check_valid(res)

    def test_older_safe(self):
        mods = [a(100), a(101)]
        res = run(ctx(chain_for(version="1.0.0", modules=mods)))
        self.assertEqual(the_safe(res[10])["status"], "resolved")
        self.assertEqual(res[10]["annotations"][P + SAFE]["modules"], [P + m for m in mods])
        self.assertIsNotNone(res[41])
        self.assertEqual({e["via"][0] for e in res[12]["edges"]}, {"getModules()"})
        self.check_valid(res)
        c = chain_for(version="1.0.0")
        del c.calls[(SAFE, sel("getModules()"))]
        res = run(ctx(c))
        self.assertEqual((the_safe(res[10])["status"], codes(the_safe(res[10]))), ("not-resolved", ["unknown-interface"]))
        self.assertEqual(codes(the_safe(res[41])), ["unknown-interface"])
        self.check_valid(res)
        # a later Safe whose paginated view reverts: getModules() holds at most 10 there, so the list is doubt
        c = chain_for(version="1.2.0", extra={(SAFE, sel("getModulesPaginated(address,uint256)")): None,
                                              (SAFE, sel("getModules()")): enc_addrs(mods)})
        self.assertEqual(codes(the_safe(PATTERNS[10](ctx(c)))), ["unknown-interface"])

    def test_unknown_version_is_doubt(self):
        for v in ("9.9.9", None):
            c = chain_for(extra={(SAFE, sel("VERSION()")): enc_str(v) if v else None})
            node = the_safe(PATTERNS[10](ctx(c)))
            self.assertEqual((node["status"], codes(node)), ("not-resolved", ["unknown-interface"]))
            self.assertNotIn("module_guard_status", node)   # absent reads as not-analysed (CS ruling 26)

    def test_guard_slots(self):
        res = run(ctx(chain_for(storage={GUARD_SLOT: enc_addr(GUARD), MGUARD_SLOT: enc_addr(MGUARD)},
                                code={GUARD: "0x60016001", MGUARD: "0x60026002"})))
        node = the_safe(res[10])
        self.assertEqual((node["guard"], node["guard_status"], node["module_guard_status"]),
                         (P + GUARD, "not-analysed", "not-analysed"))
        self.assertEqual({n["id"]: n["kind"] for n in res[13]["nodes"]}, {P + GUARD: "guard", P + MGUARD: "guard"})
        self.assertEqual(res[10]["annotations"][P + SAFE]["module_guard"], P + MGUARD)
        doc = self.check_valid(res)
        r = routes.result(doc, P + SAFE, "acts-as", count_default=False)
        self.assertEqual((r["status"], r["reasons"]), ("not-resolved", ["guard-not-analysed", "members-not-enumerable"]))  # X-02
        # zero slots: none, guard null, no guard node
        res = run(ctx(chain_for()))
        self.assertIsNone(res[13])
        self.assertEqual(the_safe(res[10])["guard"], None)
        # the module guard is read only on 1.5.0; before it the wallet has none
        res = run(ctx(chain_for(version="1.4.1", storage={MGUARD_SLOT: enc_addr(MGUARD)})))
        self.assertEqual(the_safe(res[10])["module_guard_status"], "none")

    def test_guard_listed_is_analysed(self):
        code = "0x60016001"
        h = "0x" + keccak256(bytes.fromhex(code[2:])).hex()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "guards.json")
            entry = {"code_hash": h, "kind": "guard", "source_url": "https://example.org/g", "bytecode_match": True,
                     "analyses": [{"by": "agent-a", "path_or_text": "x", "conclusion": "no-route-blocked"},
                                  {"by": "agent-b", "path_or_text": "y", "conclusion": "no-route-blocked"}],
                     "conditions": [], "signoff": {"by": "lead", "utc": "2026-12-07T00:00:00Z"}}
            with open(path, "w") as f:
                json.dump({"format": "guards-1", "entries": [entry]}, f)
            self.assertEqual(safe.guard_status(h, path), "analysed")
            self.assertEqual(safe.guard_status(h, path, kind="module-guard"), "not-analysed")
            self.assertEqual(safe.guard_status(None, path), "none")
            self.assertEqual(safe.guard_status(h, os.path.join(d, "missing.json")), "not-analysed")
            with open(path, "w") as f:
                json.dump({"format": "guards-1", "entries": [dict(entry, analyses=entry["analyses"][:1])]}, f)
            self.assertEqual(safe.guard_status(h, path), "not-analysed")

    def test_malformed_guard_word_is_doubt(self):
        for storage in ({GUARD_SLOT: "0x" + "ff" * 12 + "11" * 20}, {GUARD_SLOT: "0x1234"}):
            node = the_safe(PATTERNS[10](ctx(chain_for(storage=storage))))
            self.assertEqual(codes(node), ["unknown-interface"])
            self.assertNotIn("guard_status", node)

    def test_read_errors(self):
        c = chain_for(storage={GUARD_SLOT: RpcError("all endpoints failed")})
        for n in (10, 11, 12, 13, 14, 40, 41):     # ruling 31: an endpoint fault passes through on every hop
            with self.assertRaises(RpcError):
                PATTERNS[n](ctx(c))
        with self.assertRaises(RpcError):      # the trigger read: discovery's R-DISC-1, never "not a Safe"
            PATTERNS[10](ctx(chain_for(extra={(SAFE, sel("getThreshold()")): RpcError("x")})))

    def test_fallback_handler_no_edge(self):
        res = run(ctx(chain_for(storage={FALLBACK_SLOT: enc_addr(HANDLER)})))
        self.assertEqual(res[40]["annotations"][P + SAFE]["fallback_handler"], P + HANDLER)
        self.assertEqual(res[40]["edges"], [])
        self.assertFalse([e for em in res.values() if em for e in em["edges"] if P + HANDLER in (e["from"], e["to"])])
        self.check_valid(res)

    def test_nested_multisig(self):
        c = chain_for(owners=(INNER, O3), threshold=1)
        c.calls.update(safe_calls(INNER, [O1, O2], 2, "1.3.0"))
        res = run(ctx(c))
        inner = the_safe(res[14], P + INNER)
        self.assertEqual((inner["kind"], inner["members"], inner["threshold"]), ("multisig", [P + O1, P + O2], 2))
        doc = self.check_valid(res)
        r = routes.result(doc, P + SAFE, "acts-as", count_default=False)
        self.assertEqual((r["display"], r["alternatives"]), ("at most 1 key; not resolved: members-not-enumerable", []))  # X-02
        self.assertIsNone(PATTERNS[14](ctx(chain_for())))

    def test_legacy_multisig(self):
        calls = {(SAFE, sel("required()")): enc_uint(2), (SAFE, sel("getOwners()")): enc_addrs([O1, O2, O3]),
                 (SAFE, sel("transactionCount()")): enc_uint(5)}
        res = run(ctx(FakeChain(calls)))
        self.assertIsNone(res[10])
        node = the_safe(res[15])
        self.assertEqual((node["flavour"], node["threshold"], node["members_complete"], node["guard_status"],
                          node["module_guard_status"]), ("legacy", 2, False, "none", "none"))   # X-02 (A6): was True
        self.assertEqual(res[15]["annotations"][P + SAFE]["executed"], 5)
        doc = self.check_valid(res)
        self.assertEqual(routes.result(doc, P + SAFE, "move-funds", count_default=False)["display"],
                         "at most 2 keys; not resolved: members-not-enumerable")   # X-02: was "2 keys"

    def test_malformed_owners_answer(self):
        bad = ["0x" + w(32) + w(5) + w(int(O1, 16)),                    # declared length larger than the data
               "0x" + w(32) + w(1) + "ff" * 12 + O1[2:],                # address word with non-zero high bytes
               "0x",                                                     # empty answer
               "0x" + w(32) + w(2 ** 200) + w(int(O1, 16)),             # a huge length
               enc_addrs([O1, O1]), enc_addrs([O1, ZERO]), enc_addrs([O1, SENTINEL]),
               enc_addrs([O1])]                                          # threshold 2 above one member
        for answer in bad:
            decode = counting(safe._addr_int, safe.MAX_PAGES * safe.PAGE)   # the module cap: no huge array decoded
            with mock.patch.object(safe, "_addr_int", decode):
                res = run(ctx(chain_for(extra={(SAFE, sel("getOwners()")): answer})))
            self.assertLessEqual(decode.calls, safe.MAX_PAGES * safe.PAGE)
            node = the_safe(res[10])
            self.assertEqual((node["status"], codes(node)), ("not-resolved", ["unknown-interface"]), answer[:80])
            doc = self.check_valid(res)
            self.assertEqual(routes.result(doc, P + SAFE, "acts-as", count_default=False)["status"], "not-resolved")

    def test_not_a_safe(self):
        self.assertEqual(run(ctx(FakeChain())), {n: None for n in (10, 11, 12, 13, 14, 15, 40, 41)})


GOOD_ENTRY = {"kind": "guard", "source_url": "https://example.org/g", "bytecode_match": True,
              "analyses": [{"by": "agent-a", "path_or_text": "x", "conclusion": "no-route-blocked"},
                           {"by": "agent-b", "path_or_text": "y", "conclusion": "no-route-blocked"}],
              "conditions": [], "signoff": {"by": "lead", "utc": "2026-12-07T00:00:00Z"}}


class ReviewRulings(Base):
    """Rulings after the adversarial review of S07a (7 December, 14:43), and the unkilled mutants."""

    def legacy(self, extra=None):
        calls = {(SAFE, sel("required()")): enc_uint(2), (SAFE, sel("getOwners()")): enc_addrs([O1, O2, O3]),
                 (SAFE, sel("transactionCount()")): enc_uint(5)}
        calls.update(extra or {})
        return run(ctx(FakeChain(calls)))

    # ruling 1
    def test_r1_legacy_daily_limit(self):
        res = self.legacy({(SAFE, sel("dailyLimit()")): enc_uint(10 ** 18)})
        node = the_safe(res[15])
        self.assertEqual((node["status"], codes(node)), ("not-resolved", ["rule-not-established"]))
        doc = self.check_valid(res)
        self.assertEqual(routes.result(doc, P + SAFE, "move-funds", count_default=False)["status"], "at-most")
        for extra in ({(SAFE, sel("dailyLimit()")): enc_uint(0)}, {}):
            self.assertEqual(the_safe(self.legacy(extra)[15])["status"], "resolved")
        with self.assertRaises(RpcError):          # ruling 31
            self.legacy({(SAFE, sel("dailyLimit()")): RpcError("x")})
        node = the_safe(self.legacy({(SAFE, sel("dailyLimit()")): "0x12"})[15])
        self.assertEqual(codes(node), ["unknown-interface"])

    # ruling 2
    def nested(self, version="1.3.0", handler=HANDLER, handler_code="0x60aa"):
        c = chain_for(owners=(INNER, O3), threshold=1)
        c.calls.update(safe_calls(INNER, [O1, O2], 2, version))
        if handler:
            c.storage[(INNER, FALLBACK_SLOT)] = enc_addr(handler)
            c.code[handler] = handler_code
        return run(ctx(c))

    def test_r2_member_safe_with_unknown_handler(self):
        for v in ("1.3.0", "1.4.1", "1.5.0"):
            res = self.nested(v)
            inner = the_safe(res[14], P + INNER)
            self.assertEqual((inner["status"], codes(inner)), ("not-resolved", ["module-not-analysed"]), v)
            doc = self.check_valid(res)
            self.assertEqual(routes.result(doc, P + SAFE, "acts-as", count_default=False)["display"],
                             "at most 1 key; not resolved: members-not-enumerable, module-not-analysed")  # X-02
        self.assertEqual(the_safe(self.nested("1.2.0")[14], P + INNER)["status"], "resolved")
        self.assertEqual(the_safe(self.nested("1.3.0", handler=None)[14], P + INNER)["status"], "resolved")
        h = "0x" + keccak256(bytes.fromhex("60aa")).hex()
        with mock.patch.object(safe, "KNOWN_HANDLERS", {h: "made-up handler"}):
            self.assertEqual(the_safe(self.nested("1.3.0")[14], P + INNER)["status"], "resolved")
        self.assertEqual(safe.KNOWN_HANDLERS, {})
        # the wallet's own funds: still annotations only, no edge, no doubt (design 6.7 row 40)
        res = run(ctx(chain_for(storage={FALLBACK_SLOT: enc_addr(HANDLER)}, code={HANDLER: "0x60aa"})))
        self.assertEqual(the_safe(res[10])["status"], "resolved")

    # ruling 3
    def test_r3_cache_key(self):
        c = ctx(chain_for())
        PATTERNS[10](c)
        other = dict(c, chain=chain_for(owners=(O1,), threshold=1), node_id="eip155:10:" + SAFE)
        self.assertEqual(the_safe(PATTERNS[10](other), "eip155:10:" + SAFE)["threshold"], 1)
        later = dict(c, chain=FakeChain(safe_calls(SAFE, [O1], 1)), block=BLOCK)
        later["chain"].send = lambda items, f=later["chain"].send: f([(m, p[:-1] + [hex(BLOCK)]) for m, p in items])
        later["block"] = BLOCK + 1
        self.assertEqual(the_safe(PATTERNS[10](later))["threshold"], 1)
        self.assertEqual(the_safe(PATTERNS[10](c))["threshold"], 2)

    # ruling 4
    def test_r4_threshold_not_fitting_is_doubt(self):
        for thr, owners in ((2 ** 200, enc_addrs([O1, O1])), (2 ** 200, enc_addrs([O1, O2])), (0, None), (5, None),
                            (2, "0x" + w(32))):
            extra = {(SAFE, sel("getThreshold()")): enc_uint(thr)}
            if owners:
                extra[(SAFE, sel("getOwners()"))] = owners
            res = run(ctx(chain_for(extra=extra)))
            node = the_safe(res[10])
            self.assertEqual((node["status"], codes(node)), ("not-resolved", ["unknown-interface"]), (thr, owners))
            self.assertNotIn("threshold", node)
            self.check_valid(res)

    def test_r4_safe_is_its_own_module(self):
        res = run(ctx(chain_for(modules=(M1, SAFE))))
        node = the_safe(res[10])
        self.assertEqual((node["status"], codes(node)), ("not-resolved", ["unknown-interface"]))
        doc = self.check_valid(res)
        self.assertEqual(routes.result(doc, P + SAFE, "move-funds", count_default=False)["status"], "at-most")

    # ruling 5
    def test_r5_guard_list_entry_complete(self):
        code = "0x60016001"
        h = "0x" + keccak256(bytes.fromhex(code[2:])).hex()
        bad = [dict(GOOD_ENTRY, analyses=[GOOD_ENTRY["analyses"][0], dict(GOOD_ENTRY["analyses"][1], conclusion="ok")]),
               dict(GOOD_ENTRY, analyses=[GOOD_ENTRY["analyses"][0]] * 2),                       # same agent twice
               dict(GOOD_ENTRY, bytecode_match="yes"),
               dict(GOOD_ENTRY, signoff=True), dict(GOOD_ENTRY, signoff={"by": "", "utc": "2026-12-07T00:00:00Z"}),
               dict(GOOD_ENTRY, signoff={"by": "lead"}), dict(GOOD_ENTRY, signoff={"by": "lead", "utc": "soon"}),
               dict(GOOD_ENTRY, conditions=["needs a co-signer"]), dict(GOOD_ENTRY, kind="module-guard")]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "guards.json")
            for entry in [GOOD_ENTRY] + bad:
                with open(path, "w") as f:
                    json.dump({"format": "guards-1", "entries": [dict(entry, code_hash=h)]}, f)
                want = "analysed" if entry is GOOD_ENTRY else "not-analysed"
                self.assertEqual(safe.guard_status(h, path), want, entry)

    # ruling 8 (14:53)
    def test_r8a_handler_code_read_fails_is_doubt(self):
        res = self.nested("1.3.0", handler_code="0xzz")
        inner = the_safe(res[14], P + INNER)
        self.assertEqual((inner["status"], codes(inner)), ("not-resolved", ["module-not-analysed"]))
        with mock.patch.object(safe, "KNOWN_HANDLERS", {None: "never a hash"}):
            inner = the_safe(self.nested("1.3.0", handler_code="0xzz")[14], P + INNER)
            self.assertEqual(codes(inner), ["module-not-analysed"])
        with self.assertRaises(RpcError):          # ruling 31
            self.nested("1.3.0", handler_code=RpcError("x"))

    def test_r8b_guard_list_types_and_times(self):
        code = "0x60016001"
        h = "0x" + keccak256(bytes.fromhex(code[2:])).hex()
        a0, a1 = GOOD_ENTRY["analyses"]
        bad = [dict(GOOD_ENTRY, signoff={"by": "   ", "utc": "2026-12-07T00:00:00Z"}),
               dict(GOOD_ENTRY, signoff={"by": {"x": 1}, "utc": "2026-12-07T00:00:00Z"}),
               dict(GOOD_ENTRY, signoff={"by": "lead", "utc": "2026-12-07"}),                 # no clock part
               dict(GOOD_ENTRY, signoff={"by": "lead", "utc": "2026-12-07Z"}),                # no clock part
               dict(GOOD_ENTRY, signoff={"by": "lead", "utc": "2026-12-07T00:00:00+00:00"}),  # not a Z time
               dict(GOOD_ENTRY, signoff={"by": "lead", "utc": "2999-01-01T00:00:00Z"}),       # later than now
               dict(GOOD_ENTRY, signoff={"by": "lead", "utc": 5}),
               dict(GOOD_ENTRY, analyses=[a0, dict(a1, by=" AGENT-A ")]),                          # one agent
               dict(GOOD_ENTRY, analyses=[a0, dict(a1, by={"name": "b"})]),
               dict(GOOD_ENTRY, analyses=[a0, dict(a1, by=7)]),
               dict(GOOD_ENTRY, analyses=[a0, dict(a1, by=None)]),
               dict(GOOD_ENTRY, analyses=[a0, dict(a1, by="  ")]),
               dict(GOOD_ENTRY, analyses=[a0, "not an object"])]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "guards.json")
            for entry in [GOOD_ENTRY] + bad:
                with open(path, "w") as f:
                    json.dump({"format": "guards-1", "entries": [dict(entry, code_hash=h)]}, f)
                want = "analysed" if entry is GOOD_ENTRY else "not-analysed"
                self.assertEqual(safe.guard_status(h, path), want, entry)

    # S03b ruling 13 (15:14): names are printable ASCII only; the signer is not an analyst
    def test_r13_names_printable_ascii_signer_not_analyst(self):
        code = "0x60016001"
        h = "0x" + keccak256(bytes.fromhex(code[2:])).hex()
        a0, a1 = GOOD_ENTRY["analyses"]
        sign = lambda by: {"by": by, "utc": "2026-12-07T00:00:00Z"}
        bad = {"zero-width in agent": dict(GOOD_ENTRY, analyses=[a0, dict(a1, by="agent-a\u200b")]),
               "full-width agent": dict(GOOD_ENTRY, analyses=[a0, dict(a1, by="\uff41gent-a")]),
               "full-width, distinct": dict(GOOD_ENTRY, analyses=[a0, dict(a1, by="\uff42")]),
               "non-printable agent": dict(GOOD_ENTRY, analyses=[a0, dict(a1, by="agent\x07b")]),
               "tab inside agent": dict(GOOD_ENTRY, analyses=[a0, dict(a1, by="agent\tb")]),
               "zero-width signer": dict(GOOD_ENTRY, signoff=sign("lead\u200b")),
               "full-width signer": dict(GOOD_ENTRY, signoff=sign("\uff4cead")),
               "non-printable signer": dict(GOOD_ENTRY, signoff=sign("le\x00ad")),
               "signer is an analyst": dict(GOOD_ENTRY, signoff=sign(" Agent-B "))}
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "guards.json")
            for name, entry in [("good", GOOD_ENTRY), ("spaces kept inside", dict(GOOD_ENTRY, signoff=sign("the lead")))] \
                    + list(bad.items()):
                with open(path, "w") as f:
                    json.dump({"entries": [dict(entry, code_hash=h)]}, f)
                want = "not-analysed" if name in bad else "analysed"
                self.assertEqual(safe.guard_status(h, path), want, name)

    def test_r8c_daily_limit_empty_answer(self):
        for answer in ("0x", None):
            node = the_safe(self.legacy({(SAFE, sel("dailyLimit()")): answer})[15])
            self.assertEqual(node["status"], "resolved", answer)

    # ruling 6: one test per unkilled mutant
    def test_m_page_reverted_is_cut(self):
        mods = [a(100 + i) for i in range(15)]
        first = paginated(mods, "1.4")
        pg = lambda d: first(d) if d[10 + 24:10 + 64] == SENTINEL[2:].rjust(40, "0") else None
        res = run(ctx(chain_for(extra={(SAFE, sel("getModulesPaginated(address,uint256)")): pg})))
        self.assertEqual(codes(the_safe(res[10])), ["unknown-interface"])

    def test_m_too_many_pages(self):
        mods = [a(100 + i) for i in range(25)]
        with mock.patch.object(safe, "MAX_PAGES", 2):
            res = run(ctx(chain_for(modules=mods)))
        self.assertEqual(codes(the_safe(res[10])), ["unknown-interface"])
        self.assertEqual(the_safe(run(ctx(chain_for(modules=mods)))[10])["status"], "resolved")

    def test_m_bad_module_in_old_list(self):
        for mods in ([a(100), SENTINEL], [a(100), a(100)], [a(100), ZERO]):
            res = run(ctx(chain_for(version="1.0.0", modules=mods)))
            self.assertEqual(codes(the_safe(res[10])), ["unknown-interface"], mods)
            self.check_valid(res)

    def test_m_uint_length(self):
        res = run(ctx(chain_for(extra={(SAFE, sel("getThreshold()")): "0x" + w(2) + w(0)})))
        self.assertEqual(codes(the_safe(res[10])), ["unknown-interface"])

    def catalogue_run(self, extra, entry_edit=None):
        spec = catalogue_spec()
        if entry_edit:
            entry_edit(spec["modules"]["items"][0]["edges"][0])
        base = {(M1, sel("deputy()")): enc_addr(DEPUTY), (M1, sel("superchainConfig()")): enc_addr(TARGET),
                (TARGET, sel("pauseExpiry()")): enc_uint(86400)}
        base.update(extra)
        return run(ctx(chain_for(modules=(M1,), code={M1: DEPUTY_CODE}, extra=base), spec))

    def test_m_catalogue_zero_address(self):
        no_bound = lambda e: e.update(bound=None)
        for extra in ({(M1, sel("superchainConfig()")): enc_addr(ZERO)}, {(M1, sel("deputy()")): enc_addr(ZERO)}):
            res = self.catalogue_run(extra, no_bound)
            self.assertIsNone(res[11], extra)
            self.assertEqual(res[12]["nodes"][0]["module_type"], "unknown")
        self.assertIsNotNone(self.catalogue_run({}, no_bound)[11])

    def test_m_abi_strict(self):
        for answer in (enc_addrs([O1, O2, O3]) + w(0),                       # trailing data
                       "0x" + w(64) + w(0) + w(3) + "".join(w(int(x, 16)) for x in (O1, O2, O3))):   # odd offset
            res = run(ctx(chain_for(extra={(SAFE, sel("getOwners()")): answer})))
            self.assertEqual(codes(the_safe(res[10])), ["unknown-interface"], answer[:140])

    def test_m_executed_bound(self):
        res = run(ctx(chain_for(extra={(SAFE, sel("nonce()")): enc_uint(2 ** 200)})))
        self.assertIsNone(res[10]["annotations"][P + SAFE]["executed"])

    def test_m_uint_length_on_a_slot(self):
        res = run(ctx(chain_for(storage={GUARD_SLOT: "0x" + w(0) + w(0)})))
        self.assertEqual(codes(the_safe(res[10])), ["unknown-interface"])

    def test_m_number_bound(self):
        res = self.catalogue_run({(TARGET, sel("pauseExpiry()")): enc_uint(2 ** 53)})
        self.assertIsNone(res[11])
        self.assertIsNotNone(self.catalogue_run({(TARGET, sel("pauseExpiry()")): enc_uint(2 ** 53 - 1)})[11])

    def test_m_condition_copied(self):
        def edit(e):
            e.update(condition={"kind": "inactivity", "seconds_getter": "livenessInterval()"})
        res = self.catalogue_run({(M1, sel("livenessInterval()")): enc_uint(3600)}, edit)
        self.assertEqual(res[11]["edges"][0]["condition"], {"kind": "inactivity", "seconds": 3600})

    def test_m_get_owners_reverting_is_not_a_safe(self):
        self.assertIsNone(PATTERNS[10](ctx(chain_for(extra={(SAFE, sel("getOwners()")): None}))))

    def test_m_pattern14_unreadable_member_raises(self):          # ruling 31
        c = chain_for(owners=(INNER, O3), threshold=1, extra={(INNER, sel("getThreshold()")): RpcError("x")})
        with self.assertRaises(RpcError):
            PATTERNS[14](ctx(c))

    # ruling 31 (15:00): no pack catches an RpcError; only the driver sets read-failed
    def test_r31_every_read_passes_endpoint_faults(self):
        X = RpcError("x")
        cases = {"nonce": dict(extra={(SAFE, sel("nonce()")): X}),
                 "version": dict(extra={(SAFE, sel("VERSION()")): X}),
                 "modules": dict(extra={(SAFE, sel("getModulesPaginated(address,uint256)")): X}),
                 "guard slot": dict(storage={GUARD_SLOT: X}),
                 "module guard slot": dict(storage={MGUARD_SLOT: X}),
                 "fallback slot": dict(storage={FALLBACK_SLOT: X}),
                 "guard code": dict(storage={GUARD_SLOT: enc_addr(GUARD)}, code={GUARD: X}),
                 "module code": dict(modules=(M1,), code={M1: X})}
        for name, kw in cases.items():
            with self.assertRaises(RpcError, msg=name):
                run(ctx(chain_for(**kw)))
        with self.assertRaises(RpcError):
            self.catalogue_run({(M1, sel("deputy()")): X})
        with self.assertRaises(RpcError):
            self.legacy({(SAFE, sel("transactionCount()")): X})
        with self.assertRaises(RpcError):
            self.legacy({(SAFE, sel("dailyLimit()")): X})

    # guard list files the function cannot read (after acceptance)
    def guard_file(self, text):
        code = "0x60016001"
        h = "0x" + keccak256(bytes.fromhex(code[2:])).hex()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "guards.json")
            with open(path, "w") as f:
                f.write(text if isinstance(text, str) else json.dumps(text).replace("HASH", h))
            return safe.guard_status(h, path)

    def test_gl_good_file_still_analysed(self):
        self.assertEqual(self.guard_file({"entries": [dict(GOOD_ENTRY, code_hash="HASH")]}), "analysed")

    def test_gl_zero_byte_file(self):
        self.assertEqual(self.guard_file(""), "not-analysed")

    def test_gl_empty_object(self):
        self.assertEqual(self.guard_file({}), "not-analysed")

    def test_gl_not_an_object(self):
        for doc in ([dict(GOOD_ENTRY, code_hash="HASH")], None, 5, "x", "{not json"):
            self.assertEqual(self.guard_file(doc), "not-analysed", doc)

    def test_gl_entries_not_a_list(self):
        for entries in ({"a": dict(GOOD_ENTRY, code_hash="HASH")}, "HASH", None, 3):
            self.assertEqual(self.guard_file({"entries": entries}), "not-analysed", entries)

    def test_gl_entry_not_an_object(self):
        for bad in ("x", None, 1, ["HASH"]):
            self.assertEqual(self.guard_file({"entries": [bad, dict(GOOD_ENTRY, code_hash="HASH")]}), "not-analysed", bad)

    def test_gl_not_utf8(self):
        code = "0x60016001"
        h = "0x" + keccak256(bytes.fromhex(code[2:])).hex()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "guards.json")
            with open(path, "wb") as f:
                f.write(b"\xff\xfe{")
            self.assertEqual(safe.guard_status(h, path), "not-analysed")

    def test_m_fallback_zero(self):
        self.assertIsNone(PATTERNS[40](ctx(chain_for())))
        self.assertIsNone(PATTERNS[40](ctx(chain_for(storage={FALLBACK_SLOT: enc_addr(ZERO)}))))


class PublishedSingleton(unittest.TestCase):
    """The singleton in slot 0 and the keccak of its code read at the block must both match one
    published entry. Made-up code and addresses; the table entry is this test's own, never a published hash."""
    SINGLE, ELSEWHERE, CODE = a(20), a(21), "0x60016002600355"

    def match(self, singleton, code, version="1.5.0", fail=False):
        table = {"eip155:1": {self.SINGLE: ("0x" + keccak256(bytes.fromhex(self.CODE[2:])).hex(), "1.5.0")}}
        chain = FakeChain(storage={(SAFE, "0x0"): enc_addr(singleton)},
                          code={singleton: RpcError("all endpoints failed") if fail else code})
        with mock.patch.dict(sweep.SAFE_PUBLISHED, table, clear=True):
            return sweep.published_singleton(chain, P + SAFE, BLOCK, version)

    def test_both_match(self):
        self.assertEqual(self.match(self.SINGLE, self.CODE), P + self.SINGLE)

    def test_listed_address_other_code(self):
        self.assertIsNone(self.match(self.SINGLE, OTHER_CODE))

    def test_listed_code_unlisted_address(self):
        self.assertIsNone(self.match(self.ELSEWHERE, self.CODE))

    def test_no_code_failed_read_other_version(self):
        self.assertIsNone(self.match(self.SINGLE, "0x"))
        self.assertIsNone(self.match(self.SINGLE, self.CODE, fail=True))
        self.assertIsNone(self.match(self.SINGLE, self.CODE, version="1.4.1"))


if __name__ == "__main__":
    unittest.main()
