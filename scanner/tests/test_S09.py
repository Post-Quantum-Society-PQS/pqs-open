# SPDX-License-Identifier: Apache-2.0
"""Accounts and evidence chains (exposure-scanner/accounts.py; package S09). Made-up addresses; fake chains only."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "exposure-scanner"))
import accounts  # noqa: E402
import graph  # noqa: E402

ALICE = "0x" + "a1" * 20
DELEGATE = "0x" + "d0" * 20
SNAPSHOT = 26570444
STAMP = 1765000000   # newest block's time on the fake evidence chain


class FakeChain:
    """accounts: {address: {"code", "nonce"}}. A pinned chain answers at `block`; latest=True is an evidence chain."""

    def __init__(self, chain_id, accounts=None, block=SNAPSHOT, latest=False):
        self.chain_id, self.block, self.latest = chain_id, block, latest
        self.accounts = {k.lower(): v for k, v in (accounts or {}).items()}

    def pin_block(self):
        return self.block, STAMP

    def batch(self, calls):
        out = []
        for method, params in calls:
            acct = self.accounts.get(params[0], {})
            out.append(acct.get("code", "0x") if method == "eth_getCode" else hex(acct.get("nonce", 0)))
        return out

    def send(self, items):
        out = []
        for method, params in items:
            if method == "eth_chainId":
                out.append(hex(self.chain_id))
            elif method == "eth_getBlockByNumber":
                out.append({"number": hex(self.block), "timestamp": hex(STAMP)})
            else:
                raise AssertionError(method)
        return out


def ethereum(**acct):
    return FakeChain(1, {ALICE: acct})


def evidence_chain(chain_id, **acct):
    return FakeChain(chain_id, {ALICE: acct}, block=999, latest=True)


def annotate(result):
    """The result as an annotation of a one-account graph; graph.validate_annotations must accept it.
    Every class cites evidence (ruling 3), and every cited id is the id of one of its reads (ruling 1)."""
    node = accounts.account_node("eip155:1:" + ALICE, result["class"])
    doc = {k: result[k] for k in ("class", "class_evidence", "chains_read")}
    graph.validate_annotations({node["id"]: doc}, {"control_spec": "control-1", "nodes": [node], "edges": []})
    assert result["class_evidence"], "empty class_evidence"
    ids = [r["id"] for r in result["reads"]]
    assert len(ids) == len(set(ids)), "read ids not unique"
    for r in result["reads"]:
        assert sorted(r) == ["chain", "id", "method", "params", "result"], r
    cited = {i for item in result["class_evidence"] if item["kind"] in ("nonce", "delegation")
             for i in item["evidence_ids"]}
    assert cited <= set(ids), cited - set(ids)


class AccountClass(unittest.TestCase):
    def test_nonce_on_evidence_chain(self):   # AT-T9, chain part
        got = accounts.account_class(ethereum(nonce=0), ALICE, others={"base": evidence_chain(8453, nonce=3)})
        self.assertEqual(got["class"], "visible")
        self.assertEqual([i["kind"] for i in got["class_evidence"]], ["nonce"])
        self.assertTrue(all("eip155:8453" in e for e in got["class_evidence"][0]["evidence_ids"]))
        self.assertEqual(got["chains_read"], [{"chain": "eip155:1", "block": SNAPSHOT},
                                              {"chain": "eip155:8453", "block": 999,     # F2 review F7
                                               "read_utc": "2025-12-06T05:46:40Z"}])
        annotate(got)

    def test_nonce_on_snapshot_chain(self):
        got = accounts.account_class(ethereum(nonce=1), ALICE)
        self.assertEqual((got["class"], got["chains_read"]), ("visible", [{"chain": "eip155:1", "block": SNAPSHOT}]))
        annotate(got)

    def test_contract_on_evidence_chain_shows_nothing(self):
        got = accounts.account_class(ethereum(), ALICE, others={"base": evidence_chain(8453, code="0x6080", nonce=5)})
        self.assertEqual(got["class"], "not-seen")
        self.assertEqual(got["class_evidence"], [{"kind": "nonce", "evidence_ids": [
            "nonce:eip155:1:" + ALICE, "nonce:eip155:8453:" + ALICE]}])
        annotate(got)

    def test_contract_is_not_an_account(self):
        with self.assertRaises(ValueError):
            accounts.account_class(ethereum(code="0x6080"), ALICE)

    def test_probably_visible_rule(self):
        cls = lambda **kw: accounts.account_class(ethereum(**kw.pop("acct", {})), ALICE, **kw)["class"]
        self.assertEqual(cls(multisig_executed=2), "probably-visible")
        self.assertEqual(cls(multisig_executed=None), "not-seen")   # null counts as 0
        self.assertEqual(cls(multisig_executed=0), "not-seen")
        self.assertEqual(cls(), "not-seen")
        annotate(accounts.account_class(ethereum(), ALICE))
        self.assertEqual(cls(multisig_executed=2, acct={"nonce": 1}), "visible")
        self.assertEqual(cls(multisig_executed=2, others={"base": evidence_chain(8453, nonce=1)}), "visible")
        annotate(accounts.account_class(ethereum(), ALICE, multisig_executed=2))

    def test_signature_makes_visible(self):   # R-ACC-2: an item from S08a/S08b
        sig = {"kind": "safe-signature", "evidence_ids": ["c9"], "tx": "0x" + "ab" * 32, "block": 5}
        got = accounts.account_class(ethereum(), ALICE, multisig_executed=1, signatures=[sig])
        self.assertEqual(got["class"], "visible")
        self.assertIn(sig, got["class_evidence"])
        annotate(got)
        with self.assertRaises(ValueError):   # no evidence ids (ruling 4 on S01)
            accounts.account_class(ethereum(), ALICE, signatures=[{"kind": "safe-signature", "evidence_ids": []}])
        with self.assertRaises(ValueError):
            accounts.account_class(ethereum(), ALICE, signatures=[{"kind": "nonce", "evidence_ids": ["c1"]}])


class Delegation(unittest.TestCase):
    def test_delegation(self):
        self.assertEqual(accounts.delegation(bytes.fromhex("ef0100" + "d0" * 20)), DELEGATE)
        self.assertEqual(accounts.delegation("0xef0100" + "D0" * 20), DELEGATE)
        self.assertIsNone(accounts.delegation(b""))
        self.assertIsNone(accounts.delegation(bytes.fromhex("6080604052")))
        self.assertIsNone(accounts.delegation(bytes.fromhex("ef0100" + "d0" * 19)))

    def test_7702_account(self):   # pattern 36, R-ACC-6
        got = accounts.account_class(ethereum(code="0xef0100" + "d0" * 20, nonce=0), ALICE)
        self.assertEqual(got["class"], "visible")
        self.assertEqual([i["kind"] for i in got["class_evidence"]], ["delegation"])
        node = accounts.account_node("eip155:1:" + ALICE, got["class"], DELEGATE, "0x" + "11" * 32)
        self.assertEqual((node["kind"], node["status"], node["delegate"], node["class"]),
                         ("account", "not-resolved", "eip155:1:" + DELEGATE, "visible"))
        self.assertEqual(node["reasons"], [{"code": "unknown-interface", "at": "eip155:1:" + DELEGATE}])
        g = {"control_spec": "control-1", "nodes": [node], "edges": []}
        graph.validate(g)
        annotate(got)
        self.assertIn({"id": "code:eip155:1:" + ALICE, "chain": "eip155:1", "method": "eth_getCode",
                       "params": [ALICE], "result": "0xef0100" + "d0" * 20}, got["reads"])

    def test_catalogued_delegate_resolves(self):
        h = "0x" + "22" * 32
        node = accounts.account_node("eip155:1:" + ALICE, "visible", DELEGATE, h,
                                     catalogue=[{"code_hash": h, "module_type": "delegate"}])
        self.assertEqual((node["status"], node["reasons"]), ("resolved", []))
        node = accounts.account_node("eip155:1:" + ALICE, "visible", DELEGATE, h,
                                     catalogue=[{"code_hash": h, "module_type": "allowance"}])
        self.assertEqual(node["status"], "not-resolved")

    def test_plain_account_node(self):
        node = accounts.account_node("eip155:1:" + ALICE, "not-seen")
        self.assertEqual((node["status"], node["delegate"], node["reasons"]), ("resolved", None, []))
        graph.validate({"control_spec": "control-1", "nodes": [node], "edges": []})


if __name__ == "__main__":
    unittest.main()
