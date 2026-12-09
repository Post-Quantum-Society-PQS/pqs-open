# SPDX-License-Identifier: Apache-2.0
"""Tests of pqsign (GV-08b): the signer's commands (design §5.7, §6.7; AT-25, AT-26, AT-33, AT-36 command parts).

Offline. `main([...])` runs in-process; `gatemsg.rpc` is replaced by a fake that answers per URL from its own
recorded state (block heads, hashes, the gate's views, codes, logs, transactions); the terminal is a temporary file
handed to `confirm`; the clock is fixed. Keys are made fresh by KeyDir in a temporary folder: TEST VALUES only.
Addresses are made up.
"""
import contextlib
import errno
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gatemsg as gm  # noqa: E402  (puts signer/ on sys.path)
from gatemsg import GateError  # noqa: E402
import gateaddr as ga  # noqa: E402
import keydir  # noqa: E402
from keccak import keccak256  # noqa: E402

ROOT = os.path.dirname(HERE)
ARTIFACT = os.path.join(ROOT, "out", "PQGate.sol", "PQGateFactory.json")
HAS_ARTIFACT = os.path.exists(ARTIFACT)

NOW = 1_800_000_000
CHAIN = 31337
GATE = 0x5A17E0000000000000000000000000000000C0DE          # made-up addresses (TEST VALUES)
SAFE = 0x5AFE000000000000000000000000000000000001
TARGET = 0x7A26E70000000000000000000000000000000002
SENDER = 0x5E4DE70000000000000000000000000000000003
UA, UB, UC = "http://node-a.test:8545", "http://node-b.test:8545", "http://node-c.test:8545"
DAY = 86400


def sel(sig):
    return gm.selector(sig)


def H(n, salt=b""):
    return "0x" + hashlib.sha256(b"block" + salt + n.to_bytes(8, "big")).hexdigest()


def topic(sig):
    return "0x" + keccak256(sig.encode()).hex()


T_ACTION = topic("ActionExecuted(uint64,bytes32,uint8[],uint32[])")


class Endpoint:
    """One endpoint's view of the chain; every answer comes from these fields."""

    def __init__(self, head=100, age=10):
        self.chain_id, self.head, self.age = CHAIN, head, age
        self.hashes = {}                 # block number -> a different hash (a lie, or another fork)
        self.missing = set()             # block numbers this endpoint says it does not have
        self.nonce, self.classical, self.threshold, self.active, self.hatch = 0, 0, 1, 1, b"\0" * 32
        self.pq_nonce = 0                # pqNonce(): executePqOnly's own counter (R-PQO-6)
        self.signers = {}               # slot -> (active, lms_id, next, lms_type, ots_type, root)
        self.codes, self.logs, self.txs, self.reverts = {}, [], {}, set()
        self.seen = []

    def block(self, n):
        if n > self.head or n in self.missing:
            return None
        return {"number": hex(n), "hash": self.hashes.get(n, H(n)), "timestamp": hex(NOW - self.age - 12 * (self.head - n))}

    def call(self, c):
        to, data = int(c["to"], 16), bytes.fromhex(c["data"][2:])
        if to != GATE:
            if to in self.reverts:
                raise GateError(4, "rpc eth_call at fake: error or malformed reply")
            return "0x"
        s, body = data[:4], data[4:]
        word = lambda t, v: "0x" + gm.abi_encode([t], [v]).hex()  # noqa: E731
        if s == sel("nonce()"):
            return word("uint64", self.nonce)
        if s == sel("pqNonce()"):
            return word("uint64", self.pq_nonce)
        if s == sel("classical()"):
            return word("address", self.classical)
        if s == sel("threshold()"):
            return word("uint8", self.threshold)
        if s == sel("activeSlots()"):
            return word("uint16", self.active)
        if s == sel("hatch()"):
            return "0x" + gm.abi_encode(["bytes32", "uint40", "uint40"], [self.hatch, 0, 0]).hex()
        if s == sel("signer(uint8)"):
            v = self.signers.get(int.from_bytes(body, "big"), (False, b"\0" * 16, 0, 0, 0, b"\0" * 32))
            return "0x" + gm.abi_encode(["bool", "bytes16", "uint32", "uint8", "uint8", "bytes32"], list(v)).hex()
        raise GateError(4, "fake: unknown gate view")


def fake(eps):
    def rpc(url, method, params):
        e = eps[url]
        e.seen.append((method, params))
        if method == "eth_chainId":
            return hex(e.chain_id)
        if method == "eth_blockNumber":
            return hex(e.head)
        if method == "eth_getBlockByNumber":
            return e.block(int(params[0], 16))
        if method == "eth_getCode":
            return e.codes.get(int(params[0], 16), "0x")
        if method == "eth_getLogs":
            return e.logs
        if method == "eth_getTransactionByHash":
            return e.txs.get(params[0])
        if method == "eth_call":
            return e.call(params[0])
        raise GateError(2, f"fake: {method} not allowed")
    return rpc


def make_key(path):
    with keydir.KeyDir(path) as k:
        return bytes.fromhex(k.create(6)["publicKey"][2:])


def binding(gate=GATE, slot=0, mode="existing"):
    return {"version": "pq-gate/binding/1", "mode": mode, "chainId": str(CHAIN), "factory": "0x" + "ab" * 20,
            "factoryDeployerSalt": "0x" + gm.FACTORY_DEPLOYER_SALT.hex(), "logic": "0x" + "cd" * 20,
            "gate": "0x%040x" % gate, "slot": slot, "initHash": None if mode == "existing" else "0x" + "ef" * 32}


def other_key(pub, root=b"\x77" * 32):
    return pub[:24] + root


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global pqsign
        import pqsign  # noqa: F401  (failing first: ModuleNotFoundError until pqsign.py exists)
        cls.tpl = tempfile.mkdtemp(prefix="gv08b-tpl-")
        cls.pub0 = make_key(os.path.join(cls.tpl, "k0"))
        cls.pub1 = make_key(os.path.join(cls.tpl, "k1"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tpl)

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gv08b-")
        self.addCleanup(shutil.rmtree, self.tmp)
        old = os.getcwd()
        os.chdir(self.tmp)                                   # sig.json, pop.json, retire.json land here
        self.addCleanup(os.chdir, old)
        self.d = os.path.join(self.tmp, "k0")
        shutil.copytree(os.path.join(self.tpl, "k0"), self.d)
        self.tty = os.path.join(self.tmp, "tty")
        self.type_at_tty("")
        self.a, self.b = Endpoint(), Endpoint()
        self.eps = {UA: self.a, UB: self.b}
        for e in (self.a, self.b):
            e.signers[0] = self.onchain(self.pub0, 0)
        self.set_endpoints(UA, UB)
        self.bind(binding())
        for p in (mock.patch("gatemsg.rpc", fake(self.eps)), mock.patch("time.time", return_value=NOW),
                  mock.patch("pqsign.TTY", self.tty)):
            p.start()
            self.addCleanup(p.stop)

    # ---------------------------------------------------------------- helpers

    @staticmethod
    def onchain(pub, nxt, active=True):
        return (active, pub[8:24], nxt, 6, 3, pub[24:])

    def p(self, name, d=None):
        return os.path.join(d or self.d, name)

    def set_endpoints(self, u1, u2, d=None):
        """Test setup only: pqsign has no writer for endpoints.json yet (it needs a KeyDir method, GV-08a)."""
        fd = os.open(self.p("endpoints.json", d), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"version": "pq-gate/endpoints/1", "endpoints": [u1, u2]}, f)

    def bind(self, b, d=None):
        with keydir.KeyDir(d or self.d) as k:
            k.recover()
            k.write_binding(b)

    def state(self, d=None):
        with open(self.p("state.json", d)) as f:
            return json.load(f)

    def journal(self, d=None):
        with open(self.p("signatures.jsonl", d)) as f:
            return [json.loads(x) for x in f.read().splitlines()]

    def type_at_tty(self, text):
        with open(self.tty, "w") as f:
            f.write(text)

    def request(self, name="request.json", kind="action", nonce=0, deadline=NOW + DAY, calls=None, op=None,
                classical=0, calls_json=None, **extra):
        r = {"version": "pq-gate/request/1", "kind": kind, "chainId": str(CHAIN), "gate": "0x%040x" % GATE,
             "nonce": str(nonce), "deadline": str(deadline)}
        if kind == "action":
            r["classical"] = "0x%040x" % classical
            r["calls"] = [{"target": "0x%040x" % t, "value": "0", "data": "0x" + d.hex(), "minGas": "100000"}
                          for t, d in (calls if calls is not None else [(TARGET, sel("transfer(address,uint256)")
                                                                          + bytes(64))])]
            if calls_json is not None:
                r["calls"] = calls_json
        else:
            r["op"] = op
        r.update(extra)
        path = os.path.join(self.tmp, name)
        with open(path, "w") as f:
            json.dump(r, f)
        return path

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = pqsign.main(list(argv))
        self.out, self.err = out.getvalue(), err.getvalue()
        return code

    def sign(self, req, *extra, d=None):
        return self.run_main("sign", "--dir", d or self.d, "--request", req, "--yes", *extra)

    def sig(self):
        with open(os.path.join(self.tmp, "sig.json")) as f:
            return json.load(f)


# ---------------------------------------------------------------- AT-26

class AT26(Base):
    def test_AT26_other_gate_or_chain(self):
        self.assertEqual(self.sign(self.request(gate="0x%040x" % (GATE ^ 1))), 1)
        self.assertEqual(self.sign(self.request(chainId=str(CHAIN + 1))), 1)
        self.assertEqual(self.state()["next"], 0)
        self.assertFalse(os.path.exists("sig.json"))

    def test_AT26_message_field(self):
        self.assertEqual(self.sign(self.request(message="0x" + "ee" * 64)), 0, self.err)
        self.assertIn("message field; ignored", self.err)
        s = self.sig()
        want = gm.action_message(CHAIN, GATE, 0, 0, NOW + DAY, [gm.Call(TARGET, 0, sel("transfer(address,uint256)")
                                                                         + bytes(64), 100000)])
        self.assertEqual(s["fingerprint"], "0x" + gm.fingerprint(want).hex())
        self.assertEqual((s["q"], s["slot"], s["nonce"], s["kind"]), (0, 0, "0", "action"))
        self.assertEqual(gm.load("sig.json", "sig")["version"], "pq-gate/sig/1")

    def test_AT26_out_of_range_numbers(self):
        for kw in ({"nonce": str(1 << 64)}, {"deadline": "-1"}, {"nonce": "1e3"},
                   {"calls_json": [{"target": "0x%040x" % TARGET, "value": "0", "data": "0x", "minGas": str(1 << 256)}]}):
            self.assertEqual(self.sign(self.request(**kw)), 1, kw)
        self.assertEqual(self.state()["next"], 0)

    def test_AT26_deadline_8_days(self):
        self.assertEqual(self.sign(self.request(deadline=NOW + 8 * DAY)), 1)
        self.assertEqual(self.state()["next"], 0)

    def test_AT26_deadline_past(self):
        self.assertEqual(self.sign(self.request(deadline=NOW - 1)), 1)
        self.assertEqual(self.state()["next"], 0)

    def test_RF3_deadline_exactly_7_days_accepted(self):
        self.assertEqual(self.sign(self.request(deadline=NOW + 7 * DAY + 1)), 1)
        self.assertEqual(self.sign(self.request(deadline=NOW + 7 * DAY)), 0, self.err)
        self.assertEqual(self.sig()["q"], 0)

    def test_AT26_classical_differs(self):
        for e in (self.a, self.b):
            e.classical = SAFE
        self.assertEqual(self.sign(self.request(classical=0)), 4)
        self.assertEqual(self.sign(self.request(classical=SAFE)), 0, self.err)

    def test_AT26_second_action_same_nonce_then_cancel(self):
        self.assertEqual(self.sign(self.request()), 0, self.err)
        os.rename("sig.json", "sent-sig.json")                            # an earlier sig.json is never replaced
        other = self.request("other.json", calls=[(TARGET, b"\x01\x02\x03\x04")])
        self.assertEqual(self.sign(other), 1)
        self.assertIn("signed another message at nonce 0", self.err)
        self.assertEqual(self.state()["next"], 1)
        for e in (self.a, self.b):
            e.classical = SAFE
        self.assertEqual(self.sign(self.request("cancel.json", kind="pq-only", op=2)), 0, self.err)
        self.assertEqual((self.sig()["kind"], self.sig()["q"]), ("pq-only", 1))

    def test_nonce_other_than_the_gates_refused(self):
        self.assertEqual(self.sign(self.request(nonce=1)), 4)
        self.assertEqual(self.state()["next"], 0)

    def test_every_read_at_the_common_block(self):
        self.a.head, self.b.head = 100, 101
        self.assertEqual(self.sign(self.request()), 0, self.err)
        for e in self.eps.values():
            reads = [p for m, p in e.seen if m in ("eth_call", "eth_getCode")]
            self.assertTrue(reads)
            self.assertTrue(all(p[1] == {"blockHash": H(98)} for p in reads), reads)

    def test_typed_confirmation(self):
        req = self.request()
        fp = gm.fingerprint(gm.action_message(CHAIN, GATE, 0, 0, NOW + DAY, [gm.Call(
            TARGET, 0, sel("transfer(address,uint256)") + bytes(64), 100000)]))
        self.type_at_tty("sign deadbeef\n")
        self.assertEqual(self.run_main("sign", "--dir", self.d, "--request", req), 5)
        self.assertEqual(self.state()["next"], 0)
        self.type_at_tty(f"sign {fp.hex()[:8]}\n")
        self.assertEqual(self.run_main("sign", "--dir", self.d, "--request", req), 0, self.err)
        self.assertNotIn("NO HUMAN READ THIS REQUEST", self.out)

    def test_yes_flag_prints_warning(self):
        self.assertEqual(self.sign(self.request()), 0, self.err)
        self.assertIn("NO HUMAN READ THIS REQUEST", self.out)

    def test_note_shown_as_untrusted_and_escaped(self):
        self.assertEqual(self.sign(self.request(note="pay ‮evil")), 0, self.err)
        self.assertIn("UNTRUSTED", self.out)
        self.assertIn("\\u202e", self.out)
        self.assertNotIn("‮", self.out)

    def test_simulation_shown_per_call(self):
        self.a.reverts.add(TARGET)
        self.assertEqual(self.sign(self.request()), 0, self.err)
        self.assertIn("SIMULATION", self.out.upper())
        self.assertIn("FAILED", self.out)


class Show(Base):
    def test_show_request_from_a_read_only_directory(self):
        ro = os.path.join(self.tmp, "ro")
        os.mkdir(ro, 0o700)
        fd = os.open(os.path.join(ro, "binding.json"), os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(binding(), f)
        self.assertEqual(self.run_main("show", "--dir", ro, "--request", self.request(note="hi")), 0, self.err)
        self.assertIn("SHOW READS THE CHAIN ONLY FOR THE CODE OF EACH CALL TARGET", self.out)
        self.assertIn("TARGET CODE UNKNOWN: 0x%040x (no valid endpoints.json" % TARGET, self.out)   # F2-1: no endpoints
        self.assertIn("FINGERPRINT", self.out)
        self.assertEqual([m for e in self.eps.values() for m, _ in e.seen], [])
        self.assertEqual(sorted(os.listdir(ro)), ["binding.json"])

    def test_show_bundle_prints_safe_tx_hash(self):
        tx, fp = self.write_bundle()
        self.assertEqual(self.run_main("show", "--dir", self.d, "--bundle", "bundle.json"), 0, self.err)
        self.assertIn(tx["safeTxHash"], self.out)
        self.assertIn(fp, self.out)

    def test_show_bundle_for_another_gate_refused(self):
        self.write_bundle()
        self.bind(binding(gate=GATE ^ 1))
        self.assertEqual(self.run_main("show", "--dir", self.d, "--bundle", "bundle.json"), 1)
        self.assertIn("this key is bound to chain", self.err)

    def write_bundle(self):
        req = self.request(classical=SAFE)
        with open(req) as f:
            rq = json.load(f)
        calls = [gm.Call(TARGET, 0, sel("transfer(address,uint256)") + bytes(64), 100000)]
        msg = gm.action_message(CHAIN, GATE, SAFE, 0, NOW + DAY, calls)
        d = os.path.join(self.tmp, "copy")
        shutil.copytree(self.d, d)
        with keydir.KeyDir(d) as k:
            k.recover()
            q, lms_sig = k.sign(msg, "action", None, 0, NOW + DAY, 1, False, False)
            lms_id = k.key()["lmsId"]
        data = gm.execute_calldata(0, NOW + DAY, calls, [(0, lms_sig)])
        tx = {"safe": "0x%040x" % SAFE, "safeVersion": "1.4.1", "chainId": str(CHAIN), "to": "0x%040x" % GATE,
              "value": "0", "data": "0x" + data.hex(), "operation": 0, "safeTxGas": "0", "baseGas": "0", "gasPrice": "0",
              "gasToken": "0x" + "00" * 20, "refundReceiver": "0x" + "00" * 20, "nonce": "3"}
        tx["safeTxHash"] = "0x" + gm.safe_tx_hash(CHAIN, SAFE, tx).hex()
        fp = "0x" + gm.fingerprint(msg).hex()
        bundle = {"version": "pq-gate/bundle/1", "chainId": str(CHAIN), "gate": "0x%040x" % GATE, "kind": "action",
                  "request": rq, "fingerprint": fp, "gateCalldata": "0x" + data.hex(), "safeTx": tx,
                  "signatures": [{"version": "pq-gate/sig/1", "kind": "action", "chainId": str(CHAIN),
                                  "gate": "0x%040x" % GATE, "nonce": "0", "slot": 0, "lmsId": lms_id, "q": q,
                                  "fingerprint": fp, "lmsSig": "0x" + lms_sig.hex()}]}
        with open("bundle.json", "w") as f:
            json.dump(bundle, f)
        return tx, fp


# ---------------------------------------------------------------- AT-33

class AT33(Base):
    def replace_call(self, slot, key, pop=b"\x00" * 4):
        return GATE, sel("replaceSignerKey(uint8,bytes,bytes)") + gm.abi_encode(["uint8", "bytes", "bytes"], [slot, key, pop])

    def add_k1_to_book(self):
        """K1's holder binds to slot 1 and makes `pop --for replace`; this signer adds it with `keybook add`."""
        d1 = os.path.join(self.tmp, "k1")
        shutil.copytree(os.path.join(self.tpl, "k1"), d1)
        self.set_endpoints(UA, UB, d1)
        self.bind(binding(slot=1), d1)
        for e in (self.a, self.b):
            e.signers[1] = self.onchain(other_key(self.pub1), 3)
            e.active = 3
        self.assertEqual(self.run_main("pop", "--dir", d1, "--for", "replace", "--out", "pop1.json"), 0, self.err)
        self.type_at_tty(gm.key_fingerprint(self.pub1).hex()[:16] + "\n")
        self.assertEqual(self.run_main("keybook", "add", "--dir", self.d, "--pop", "pop1.json", "--name", "Bob",
                                       "--how", "ceremony", "--checked-with", "video call"), 0, self.err)

    def test_AT33_key_not_in_book(self):
        self.assertEqual(self.sign(self.request(calls=[self.replace_call(1, self.pub1)])), 1)
        self.assertIn("KEY NOT IN YOUR KEY BOOK", self.err)
        self.assertEqual(self.state()["next"], 0)

    def test_AT33_same_id_other_root(self):
        self.add_k1_to_book()
        self.assertEqual(self.sign(self.request(calls=[self.replace_call(1, other_key(self.pub1, b"\x55" * 32))])), 1)
        self.assertIn("KEY NOT IN YOUR KEY BOOK", self.err)

    def test_AT33_book_key(self):
        self.add_k1_to_book()
        self.assertEqual(self.sign(self.request(calls=[self.replace_call(1, self.pub1)])), 0, self.err)
        self.assertIn('NEW KEY FOR SLOT 1: Bob', self.out)
        self.assertIn("THRESHOLD 1 OF 2", self.out)          # the quorum read from the gate, not the request

    def test_keybook_add_wrong_fingerprint_typed(self):
        d1 = os.path.join(self.tmp, "k1")
        shutil.copytree(os.path.join(self.tpl, "k1"), d1)
        self.bind(binding(slot=1, mode="init"), d1)
        self.assertEqual(self.run_main("pop", "--dir", d1, "--for", "init", "--out", "pop1.json"), 0, self.err)
        self.type_at_tty("0000000000000000\n")
        self.assertEqual(self.run_main("keybook", "add", "--dir", self.d, "--pop", "pop1.json", "--name", "Bob",
                                       "--how", "ceremony", "--checked-with", "call"), 5)
        self.assertFalse(os.path.exists(self.p("keybook.json")))

    @unittest.skipUnless(HAS_ARTIFACT, "no forge artifact: run forge build")
    def test_AT33_bind_existing_non_clone(self):
        fac, _ = self.genuine()
        for e in (self.a, self.b):
            e.codes = {ga.vaultaddr.DEPLOYER: ga.DEPLOYER_CODE, fac: ga._artifact(ARTIFACT)[1](ga.logic_address(fac)),
                       GATE: "0x6000"}
            e.logs = [self.deployed_log(fac)]
        self.assertEqual(self.bind_existing(fac), 4)

    @unittest.skipUnless(HAS_ARTIFACT, "no forge artifact: run forge build")
    def test_AT33_no_GateDeployed(self):
        fac, logic = self.genuine()
        for e in (self.a, self.b):
            e.codes = {ga.vaultaddr.DEPLOYER: ga.DEPLOYER_CODE, fac: ga._artifact(ARTIFACT)[1](logic),
                       GATE: "0x" + ga.clone_runtime(logic).hex()}
        self.assertEqual(self.bind_existing(fac), 4)

    @unittest.skipUnless(HAS_ARTIFACT, "no forge artifact: run forge build")
    def test_bind_existing_prints_limits_and_binds(self):
        d = os.path.join(self.tmp, "k1")
        shutil.copytree(os.path.join(self.tpl, "k1"), d)
        self.set_endpoints(UA, UB, d)
        fac, logic = self.genuine()
        with mock.patch("gateaddr.check_existing", return_value=(logic, ("LIMIT ONE", "LIMIT TWO"))) as ce:
            self.assertEqual(self.bind_existing(fac, d), 0, self.err)
        self.assertEqual(ce.call_args.kwargs, {"chain_id": CHAIN})
        self.assertIn("LIMIT ONE", self.out)
        self.assertIn("LIMIT TWO", self.out)
        with keydir.KeyDir(d) as k:
            b = k.binding()
        self.assertEqual((b["mode"], b["gate"], b["logic"], b["slot"], b["initHash"]),
                         ("existing", "0x%040x" % GATE, "0x%040x" % logic, 2, None))

    def genuine(self):
        with open(ARTIFACT) as f:
            code = bytes.fromhex(json.load(f)["bytecode"]["object"][2:])
        fac = ga.vaultaddr.factory_address(code, int.from_bytes(gm.FACTORY_DEPLOYER_SALT, "big"))
        return fac, ga.logic_address(fac)

    def deployed_log(self, fac):
        return {"address": "0x%040x" % fac, "topics": [ga.GATE_DEPLOYED, "0x%064x" % GATE], "data": "0x" + "00" * 32,
                "blockNumber": hex(50), "blockHash": H(50), "transactionHash": "0x" + "11" * 32, "logIndex": "0x0",
                "removed": False}

    def bind_existing(self, fac, d=None):
        return self.run_main("bind", "--existing", "--dir", d or self.d, "--chain-id", str(CHAIN), "--factory",
                             "0x%040x" % fac, "--factory-artifact", ARTIFACT, "--gate", "0x%040x" % GATE, "--slot", "2")

    def test_AT33_pop_add_on_active_slot(self):
        self.bind(binding(slot=0))
        self.assertEqual(self.run_main("pop", "--dir", self.d, "--for", "add"), 1)
        self.assertIn("slot 0 is active on the gate", self.err)
        self.assertEqual(self.state()["next"], 0)

    def test_AT33_pop_replace_on_inactive_slot(self):
        self.bind(binding(slot=5))
        self.assertEqual(self.run_main("pop", "--dir", self.d, "--for", "replace"), 1)
        self.assertIn("slot 5 is not active with another key", self.err)
        self.assertEqual(self.state()["next"], 0)

    def test_pop_replace_with_own_key_already_there_refused(self):
        self.assertEqual(self.run_main("pop", "--dir", self.d, "--for", "replace"), 1)

    def test_pop_add_on_inactive_slot_signs(self):
        self.bind(binding(slot=5))
        self.assertEqual(self.run_main("pop", "--dir", self.d, "--for", "add"), 0, self.err)
        pop = gm.load("pop.json", "pop")
        self.assertEqual((pop["slot"], pop["q"], pop["popFor"]), (5, 0, "add"))


# ---------------------------------------------------------------- AT-25

class AT25(Base):
    def test_AT25_lying_endpoint_ahead(self):
        self.b.signers[0] = self.onchain(self.pub0, 5)
        self.assertEqual(self.sign(self.request()), 3)
        st = self.state()
        self.assertEqual((st["stopped"], st["retired"], st["next"]), (True, False, 0))
        self.assertIn("endpoint B says 5", self.err)
        self.type_at_tty("0\n")
        self.assertEqual(self.run_main("restart", "--dir", self.d), 3)
        self.assertTrue(self.state()["stopped"])
        self.eps[UC] = Endpoint()
        self.eps[UC].signers[0] = self.onchain(self.pub0, 0)
        self.set_endpoints(UA, UC)                          # what `endpoints set` will write
        self.type_at_tty("1\n")
        self.assertEqual(self.run_main("restart", "--dir", self.d), 5)   # typed the wrong on-chain next
        self.assertTrue(self.state()["stopped"])
        self.type_at_tty("0\n")
        self.assertEqual(self.run_main("restart", "--dir", self.d), 0, self.err)
        self.assertFalse(self.state()["stopped"])
        self.assertEqual(self.sign(self.request()), 0, self.err)

    def put_executed(self, tx_input, q, nonce=0, eps=None):
        """An ActionExecuted log for slot 0 at leaf q in transaction TX, and that transaction."""
        tx = "0x" + "aa" * 32
        log = {"address": "0x%040x" % GATE, "topics": [T_ACTION, "0x%064x" % nonce],
               "data": "0x" + gm.abi_encode(["bytes32", "uint8[]", "uint32[]"], [b"\x01" * 32, [0], [q]]).hex(),
               "blockNumber": hex(90), "blockHash": H(90), "transactionHash": tx, "logIndex": "0x0", "removed": False}
        for e in eps or (self.a, self.b):
            e.logs = [log]
            e.txs = {tx: {"hash": tx, "to": "0x%040x" % GATE, "from": "0x%040x" % SENDER, "input": "0x" + tx_input.hex(),
                          "blockNumber": hex(90), "blockHash": H(90)}}
        return tx

    def copy_signs(self, src, message):
        d = os.path.join(self.tmp, "copy-" + os.path.basename(src))
        shutil.copytree(src, d)
        with keydir.KeyDir(d) as k:
            k.recover()
            return k.sign(message, "action", None, 0, NOW + DAY, 0, False, False)

    def test_AT25_forged_log_check_consumed(self):
        msg = gm.action_message(CHAIN, GATE, 0, 0, NOW + DAY, [])
        q, sig = self.copy_signs(os.path.join(self.tpl, "k1"), msg)        # another key's signature at leaf 0
        self.put_executed(gm.execute_calldata(0, NOW + DAY, [], [(0, sig)]), q)
        self.type_at_tty("retire\n")
        self.assertEqual(self.run_main("check-consumed", "--dir", self.d), 1)
        self.assertIn("NO PROOF", self.out)
        self.assertNotIn("Type retire", self.out)
        self.assertFalse(self.state()["retired"])
        self.assertFalse(os.path.exists("retire.json"))

    def test_AT25_copied_directory_real_signature(self):
        msg = gm.action_message(CHAIN, GATE, 0, 0, NOW + DAY, [])
        q, sig = self.copy_signs(self.d, msg)
        tx = self.put_executed(gm.execute_calldata(0, NOW + DAY, [], [(0, sig)]), q)
        self.type_at_tty("no\n")
        self.assertEqual(self.run_main("check-consumed", "--dir", self.d), 5)
        self.assertIn("Another copy of this key directory signed it", self.out)
        self.assertFalse(self.state()["retired"])
        self.type_at_tty("retire\n")
        self.assertEqual(self.run_main("check-consumed", "--dir", self.d), 0, self.err)
        self.assertTrue(self.state()["retired"])
        ev = {"q": q, "txHash": tx, "blockNumber": 90, "blockHash": H(90), "sigSha256": "0x" + hashlib.sha256(sig).hexdigest(),
              "messageFingerprint": "0x" + gm.fingerprint(msg).hex()}
        self.assertEqual(self.journal()[-1]["retire"], ev)
        with open("retire.json") as f:
            self.assertEqual(json.load(f), ev)

    def test_check_consumed_safe_nested_phase_1(self):
        for e in (self.a, self.b):
            e.classical = SAFE
        msg = gm.action_message(CHAIN, GATE, SAFE, 0, NOW + DAY, [])
        q, sig = self.copy_signs(self.d, msg)
        inner = gm.execute_calldata(0, NOW + DAY, [], [(0, sig)])
        outer = sel("execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)") + \
            gm.abi_encode(["address", "uint256", "bytes", "uint8", "uint256", "uint256", "uint256", "address", "address",
                           "bytes"], [GATE, 0, inner, 0, 0, 0, 0, 0, 0, b"\x01" * 65])
        tx = self.put_executed(outer, q)
        for e in (self.a, self.b):
            e.txs[tx]["to"] = "0x%040x" % SAFE
        self.type_at_tty("retire\n")
        self.assertEqual(self.run_main("check-consumed", "--dir", self.d), 0, self.err)
        self.assertTrue(self.state()["retired"])

    def test_check_consumed_nothing_found(self):
        self.assertEqual(self.run_main("check-consumed", "--dir", self.d), 0, self.err)
        self.assertFalse(self.state()["retired"])

    def test_AT25_endpoints_one_block_apart(self):
        self.a.head, self.b.head = 100, 101
        self.assertEqual(self.sign(self.request()), 0, self.err)

    def test_AT25_head_older_than_120s(self):
        self.b.age = 121
        self.assertEqual(self.sign(self.request()), 3)
        self.assertIn("endpoint B", self.err)
        self.assertFalse(self.state()["stopped"])
        self.b.age = 120
        self.assertEqual(self.sign(self.request()), 0, self.err)

    def test_AT25_block_hashes_differ_at_B(self):
        self.b.hashes[98] = H(98, b"fork")
        self.assertEqual(self.sign(self.request()), 3)
        self.assertIn("B = 98", self.err)
        self.assertFalse(self.state()["stopped"])

    def test_endpoint_without_block_B(self):
        self.b.missing.add(98)
        self.assertEqual(self.sign(self.request()), 3)
        self.assertIn("endpoint B", self.err)
        self.assertFalse(self.state()["stopped"])

    def test_failed_read_is_not_favourable(self):
        def broken(url, method, params):
            if url == UB and method == "eth_call":
                raise GateError(4, "rpc eth_call at node-b.test: ConnectionRefusedError")
            return fake(self.eps)(url, method, params)
        with mock.patch("gatemsg.rpc", broken):
            self.assertEqual(self.sign(self.request()), 4)
        self.assertEqual(self.state()["next"], 0)

    def test_AT25_endpoints_disagree_on_log(self):
        msg = gm.action_message(CHAIN, GATE, 0, 0, NOW + DAY, [])
        q, sig = self.copy_signs(self.d, msg)                              # a real copy's signature at leaf 0 ...
        self.a.signers[0] = self.onchain(self.pub0, 2)
        self.assertEqual(self.sign(self.request()), 3)
        self.assertTrue(self.state()["stopped"])
        self.put_executed(gm.execute_calldata(0, NOW + DAY, [], [(0, sig)]), q, eps=[self.a])   # ... seen by A only
        self.type_at_tty("retire\n")
        self.assertEqual(self.run_main("check-consumed", "--dir", self.d), 3)
        self.assertIn("disagree", self.err)
        st = self.state()
        self.assertEqual((st["stopped"], st["retired"]), (True, False))

    def test_AT25_sign_without_endpoints(self):
        os.unlink(self.p("endpoints.json"))
        self.assertEqual(self.sign(self.request()), 2)

    def test_AT25_endpoints_set_same_host(self):
        self.assertEqual(self.run_main("endpoints", "set", "--dir", self.d, "--rpc", "http://n.test:1",
                                       "--rpc2", "https://n.test:2"), 1)
        self.assertIn("same host", self.err)

    def test_wrong_chain_id_on_an_endpoint(self):
        self.b.chain_id = 1
        self.assertEqual(self.sign(self.request()), 4)

    def test_status_reads_both_endpoints(self):
        self.b.signers[0] = self.onchain(self.pub0, 4)
        self.assertEqual(self.run_main("status", "--dir", self.d), 0, self.err)
        self.assertIn("endpoint B", self.out)
        self.assertIn("AHEAD", self.out)
        self.assertFalse(self.state()["stopped"])

    def test_retire_by_hand(self):
        self.assertEqual(self.run_main("retire", "--dir", self.d), 0)
        self.assertTrue(self.state()["retired"])
        self.assertEqual(self.sign(self.request()), 1)


# ---------------------------------------------------------------- AT-36

@unittest.skipUnless(HAS_ARTIFACT, "no forge artifact: run forge build")
class AT36(Base):
    def init(self, salt):
        with open(ARTIFACT) as f:
            code = bytes.fromhex(json.load(f)["bytecode"]["object"][2:])
        fac = ga.vaultaddr.factory_address(code, int.from_bytes(gm.FACTORY_DEPLOYER_SALT, "big"))
        other = b"\0\0\0\x06\0\0\0\x03" + b"\x42" * 16 + b"\x43" * 32
        init = {"version": "pq-gate/init/1", "chainId": str(CHAIN), "factory": "0x%040x" % fac, "salt": "0x" + salt.hex(),
                "classical": "0x%040x" % SAFE, "threshold": 1, "dropDelay": "1209600", "hatchDelay": "2592000",
                "lmsKeys": ["0x" + self.pub0.hex(), "0x" + other.hex()], "names": ["Alice", "Bob"]}
        path = os.path.join(self.tmp, f"init-{salt.hex()[:4]}.json")
        with open(path, "w") as f:
            json.dump(init, f)
        gi = gm.GateInit(SAFE, 1, 1209600, 2592000, (self.pub0, other))
        return path, fac, ga.predict(fac, gm.init_hash(salt, gi))

    def bind_init(self, path, fac, *extra):
        return self.run_main("bind", "--dir", self.d, "--chain-id", str(CHAIN), "--factory", "0x%040x" % fac,
                             "--factory-artifact", ARTIFACT, "--init", path, "--slot", "0", *extra)

    def test_AT36_rebind_before_deployment_then_after_code(self):
        os.unlink(self.p("binding.json"))                      # a fresh key: no binding yet
        p1, fac, g1 = self.init(b"\x01" * 32)
        self.assertEqual(self.bind_init(p1, fac, "--expect-gate", "0x%040x" % g1), 0, self.err)
        self.assertIn("0x%040x" % g1, self.out)
        self.assertEqual(self.run_main("pop", "--dir", self.d, "--for", "init"), 0, self.err)
        self.assertEqual(gm.load("pop.json", "pop")["q"], 0)
        os.rename("pop.json", "sent-pop.json")
        p2, _, g2 = self.init(b"\x02" * 32)                    # init.json changed before deployment
        self.assertEqual(self.bind_init(p2, fac), 0, self.err)
        with keydir.KeyDir(self.d) as k:
            self.assertEqual(k.binding()["gate"], "0x%040x" % g2)
        self.assertEqual(self.run_main("pop", "--dir", self.d, "--for", "init"), 0, self.err)
        pop = gm.load("pop.json", "pop")
        self.assertEqual((pop["q"], pop["gate"]), (1, "0x%040x" % g2))
        self.assertEqual(self.state()["next"], 2)
        for e in (self.a, self.b):
            e.codes[g2] = "0x" + ga.clone_runtime(ga.logic_address(fac)).hex()
        p3, _, _ = self.init(b"\x03" * 32)
        self.assertEqual(self.bind_init(p3, fac), 4)
        self.assertIn("can no longer change", self.err)
        with keydir.KeyDir(self.d) as k:
            self.assertEqual(k.binding()["gate"], "0x%040x" % g2)

    def test_bind_refuses_other_key_at_slot_and_wrong_expect_gate(self):
        os.unlink(self.p("binding.json"))
        p1, fac, g1 = self.init(b"\x01" * 32)
        self.assertEqual(self.run_main("bind", "--dir", self.d, "--chain-id", str(CHAIN), "--factory", "0x%040x" % fac,
                                       "--factory-artifact", ARTIFACT, "--init", p1, "--slot", "1"), 1)
        self.assertEqual(self.bind_init(p1, fac, "--expect-gate", "0x%040x" % (g1 ^ 1)), 4)
        self.assertEqual(self.bind_init(p1, fac ^ 1), 4)
        with keydir.KeyDir(self.d) as k:
            self.assertIsNone(k.binding())


# ---------------------------------------------------------------- fix round (review findings 1-5, 7, 8; planted faults)

T_PQ = topic("PqOnlyExecuted(uint64,uint8,uint8[],uint32[])")
T_SIGNERSET = topic("SignerSet(uint8,bytes16,bytes,uint32)")
FACTORY = int("ab" * 20, 16)
TRANSFER = (TARGET, sel("transfer(address,uint256)") + bytes(64))
SET_THRESHOLD = (GATE, sel("setThreshold(uint8)") + gm.abi_encode(["uint8"], [1]))


class Fixes(Base):
    def sign_args(self, req, nonce=0):
        """Sign req at the gate nonce and pqNonce `nonce` and return what pqsign handed KeyDir.sign (after self)."""
        for e in (self.a, self.b):
            e.nonce = e.pq_nonce = nonce
        if os.path.exists("sig.json"):
            os.unlink("sig.json")
        with mock.patch.object(keydir.KeyDir, "sign", autospec=True, side_effect=keydir.KeyDir.sign) as s:
            self.assertEqual(self.sign(req), 0, self.err)
        return s.call_args.args[1:]   # message, kind, op, nonce, deadline, n_calls, key_only, hatch_pending

    # planted faults: _same never differs / _own ignores the root / slot inactive on one endpoint
    def test_endpoints_disagree_on_a_gate_view(self):
        self.b.nonce = 1
        self.assertEqual(self.sign(self.request()), 3)
        self.assertIn("disagree on nonce()", self.err)
        self.assertEqual(self.state()["next"], 0)
        self.assertFalse(os.path.exists("sig.json"))

    def test_slot_with_another_root_on_one_endpoint(self):
        self.b.signers[0] = self.onchain(other_key(self.pub0), 0)
        self.assertEqual(self.sign(self.request()), 4)
        self.assertIn("endpoint B: slot 0 is not active with this directory's key", self.err)
        self.assertEqual(self.state()["next"], 0)
        self.assertFalse(os.path.exists("sig.json"))

    def test_slot_inactive_on_one_endpoint(self):
        self.a.signers[0] = self.onchain(self.pub0, 0, active=False)
        self.assertEqual(self.sign(self.request()), 4)
        self.assertIn("endpoint A: slot 0 is not active with this directory's key", self.err)
        self.assertFalse(os.path.exists("sig.json"))

    # planted faults: every action key-only / hatch flag always set / only the first call signed / op fixed at 1
    def test_key_only_flag_from_the_calls(self):
        args = self.sign_args(self.request("t.json", calls=[TRANSFER]), 0)
        self.assertEqual((args[1], args[5], args[6], args[7]), ("action", 1, False, False))
        args = self.sign_args(self.request("k.json", nonce=1, calls=[SET_THRESHOLD]), 1)
        self.assertEqual((args[5], args[6]), (1, True))
        args = self.sign_args(self.request("e.json", nonce=2, calls=[]), 2)
        self.assertEqual((args[5], args[6]), (0, False))
        args = self.sign_args(self.request("m.json", nonce=3, calls=[SET_THRESHOLD, TRANSFER]), 3)
        self.assertEqual((args[5], args[6]), (2, False))
        calls = [gm.Call(t, 0, d, 100000) for t, d in (SET_THRESHOLD, TRANSFER)]
        self.assertEqual(args[0], gm.action_message(CHAIN, GATE, 0, 3, NOW + DAY, calls))     # both calls signed
        self.assertEqual(self.sig()["fingerprint"], "0x" + gm.fingerprint(args[0]).hex())

    def test_hatch_flag_from_the_chain_for_pq_only_only(self):
        for e in (self.a, self.b):
            e.classical = SAFE
        args = self.sign_args(self.request("p0.json", kind="pq-only", op=2), 0)
        self.assertEqual((args[1], args[2], args[5], args[7]), ("pq-only", 2, None, False))
        self.assertNotIn("A HATCH IS PENDING", self.out)
        for e in (self.a, self.b):
            e.hatch = b"\x01" * 32
        args = self.sign_args(self.request("p1.json", kind="pq-only", op=2, nonce=1), 1)
        self.assertEqual((args[2], args[7]), (2, True))
        self.assertIn("A HATCH IS PENDING", self.out)
        self.assertEqual(args[0], gm.pq_only_message(CHAIN, GATE, 2, 1, NOW + DAY))
        self.assertEqual(self.sig()["fingerprint"], "0x" + gm.fingerprint(args[0]).hex())
        args = self.sign_args(self.request("a.json", nonce=2, classical=SAFE), 2)
        self.assertEqual((args[1], args[7]), ("action", False))
        self.assertIn("A HATCH IS PENDING", self.out)

    # review finding 8
    def test_stopped_key_refused_before_any_read(self):
        self.b.signers[0] = self.onchain(self.pub0, 5)
        self.assertEqual(self.sign(self.request()), 3)
        for e in (self.a, self.b):
            e.seen.clear()
        self.assertEqual(self.sign(self.request()), 3)
        self.assertIn("this key is stopped", self.err)
        self.assertEqual([m for e in self.eps.values() for m, _ in e.seen], [])

    def test_pq_only_without_classical_approver(self):
        self.assertEqual(self.sign(self.request(kind="pq-only", op=2)), 4)
        self.assertIn("no classical approver", self.err)
        self.assertEqual(self.state()["next"], 0)

    def test_pq_only_with_another_classical(self):
        for e in (self.a, self.b):
            e.classical = SAFE
        path = self.request(kind="pq-only", op=2)
        with open(path) as f:
            r = json.load(f)
        r["classical"] = "0x%040x" % (SAFE ^ 1)
        with open(path, "w") as f:
            json.dump(r, f)
        self.assertEqual(self.sign(path), 4)
        self.assertIn("classical approver differs", self.err)
        self.assertEqual(self.state()["next"], 0)

    def test_same_request_twice_same_leaf_same_file(self):
        req = self.request()
        self.assertEqual(self.sign(req), 0, self.err)
        with open("sig.json", "rb") as f:
            first = f.read()
        self.assertEqual(self.sign(req), 0, self.err)                  # a byte-identical sig.json is not "another file"
        with open("sig.json", "rb") as f:
            self.assertEqual(f.read(), first)
        self.assertEqual((self.sig()["q"], self.state()["next"]), (0, 1))

    def k1_pop(self):
        d1 = os.path.join(self.tmp, "k1")
        shutil.copytree(os.path.join(self.tpl, "k1"), d1)
        self.bind(binding(slot=1, mode="init"), d1)
        self.assertEqual(self.run_main("pop", "--dir", d1, "--for", "init", "--out", "pop1.json"), 0, self.err)
        with open("pop1.json") as f:
            return json.load(f)

    def keybook_add(self, pop):
        with open("pop2.json", "w") as f:
            json.dump(pop, f)
        self.type_at_tty(gm.key_fingerprint(self.pub1).hex()[:16] + "\n")
        return self.run_main("keybook", "add", "--dir", self.d, "--pop", "pop2.json", "--name", "Bob", "--how",
                             "ceremony", "--checked-with", "call")

    def test_keybook_add_pop_for_another_gate(self):
        pop = self.k1_pop()
        pop["gate"] = "0x%040x" % (GATE ^ 1)
        pop["fingerprint"] = "0x" + gm.fingerprint(gm.pop_message(CHAIN, GATE ^ 1, 1, self.pub1)).hex()
        self.assertEqual(self.keybook_add(pop), 1)
        self.assertIn("another chain or gate", self.err)
        self.assertFalse(os.path.exists(self.p("keybook.json")))

    def test_keybook_add_pop_that_does_not_verify(self):
        pop = self.k1_pop()
        i = len(pop["lmsSig"]) // 2
        pop["lmsSig"] = pop["lmsSig"][:i] + ("0" if pop["lmsSig"][i] != "0" else "1") + pop["lmsSig"][i + 1:]
        self.assertEqual(self.keybook_add(pop), 1)
        self.assertIn("does not verify", self.err)
        self.assertFalse(os.path.exists(self.p("keybook.json")))

    def copy_sign(self, message, kind, op=None, nonce=None, deadline=None):
        d = os.path.join(self.tmp, "copy")
        shutil.copytree(self.d, d)
        with keydir.KeyDir(d) as k:
            k.recover()
            return k.sign(message, kind, op, nonce, deadline, 0 if kind == "action" else None, False, False)

    def put(self, topics, data, to, tx_input):
        tx = "0x" + "bb" * 32
        log = {"address": "0x%040x" % GATE, "topics": topics, "data": "0x" + data.hex(), "blockNumber": hex(90),
               "blockHash": H(90), "transactionHash": tx, "logIndex": "0x0", "removed": False}
        for e in (self.a, self.b):
            e.logs = [log]
            e.txs = {tx: {"hash": tx, "to": "0x%040x" % to, "from": "0x%040x" % SENDER, "input": "0x" + tx_input.hex(),
                          "blockNumber": hex(90), "blockHash": H(90)}}

    def retire_through(self, what):
        self.type_at_tty("retire\n")
        self.assertEqual(self.run_main("check-consumed", "--dir", self.d), 0, self.err)
        self.assertIn(what, self.out)
        self.assertNotIn("Type retire", self.out)                         # the prompt goes to the terminal only
        self.assertTrue(self.state()["retired"])
        self.assertTrue(os.path.exists("retire.json"))

    def test_check_consumed_through_pq_only_executed(self):
        q, sig = self.copy_sign(gm.pq_only_message(CHAIN, GATE, 2, 0, NOW + DAY), "pq-only", 2, 0, NOW + DAY)
        self.put([T_PQ, "0x%064x" % 0], gm.abi_encode(["uint8", "uint8[]", "uint32[]"], [2, [0], [q]]), GATE,
                 gm.execute_pq_only_calldata(2, 0, NOW + DAY, [(0, sig)]))
        self.retire_through("PQ-only operation 2 at nonce 0")

    def signer_set(self, q):
        return [T_SIGNERSET, "0x%064x" % 0], gm.abi_encode(["bytes16", "bytes", "uint32"], [self.pub0[8:24], self.pub0, q + 1])

    def test_check_consumed_through_signer_set_in_the_deployment(self):
        q, sig = self.copy_sign(gm.pop_message(CHAIN, GATE, 0, self.pub0), "pop")
        gi = gm.GateInit(SAFE, 1, 1209600, 2592000, (self.pub0,))
        self.put(*self.signer_set(q), FACTORY, gm.deploy_calldata(gi, b"\x01" * 32, [sig]))
        self.retire_through("proof of possession in the deployment")

    def test_check_consumed_through_signer_set_inside_an_action(self):
        q, sig = self.copy_sign(gm.pop_message(CHAIN, GATE, 0, self.pub0), "pop")
        add = sel("addSigner(uint8,bytes,bytes)") + gm.abi_encode(["uint8", "bytes", "bytes"], [0, self.pub0, sig])
        self.put(*self.signer_set(q), GATE, gm.execute_calldata(0, NOW + DAY, [gm.Call(GATE, 0, add, 100000)],
                                                                [(1, b"\x00" * 8)]))
        self.retire_through("proof of possession inside an action")

    def test_check_consumed_malformed_log(self):
        self.put([T_ACTION, "0x%064x" % 0], b"\x12\x34", GATE, b"")
        self.assertEqual(self.run_main("check-consumed", "--dir", self.d), 4)
        self.assertIn("malformed log", self.err)
        self.assertFalse(self.state()["retired"])

    def test_endpoint_returns_another_block_than_its_head(self):
        real = self.b.block
        self.b.block = lambda n: dict(real(n), number=hex(n - 1)) if n == self.b.head else real(n)
        self.assertEqual(self.sign(self.request()), 4)
        self.assertIn("did not return its own head block 100", self.err)
        self.assertEqual(self.state()["next"], 0)

    def test_malformed_block_hash(self):
        self.b.hashes[98] = "0xzz"
        self.assertEqual(self.sign(self.request()), 4)
        self.assertIn("malformed block hash", self.err)
        self.assertEqual(self.state()["next"], 0)

    def test_bind_existing_flag_misuse(self):
        base = ["bind", "--existing", "--dir", self.d, "--chain-id", str(CHAIN), "--factory", "0x%040x" % FACTORY,
                "--factory-artifact", ARTIFACT, "--slot", "2"]
        self.assertEqual(self.run_main(*base), 2)
        self.assertIn("bind --existing takes --gate", self.err)
        self.assertEqual(self.run_main(*base, "--gate", "0x%040x" % GATE, "--init", "init.json"), 2)
        self.assertIn("bind --existing takes --gate", self.err)

    # review findings 1, 2, 5 (rulings 2-4)
    def test_planted_link_at_the_temporary_file_not_followed(self):
        with open("victim", "w") as f:
            f.write("keep")
        os.symlink("victim", "sig.json.tmp")
        self.assertEqual(self.sign(self.request()), 0, self.err)
        with open("victim") as f:
            self.assertEqual(f.read(), "keep")
        self.assertFalse(os.path.islink("sig.json"))
        self.assertEqual(self.sig()["q"], 0)

    def test_another_sig_json_never_replaced(self):
        with open("sig.json", "w") as f:
            f.write('{"from": "an earlier request"}\n')
        self.assertEqual(self.sign(self.request()), 1)
        self.assertIn("sig.json holds another request's signature", self.err)
        self.assertNotIn("NO HUMAN READ THIS REQUEST", self.out)            # refused before the confirmation
        self.assertEqual(self.state()["next"], 0)
        with open("sig.json") as f:
            self.assertEqual(f.read(), '{"from": "an earlier request"}\n')

    def test_same_fingerprint_but_not_these_bytes_refused(self):
        """A sig.json naming this request's fingerprint but not the bytes this run would write: refused with 1 and
        nothing used, both in an unused folder (a new leaf) and when the request is the journal's last (a re-issue)."""
        req = self.request()
        self.assertEqual(self.sign(req), 0, self.err)
        with open("sig.json") as f:
            o = json.load(f)
        os.unlink("sig.json")
        signed = os.path.join(self.tmp, "signed")
        shutil.copytree(self.d, signed)                                  # leaf 0 used, the request is the last entry
        for what, change in (("other leaf", {"q": 7}), ("other gate field", {"gate": "0x%040x" % SAFE}),
                             ("other signature", {"lmsSig": "0x" + "00" * (len(o["lmsSig"]) // 2 - 1)}),
                             ("reformatted", {})):
            for where in ("unused", "last entry"):
                with self.subTest(what=what, where=where):
                    shutil.rmtree(self.d)
                    shutil.copytree(os.path.join(self.tpl, "k0") if where == "unused" else signed, self.d)
                    if where == "unused":
                        self.set_endpoints(UA, UB)
                        self.bind(binding())
                    text = json.dumps(dict(o, **change)) + ("\n" if change else "")
                    with open("sig.json", "w") as f:
                        f.write(text)
                    jpath = self.p("signatures.jsonl")
                    jr = lambda: open(jpath, "rb").read() if os.path.exists(jpath) else None  # noqa: E731
                    st, j0 = self.state(), jr()
                    self.assertEqual(self.sign(req), 1, self.err)
                    self.assertIn("sig.json holds another request's signature", self.err)
                    self.assertEqual(self.state(), st)
                    self.assertEqual(jr(), j0)
                    self.assertEqual(st["next"], 0 if where == "unused" else 1)
                    with open("sig.json") as f:
                        self.assertEqual(f.read(), text)
                    os.unlink("sig.json")

    def test_file_created_between_the_check_and_the_link_kept(self):
        """F2: a sig.json that appears after _release's read, while the temporary file is written, is never replaced;
        F3: the advice says to move it away first, and a rerun into the occupied path says no new leaf was used."""
        real = keydir.store.write_private

        def plant(path, data, how=os.O_TRUNC):
            real(path, data, how)
            if path.endswith("sig.json.tmp"):
                with open("sig.json", "wb") as f:
                    f.write(b"planted late")
        req = self.request()
        with mock.patch("keydir.store.write_private", plant):
            self.assertEqual(self.sign(req), 3)
        self.assertIn("leaf 0 was used and journalled, but sig.json was not written", self.err)
        self.assertIn("move sig.json away, then run the same request again", self.err)
        with open("sig.json", "rb") as f:
            self.assertEqual(f.read(), b"planted late")
        self.assertEqual([x["q"] for x in self.journal() if "q" in x], [0])
        self.assertFalse(os.path.exists("sig.json.tmp"))
        self.assertEqual(self.sign(req), 1)                               # advice not followed: refused, no new leaf
        self.assertIn("No new leaf used; nothing written", self.err)
        os.rename("sig.json", "sig-1.json")
        self.assertEqual(self.sign(req), 0, self.err)                     # advice followed: the same leaf again
        self.assertEqual((self.sig()["q"], self.state()["next"]), (0, 1))
        self.assertEqual([x["q"] for x in self.journal() if "q" in x], [0])

    def test_sign_without_hard_links_writes_once(self):
        with mock.patch("os.link", side_effect=OSError(errno.ENOTSUP, "Operation not supported")):
            self.assertEqual(self.sign(self.request()), 0, self.err)
        self.assertEqual(self.sig()["q"], 0)
        self.assertFalse(os.path.exists("sig.json.tmp"))

    def test_again_text_by_backend(self):
        soft = pqsign._again({"backend": "soft"}, "sig.json", "run the same request again", "a new request")
        self.assertEqual(soft, "move sig.json away, then run the same request again: it gives the same signature at "
                               "the same leaf (R-ST-2)")
        hsm = pqsign._again({"backend": "hsm"}, "pop.json", "run pop again with the same binding",
                            "a new proof of possession")
        self.assertEqual(hsm, "a hardware module cannot re-issue it (R-ST-7): the leaf is spent and this signature is "
                              "lost; tell the coordinator, who needs a new proof of possession")

    def test_unrecognised_sig_json_refused(self):
        with open("sig.json", "wb") as f:
            f.write(b"\xff not a signature file")
        self.assertEqual(self.sign(self.request()), 1)
        self.assertIn("Move it (for example to sig-<n>.json) and run again", self.err)
        self.assertEqual(self.state()["next"], 0)
        with open("sig.json", "rb") as f:
            self.assertEqual(f.read(), b"\xff not a signature file")

    def test_another_pop_json_never_replaced(self):
        self.bind(binding(slot=5))
        with open("pop.json", "w") as f:
            f.write("{}\n")
        self.assertEqual(self.run_main("pop", "--dir", self.d, "--for", "add"), 1)
        self.assertIn("pop.json holds another request's signature", self.err)
        self.assertEqual(self.state()["next"], 0)

    def no_space(self, *a):
        raise OSError(28, "No space left on device")

    def test_sig_write_fails_after_the_leaf(self):
        with mock.patch("keydir.write_out", self.no_space):
            self.assertEqual(self.sign(self.request()), 3)
        self.assertIn("leaf 0 was used and journalled, but sig.json was not written (No space left on device)", self.err)
        self.assertIn("same signature at the same leaf", self.err)
        self.assertNotIn("Traceback", self.err)
        self.assertEqual(self.sign(self.request()), 0, self.err)                     # R-ST-2: same leaf again
        self.assertEqual((self.sig()["q"], self.state()["next"]), (0, 1))

    def test_pop_write_fails_after_the_leaf(self):
        self.bind(binding(slot=5))
        with mock.patch("keydir.write_out", self.no_space):
            self.assertEqual(self.run_main("pop", "--dir", self.d, "--for", "add"), 3)
        self.assertIn("leaf 0 was used and journalled, but pop.json was not written", self.err)
        self.assertIn("same signature at the same leaf", self.err)
        self.assertNotIn("Traceback", self.err)

    def test_retire_write_fails_after_the_retire(self):
        q, sig = self.copy_sign(gm.pq_only_message(CHAIN, GATE, 2, 0, NOW + DAY), "pq-only", 2, 0, NOW + DAY)
        self.put([T_PQ, "0x%064x" % 0], gm.abi_encode(["uint8", "uint8[]", "uint32[]"], [2, [0], [q]]), GATE,
                 gm.execute_pq_only_calldata(2, 0, NOW + DAY, [(0, sig)]))
        self.type_at_tty("retire\n")
        with mock.patch("keydir.write_out", self.no_space):
            self.assertEqual(self.run_main("check-consumed", "--dir", self.d), 3)
        self.assertIn("the key is retired and the evidence is in its journal's retire line, but retire.json was not "
                      "written", self.err)
        self.assertIn("move retire.json away and run check-consumed again", self.err)
        self.assertTrue(self.state()["retired"])


if __name__ == "__main__":
    unittest.main()
