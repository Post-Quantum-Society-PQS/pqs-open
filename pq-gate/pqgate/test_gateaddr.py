# SPDX-License-Identifier: Apache-2.0
"""Tests of gateaddr (GV-10) and of gatemsg.rpc's transport. Offline by default: RPC is a fake (`mock.patch("gatemsg.rpc")`) or a server on 127.0.0.1.

The anvil test runs only with PQGATE_ANVIL=1 (heavy: anvil on 127.0.0.1, factory through the keyless deployer, the
forge artifact in ../out). Every address, salt and init is made up from a fixed random seed. The one deployed gate
uses GV-26's test key 0 (TEST VALUES ONLY, test/fixtures/gate-keys.json).
"""
import http.server
import json
import os
import random
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gatemsg as gm  # noqa: E402  (puts signer/ on sys.path)
import gateaddr as ga  # noqa: E402
from keccak import keccak256  # noqa: E402
import vaultaddr  # noqa: E402

ROOT = os.path.dirname(HERE)
ARTIFACT = os.path.join(ROOT, "out", "PQGate.sol", "PQGateFactory.json")
DEPLOYER = 0x4E59B44847B379578588920CA78FBF26C0B4956C
R = random.Random(1010)


def genuine_factory():
    """Independent of vaultaddr: keccak256(0xff ‖ deployer ‖ salt ‖ keccak256(creation code))[12:]."""
    with open(ARTIFACT) as f:
        code = bytes.fromhex(json.load(f)["bytecode"]["object"][2:])
    return int.from_bytes(keccak256(b"\xff" + DEPLOYER.to_bytes(20, "big") + gm.FACTORY_DEPLOYER_SALT
                                    + keccak256(code))[12:], "big")


class Offline(unittest.TestCase):
    def test_clone_bytes(self):
        L = R.getrandbits(160)
        rt = ga.clone_runtime(L)
        self.assertEqual(len(rt), 45)
        self.assertEqual(rt.hex(), "363d3d373d3d3d363d73" + "%040x" % L + "5af43d82803e903d91602b57fd5bf3")
        self.assertEqual(ga.clone_init_code(L).hex(), "3d602d80600a3d3981f3" + rt.hex())

    def test_logic_address_is_create_nonce_1(self):
        # rlp([factory, 1]) = d6 94 ‖ factory ‖ 01 (the anvil test checks it against the factory's LOGIC())
        F = 0x00000000000000000000000000000000000F00D1
        want = int.from_bytes(keccak256(bytes.fromhex("d694") + F.to_bytes(20, "big") + b"\x01")[12:], "big")
        self.assertEqual(ga.logic_address(F), want)

    def test_predict_matches_create2_by_hand(self):
        F, h = 0x00000000000000000000000000000000000F00D1, bytes(range(32))
        init = bytes.fromhex("3d602d80600a3d3981f3363d3d373d3d3d363d73") + ga.logic_address(F).to_bytes(20, "big") \
            + bytes.fromhex("5af43d82803e903d91602b57fd5bf3")
        want = int.from_bytes(keccak256(b"\xff" + F.to_bytes(20, "big") + h + keccak256(init))[12:], "big")
        self.assertEqual(ga.predict(F, h), want)
        self.assertNotEqual(ga.predict(F, h), ga.predict(F + 1, h))
        with self.assertRaises(ValueError):
            ga.predict(F, h[:31])

    def test_predict_recorded_from_factory(self):
        # recorded from PQGateFactory.predict on anvil by test_predict_equals_factory_100_inits (first two inits)
        for f, h, gate in RECORDED:
            self.assertEqual(ga.predict(f, bytes.fromhex(h)), gate)

    @unittest.skipUnless(os.path.exists(ARTIFACT), "no forge artifact out/PQGate.sol/PQGateFactory.json: run forge build")
    def test_check_factory_genuine_artifact_passes(self):
        self.assertIsNone(ga.check_factory(genuine_factory(), ARTIFACT))

    @unittest.skipUnless(os.path.exists(ARTIFACT), "no forge artifact out/PQGate.sol/PQGateFactory.json: run forge build")
    def test_check_factory_wrong_address_is_gate_error_4(self):
        F = genuine_factory()
        for bit in (0, 1, 80, 159):
            with self.assertRaises(gm.GateError) as cm:   # not SystemExit(2)
                ga.check_factory(F ^ (1 << bit), ARTIFACT)
            self.assertEqual(cm.exception.code, 4)

    @unittest.skipUnless(os.path.exists(ARTIFACT), "no forge artifact out/PQGate.sol/PQGateFactory.json: run forge build")
    def test_artifact_must_match_pinned_creation_code_hash(self):
        import tempfile
        with open(ARTIFACT) as f:
            a = json.load(f)
        self.assertEqual(keccak256(bytes.fromhex(a["bytecode"]["object"][2:])).hex(), ga.FACTORY_CREATION_CODE_HASH[2:])
        code = bytearray.fromhex(a["bytecode"]["object"][2:])
        code[-1] ^= 1                                   # another build: its own factory address, consistent with itself
        a["bytecode"]["object"] = "0x" + code.hex()
        own = vaultaddr.factory_address(bytes(code), int.from_bytes(gm.FACTORY_DEPLOYER_SALT, "big"))
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "PQGateFactory.json")
            with open(p, "w") as f:
                json.dump(a, f)
            with self.assertRaises(gm.GateError) as cm:
                ga.check_factory(own, p)
            self.assertEqual(cm.exception.code, 4)
            with mock.patch("gatemsg.rpc", side_effect=AssertionError("no read before the artifact is checked")), \
                    self.assertRaises(gm.GateError) as cm:
                ga.check_existing(("http://one.invalid", "http://two.invalid"), own, 0x6A7E, p, chain_id=CHAIN)
            self.assertEqual(cm.exception.code, 4)

    def test_check_factory_unreadable_artifact_is_refused(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            cases = {"missing.json": None, "notjson.json": "{", "list.json": "[]", "empty.json": '{"bytecode":{"object":"0x"}}',
                     "link.json": '{"bytecode":{"object":"0x60__$abcdef$__"}}'}
            for name, text in cases.items():
                p = os.path.join(d, name)
                if text is not None:
                    with open(p, "w") as f:
                        f.write(text)
                with self.assertRaises(gm.GateError, msg=name) as cm:
                    ga.check_factory(1, p)
                self.assertEqual(cm.exception.code, 2, name)


# ---------------------------------------------------------------- check_existing with a fake RPC

GATE = 0x0000000000000000000000000000000000006A7E
U1, U2 = "http://one.invalid", "http://two.invalid"
HAS_ARTIFACT = os.path.exists(ARTIFACT)


def world():
    """Two honest endpoints; heads 105 and 100, so B = 100. Codes keyed by address."""
    fac = genuine_factory()
    logic = ga.logic_address(fac)
    log = {"address": "0x%040x" % fac, "topics": [ga.GATE_DEPLOYED, "0x%064x" % GATE], "data": "0x" + "11" * 32,
           "blockNumber": hex(40), "blockHash": "0x" + "40" * 32, "transactionHash": "0x" + "70" * 32,
           "logIndex": "0x1", "removed": False}
    codes = {DEPLOYER: ga.DEPLOYER_CODE, fac: ga._artifact(ARTIFACT)[1](logic), GATE: "0x" + ga.clone_runtime(logic).hex()}
    one = {"head": 105, "hash": "0x" + "ab" * 32, "h40": "0x" + "40" * 32, "chain": "0x7a69", "codes": codes, "logs": [log]}
    return {U1: one, U2: dict(one, head=100, codes=dict(codes), logs=[dict(log)])}


CHAIN = 0x7a69


def fake(w, seen):
    def rpc(url, method, params):
        e = w[url]
        seen.append((url, method, params))
        if method == "eth_blockNumber":
            return hex(e["head"])
        if method == "eth_getBlockByNumber":   # block 40 (the deployment) has its own hash; e["later"]: hashes of
            n = int(params[0], 16)             # B returned on the second and later reads (a reorg after the checks)
            if n == 40 and "h40" in e:
                return {"number": params[0], "hash": e["h40"]}
            k = e.setdefault("reads", {}).get(n, 0)
            e["reads"][n] = k + 1
            return {"number": params[0], "hash": e.get("later", e["hash"]) if k else e["hash"]}
        if method == "eth_chainId":
            return e["chain"]
        if method == "eth_getCode":   # only an EIP-1898 read at the agreed hash sees the code
            return e["codes"].get(int(params[0], 16), "0x") if params[1] == {"blockHash": e["hash"]} else "0x"
        if method == "eth_getLogs":
            return e["logs"]
        raise AssertionError(method)
    return rpc


def run(w, urls=(U1, U2), factory=None, gate=GATE):
    seen = []
    with mock.patch("gatemsg.rpc", fake(w, seen)):
        return ga.check_existing(urls, factory or genuine_factory(), gate, ARTIFACT, chain_id=CHAIN)[0], seen


@unittest.skipUnless(HAS_ARTIFACT, "no forge artifact out/PQGate.sol/PQGateFactory.json: run forge build")
class CheckExisting(unittest.TestCase):
    def refused(self, w, code=4, **kw):
        with self.assertRaises(gm.GateError) as cm:
            run(w, **kw)
        self.assertEqual(cm.exception.code, code)

    def test_genuine_clone_passes_at_common_block(self):
        logic, seen = run(world())
        self.assertEqual(logic, ga.logic_address(genuine_factory()))
        reads = [p[0] for _, m, p in seen if m == "eth_getBlockByNumber"]
        self.assertEqual(sorted(reads), sorted([hex(100)] * 4 + [hex(40)] * 2))   # B, the log's block, B again
        logs = [p[0] for _, m, p in seen if m == "eth_getLogs"]
        self.assertEqual(len(logs), 2)
        self.assertTrue(all(q["toBlock"] == hex(100) for q in logs))

    def test_code_read_by_agreed_block_hash_and_limits_returned(self):
        seen = []
        with mock.patch("gatemsg.rpc", fake(world(), seen)):
            logic, limits = ga.check_existing((U1, U2), genuine_factory(), GATE, ARTIFACT, chain_id=CHAIN)
        codes = [p for _, m, p in seen if m == "eth_getCode"]
        self.assertEqual(len(codes), 6)
        self.assertTrue(all(p[1] == {"blockHash": "0x" + "ab" * 32} for p in codes))
        self.assertEqual(limits, ga.CHECK_EXISTING_LIMITS)
        text = " ".join(limits)
        for word in ("host:port", "same lie", "settings"):
            self.assertIn(word, text)

    def test_chain_id_is_required_keyword_and_must_match(self):
        with mock.patch("gatemsg.rpc", fake(world(), [])):
            with self.assertRaises(TypeError):
                ga.check_existing((U1, U2), genuine_factory(), GATE, ARTIFACT)
            with self.assertRaises(TypeError):
                ga.check_existing((U1, U2), genuine_factory(), GATE, ARTIFACT, CHAIN)
            for other in (1, CHAIN + 1, 0):
                with self.assertRaises(gm.GateError) as cm:
                    ga.check_existing((U1, U2), genuine_factory(), GATE, ARTIFACT, chain_id=other)
                self.assertEqual(cm.exception.code, 4, other)

    def test_log_block_hash_must_be_canonical_on_both(self):
        w = world()                                   # both endpoints agree, the log's own blockHash does not
        for u in (U1, U2):
            w[u]["h40"] = "0x" + "41" * 32
        self.refused(w)
        for u in (U1, U2):                            # one endpoint has another hash for block 40
            w = world()
            w[u]["h40"] = "0x" + "41" * 32
            self.refused(w)
        w = world()                                   # block 40 missing on one endpoint
        w[U2]["h40"] = None
        self.refused(w)

    def test_hash_at_B_reread_at_the_end(self):
        for u in (U1, U2):
            w = world()
            w[u]["later"] = "0x" + "ac" * 32
            self.refused(w)
        _, seen = run(world())
        last = [(u, m, p) for u, m, p in seen][-2:]
        self.assertEqual([(m, p[0]) for _, m, p in last], [("eth_getBlockByNumber", hex(100))] * 2)

    def test_chain_ids_must_agree_and_be_strict(self):
        for a, b in (("0x7a69", "0x1"), ("0x7a69", None), ("0X7a69", "0X7a69"), ("0x", "0x"), (None, None),
                     ("0x" + "1" * 65, "0x" + "1" * 65), (31337, 31337)):
            w = world()
            w[U1]["chain"], w[U2]["chain"] = a, b
            self.refused(w)

    def test_strict_hex(self):
        for head in ("0x-1", "0x 1f", "0x1_0", "0X64", "0x" + "1" * 65, "0x", " 0x64", "0x64 "):
            w = world()
            w[U2]["head"] = head
            with mock.patch("gatemsg.rpc", lambda u, m, p, _f=fake(w, []), _h=head:
                            _h if m == "eth_blockNumber" and u == U2 else _f(u, m, p)), \
                    self.assertRaises(gm.GateError, msg=head) as cm:
                ga.check_existing((U1, U2), genuine_factory(), GATE, ARTIFACT, chain_id=CHAIN)
            self.assertEqual(cm.exception.code, 4, head)
        for field, val in (("blockHash", "0x" + "40" * 31), ("transactionHash", "0x" + "70" * 33), ("logIndex", "0x"),
                           ("logIndex", "0x-1"), ("blockNumber", "0x2_8"), ("data", "0x123"), ("data", "11"),
                           ("address", "0x" + "fa" * 21), ("blockHash", 5)):
            w = world()
            for u in (U1, U2):
                w[u]["logs"][0][field] = val
            self.refused(w)

    def test_far_behind_head_still_reads_at_lower_block(self):
        w = world()
        w[U2]["head"] = 41
        _, seen = run(w)
        self.assertEqual({p[0] for _, m, p in seen if m == "eth_getBlockByNumber"}, {hex(41), hex(40)})
        w[U2]["head"] = 39                       # B before the deployment log: refused
        self.refused(w)

    def test_check_existing_refuses_non_clone(self):
        g = world()[U1]["codes"][GATE]
        other = "0x" + ga.clone_runtime(ga.logic_address(genuine_factory()) ^ 1).hex()
        for bad in ("0x", other, g + "00", g[:-2], "0x60006000", None, 7):
            for u in (U1, U2):
                w = world()
                w[u]["codes"][GATE] = bad
                self.refused(w)

    def test_refuses_fake_factory_or_deployer_code(self):
        fac = genuine_factory()
        for addr in (fac, DEPLOYER):
            good = world()[U1]["codes"][addr]
            for bad in ("0x", good[:-2] + "00", good + "00"):
                for u in (U1, U2):
                    w = world()
                    w[u]["codes"][addr] = bad
                    self.refused(w)
        w = world()        # factory code with another LOGIC
        w[U1]["codes"][fac] = ga._artifact(ARTIFACT)[1](ga.logic_address(fac) ^ 1)
        self.refused(w)

    def test_caller_skipping_check_factory_is_still_refused(self):
        w = world()
        f = genuine_factory() ^ 1
        logic = ga.logic_address(f)
        for e in w.values():          # a world fully consistent for the wrong factory
            e["codes"] = {DEPLOYER: ga.DEPLOYER_CODE, f: ga._artifact(ARTIFACT)[1](logic),
                          GATE: "0x" + ga.clone_runtime(logic).hex()}
            e["logs"] = [dict(e["logs"][0], address="0x%040x" % f)]
        self.refused(w, factory=f)

    def test_check_existing_refuses_clone_without_GateDeployed(self):
        fac = genuine_factory()

        def variants(log):
            yield None
            yield dict(log, address="0x%040x" % (fac ^ 1))                    # emitted by another contract
            yield dict(log, topics=[log["topics"][0], "0x%064x" % (GATE ^ 1)])  # another gate
            yield dict(log, topics=["0x" + "00" * 32, log["topics"][1]])        # another event
            yield dict(log, topics=log["topics"][:1])
            yield dict(log, topics=log["topics"] + ["0x" + "00" * 32])          # more topics than GateDeployed has
            yield dict(log, removed=True)                                       # reorged away
            yield dict(log, blockNumber=hex(101))                               # after B
        for u in (U1, U2):
            for v in variants(world()[u]["logs"][0]):
                w = world()
                w[u]["logs"] = [] if v is None else [v]
                self.refused(w)
            w = world()
            w[u]["logs"] = None
            self.refused(w)

    def test_extra_topic_log_never_matches(self):
        w = world()
        log = w[U1]["logs"][0]
        for u in (U1, U2):
            w[u]["logs"] = [dict(log, topics=log["topics"] + ["0x" + "00" * 32])]
        self.refused(w)

    def test_logs_matched_locally_when_endpoint_ignores_filter(self):
        w = world()
        log = w[U1]["logs"][0]
        noise = [dict(log, topics=[log["topics"][0], "0x%064x" % (GATE ^ 1)]), dict(log, topics=log["topics"][:1]),
                 dict(log, address="0x%040x" % (genuine_factory() ^ 1))]
        for u in (U1, U2):                        # the endpoint returns every log, filter ignored
            w[u]["logs"] = noise + [dict(log)]
        run(w)
        for u in (U1, U2):
            w[u]["logs"] = list(noise)
        self.refused(w)

    def test_endpoints_disagree_on_log(self):
        for field, val in (("transactionHash", "0x" + "71" * 32), ("logIndex", "0x2"), ("data", "0x" + "12" * 32),
                           ("blockNumber", hex(41))):
            w = world()
            w[U2]["logs"][0][field] = val
            self.refused(w)

    def test_two_endpoints_differing_in_block_hash(self):
        w = world()
        w[U2]["hash"] = "0x" + "ac" * 32
        self.refused(w)
        for h in (None, "0x", 5):
            w = world()
            w[U1]["hash"] = w[U2]["hash"] = h
            self.refused(w)

    def test_malformed_replies_refused(self):
        for head in ("zz", "64", None, 100):
            def rpc(url, method, params, _f=fake(world(), []), _h=head):
                return _h if method == "eth_blockNumber" and url == U1 else _f(url, method, params)
            with mock.patch("gatemsg.rpc", rpc), self.assertRaises(gm.GateError) as cm:
                ga.check_existing((U1, U2), genuine_factory(), GATE, ARTIFACT, chain_id=CHAIN)
            self.assertEqual(cm.exception.code, 4, head)

        def wrong_block(url, method, params, _f=fake(world(), [])):
            return {"number": "0x1", "hash": "0x" + "ab" * 32} if method == "eth_getBlockByNumber" else _f(url, method, params)
        with mock.patch("gatemsg.rpc", wrong_block), self.assertRaises(gm.GateError) as cm:
            ga.check_existing((U1, U2), genuine_factory(), GATE, ARTIFACT, chain_id=CHAIN)
        self.assertEqual(cm.exception.code, 4)
        w = world()
        del w[U1]["logs"][0]["logIndex"]
        self.refused(w)

    def test_same_endpoint_refused(self):
        for a, b in (("http://one.invalid", "http://one.invalid"), ("http://ONE.invalid", "http://one.invalid:80/x"),
                     ("https://one.invalid/a", "https://One.Invalid:443/b"), ("http://one.invalid:8545/a", "http://one.invalid:8545/b"),
                     ("http://one.invalid:8545", "https://one.invalid:8545"), ("http://one.invalid:443", "https://one.invalid")):
            w = {a: world()[U1], b: world()[U2]}
            self.refused(w, urls=(a, b))
        self.refused(world(), urls=(U1,))
        w = {"http://one.invalid:x": world()[U1], U2: world()[U2]}
        self.refused(w, urls=("http://one.invalid:x", U2))

    def test_bad_address_or_artifact_is_usage_error(self):
        self.refused(world(), code=2, gate=1 << 160)
        with mock.patch("gatemsg.rpc", fake(world(), [])), self.assertRaises(gm.GateError) as cm:
            ga.check_existing((U1, U2), genuine_factory(), GATE, "/nonexistent/PQGateFactory.json", chain_id=CHAIN)
        self.assertEqual(cm.exception.code, 2)


# ---------------------------------------------------------------- gatemsg.rpc transport (reopened for GV-10)

class _H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.server.hits += 1
        mode = self.server.mode
        ok = b'{"jsonrpc": "2.0", "id": 1, "result": "0x7a69"}'
        if mode == "truncated":
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(b'{"jsonrpc"')
        elif mode == "badstatus":
            self.wfile.write(b"HELLO THERE\r\n\r\n")
        elif mode.startswith("redirect"):
            self.send_response(int(mode.split()[1]))
            self.send_header("Location", self.server.target)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif mode in ("big", "deep", "ok", "drip", "headdrip"):
            body = {"ok": ok, "big": b'{"jsonrpc": "2.0", "id": 1, "result": "0x' + b"0" * (gm._RPC_MAX_BYTES) + b'"}',
                    "deep": b"[" * 100000 + b"]" * 100000, "drip": ok, "headdrip": ok}[mode]
            if mode == "headdrip":
                for c in b"HTTP/1.0 200 OK\r\nX-Slow: " + b"a" * 40:
                    self.wfile.write(bytes([c]))
                    self.wfile.flush()
                    time.sleep(0.1)
                self.wfile.write(b"\r\n\r\n" + body)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if mode == "drip":
                for c in body:
                    self.wfile.write(bytes([c]))
                    self.wfile.flush()
                    time.sleep(0.1)
            else:
                self.wfile.write(body)
        self.close_connection = True


class _Srv:
    def __init__(self, mode="ok"):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.httpd.daemon_threads = True
        self.httpd.mode, self.httpd.hits, self.httpd.target = mode, 0, None
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, args=(0.05,), daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Transport(unittest.TestCase):
    def setUp(self):
        self.s, self.t = _Srv(), _Srv()

    def tearDown(self):
        self.s.close()
        self.t.close()

    def code(self, url=None):
        with self.assertRaises(gm.GateError) as cm:
            gm.rpc(url or self.s.url, "eth_chainId", [])
        return cm.exception.code

    def test_ok(self):
        self.assertEqual(gm.rpc(self.s.url, "eth_chainId", []), "0x7a69")

    def test_truncated_body_or_bad_status_line_is_4(self):
        for mode in ("truncated", "badstatus"):
            self.s.httpd.mode = mode
            self.assertEqual(self.code(), 4, mode)

    def test_any_redirect_is_4_and_not_followed(self):
        self.s.httpd.target = self.t.url
        for c in (301, 302, 303, 307, 308):
            self.s.httpd.mode = f"redirect {c}"
            self.assertEqual(self.code(), 4, c)
        self.assertEqual(self.t.httpd.hits, 0)

    def test_oversize_and_deeply_nested_replies_are_4(self):
        for mode in ("big", "deep"):
            self.s.httpd.mode = mode
            self.assertEqual(self.code(), 4, mode)

    def test_drip_hits_overall_deadline(self):
        for mode in ("drip", "headdrip"):        # body or headers one byte per 0.1 s, never idle for a socket timeout
            self.s.httpd.mode = mode
            with mock.patch.object(gm, "_RPC_DEADLINE", 1.0):
                t0 = time.monotonic()
                self.assertEqual(self.code(), 4, mode)
                self.assertLess(time.monotonic() - t0, 2.5, mode)

    def test_proxy_settings_ignored(self):
        env = {"http_proxy": self.t.url, "HTTP_PROXY": self.t.url, "https_proxy": self.t.url, "no_proxy": "", "NO_PROXY": ""}
        with mock.patch.dict(os.environ, env), mock.patch.object(urllib.request, "_opener", None):
            self.assertEqual(gm.rpc(self.s.url, "eth_chainId", []), "0x7a69")
            self.assertEqual(self.code("http://one.invalid"), 4)     # not sent to the proxy
        self.assertEqual(self.t.httpd.hits, 0)


# ---------------------------------------------------------------- anvil (PQGATE_ANVIL=1)

RECORDED = [   # (factory, init_hash, gate) printed by the anvil run of 7 December (factory of the GV-01 artifact)
    (0xd43b611386841f0f017dcb9b6dee3b9cf84c28c7, "5121891800ac2d4ae8007660c10ae400839d45b19a7831e5bf5d917c3115b3f3",
     0x7a94e670eeb97c3aa23db2f04e2dc2a2fa5a2b5d),
    (0xd43b611386841f0f017dcb9b6dee3b9cf84c28c7, "683a942b3bd79f0771c454976310d5d099273d57452afa5b3a8bf269cea3ab1e",
     0x974d3cf7f28e774fc5ee3c701c93378e0d1d8f53),
]


@unittest.skipUnless(os.environ.get("PQGATE_ANVIL") == "1", "anvil test: set PQGATE_ANVIL=1 (starts anvil on 127.0.0.1)")
class Anvil(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        cls.url = f"http://127.0.0.1:{port}"
        cls.url2 = f"http://localhost:{port}"     # a second endpoint name for the same node
        cls.anvil = subprocess.Popen(["anvil", "--host", "127.0.0.1", "--port", str(port), "--silent"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(300):
            try:
                cls.chain = int(cls.raw("eth_chainId"), 16)
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("anvil did not start")
        cls.frm = cls.raw("eth_accounts")[0]

    @classmethod
    def tearDownClass(cls):
        cls.anvil.terminate()
        cls.anvil.wait()

    @classmethod
    def raw(cls, method, *params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(cls.url, body, {"Content-Type": "application/json"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req) as r:
            reply = json.load(r)
        if "error" in reply:
            raise AssertionError(f"{method}: {reply['error']}")
        return reply["result"]

    def send(self, to, data):
        tx = self.raw("eth_sendTransaction", {"from": self.frm, "to": "0x%040x" % to, "data": "0x" + data.hex(),
                                              "gas": hex(30_000_000)})
        for _ in range(300):
            r = self.raw("eth_getTransactionReceipt", tx)
            if r:
                self.assertEqual(r["status"], "0x1", "transaction reverted")
                return r
            time.sleep(0.05)
        raise AssertionError("no receipt")

    def call(self, to, data):
        return bytes.fromhex(self.raw("eth_call", {"to": "0x%040x" % to, "data": "0x" + data.hex()}, "latest")[2:])

    def test_predict_equals_factory_100_inits(self):
        self.assertNotEqual(self.raw("eth_getCode", "0x%040x" % DEPLOYER, "latest"), "0x",
                            "no keyless deterministic deployer on this anvil")
        F = genuine_factory()
        with open(ARTIFACT) as f:
            code = bytes.fromhex(json.load(f)["bytecode"]["object"][2:])
        self.send(DEPLOYER, gm.FACTORY_DEPLOYER_SALT + code)
        self.assertNotEqual(self.raw("eth_getCode", "0x%040x" % F, "latest"), "0x", "factory not at its address")
        ga.check_factory(F, ARTIFACT)
        logic = int.from_bytes(self.call(F, gm.selector("LOGIC()")), "big")
        self.assertEqual(logic, ga.logic_address(F), "LOGIC is not the factory's CREATE at nonce 1")

        sel = gm.selector(f"predict({gm._INIT},bytes32)")
        rec = []
        for i in range(100):
            n = R.randint(1, 16)
            keys = tuple(bytes.fromhex("0000000600000003") + R.randbytes(48) for _ in range(n))
            init = gm.GateInit(R.getrandbits(160), R.randint(0, 255), R.getrandbits(32), R.getrandbits(32), keys)
            salt = R.randbytes(32)
            h = gm.init_hash(salt, init)
            onchain = int.from_bytes(self.call(F, sel + gm.abi_encode([gm._INIT, "bytes32"], [gm._init(init), salt])), "big")
            self.assertEqual(ga.predict(F, h), onchain, f"init {i}")
            if i < 2:
                rec.append((F, h.hex(), onchain))
        print("\nRECORDED =", [("0x%040x" % f, h, "0x%040x" % g) for f, h, g in rec], file=sys.stderr)

        # one real gate (1-of-1, GV-26 test key 0, pop at leaf 0): clone bytes, GateDeployed, check_existing
        import leg2
        with open(os.path.join(ROOT, "test", "fixtures", "gate-keys.json")) as f:
            k = json.load(f)["keys"][0]
        pk, T = bytes.fromhex(k["publicKey"][2:]), [bytes.fromhex(t[2:]) for t in k["tree"]]
        init = gm.GateInit(0, 1, 3 * 86400, 0, (pk,))
        salt = R.randbytes(32)
        gate = ga.predict(F, gm.init_hash(salt, init))
        pop = leg2.lms_sign(bytes.fromhex(k["seed"][2:]), bytes.fromhex(k["I"][2:]), 0, 6, 3, bytes(32),
                            gm.pop_message(self.chain, gate, 0, pk), T)
        self.send(F, gm.deploy_calldata(init, salt, [pop]))
        self.assertEqual(self.raw("eth_getCode", "0x%040x" % gate, "latest"), "0x" + ga.clone_runtime(logic).hex(),
                         "deployed clone differs from clone_runtime(logic_address(factory))")
        self.assertEqual(ga.check_existing((self.url, self.url2), F, gate, ARTIFACT, chain_id=self.chain)[0], logic)
        with self.assertRaises(gm.GateError) as cm:          # the logic itself is not a clone
            ga.check_existing((self.url, self.url2), F, logic, ARTIFACT, chain_id=self.chain)
        self.assertEqual(cm.exception.code, 4)
        # a byte-identical clone of the logic made by someone else, not by the factory: no GateDeployed log
        self.send(DEPLOYER, bytes(32) + ga.clone_init_code(logic))
        other = vaultaddr.create2(DEPLOYER, bytes(32), ga.clone_init_code(logic))
        self.assertEqual(self.raw("eth_getCode", "0x%040x" % other, "latest"), "0x" + ga.clone_runtime(logic).hex())
        with self.assertRaises(gm.GateError) as cm:
            ga.check_existing((self.url, self.url2), F, other, ARTIFACT, chain_id=self.chain)
        self.assertEqual(cm.exception.code, 4)


if __name__ == "__main__":
    unittest.main()
