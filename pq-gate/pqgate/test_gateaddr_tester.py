# SPDX-License-Identifier: Apache-2.0
"""Tests of gateaddr (GV-10), written by an AI agent other than the one that wrote it. Standard library only, offline: every endpoint is a small
JSON-RPC server on 127.0.0.1 that this file controls, so the two endpoints can be made to disagree.

Tests named test_limit_* pin what check_existing cannot detect (they pass today and document the limit).
"""
import dataclasses
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gatemsg as gm  # noqa: E402
import gateaddr as ga  # noqa: E402
from keccak import keccak256  # noqa: E402

ARTIFACT = os.path.join(os.path.dirname(HERE), "out", "PQGate.sol", "PQGateFactory.json")
HAS_ARTIFACT = os.path.exists(ARTIFACT)
DEPLOYER = 0x4E59B44847B379578588920CA78FBF26C0B4956C
GATE = 0x00000000000000000000000000000000C0FFEE01
DEPLOY_BLOCK = 40
CHAIN = 31337
_DROP = object()
HASHES = {}            # block hash -> (fork, number), filled as hashes are made: lets the fake answer EIP-1898 reads


def genuine_factory():
    with open(ARTIFACT) as f:
        code = bytes.fromhex(json.load(f)["bytecode"]["object"][2:])
    return int.from_bytes(keccak256(b"\xff" + DEPLOYER.to_bytes(20, "big") + gm.FACTORY_DEPLOYER_SALT
                                    + keccak256(code))[12:], "big")


def factory_runtime(logic):
    """Runtime code of the artifact with every immutable set to `logic`, built here, not with ga._artifact."""
    with open(ARTIFACT) as f:
        d = json.load(f)["deployedBytecode"]
    rt = bytearray.fromhex(d["object"][2:])
    for refs in d["immutableReferences"].values():
        for r in refs:
            rt[r["start"]:r["start"] + r["length"]] = logic.to_bytes(32, "big")
    return "0x" + rt.hex()


def clone_hex(logic):
    return "0x363d3d373d3d3d363d73%040x5af43d82803e903d91602b57fd5bf3" % logic


def chain_hash(n, fork=b"main"):
    h = "0x" + keccak256(fork + n.to_bytes(32, "big")).hex()
    HASHES[h] = (fork, n)
    return h


def honest_state(head=100):
    fac = genuine_factory()
    logic = ga.logic_address(fac)
    log = {"address": "0x%040x" % fac, "topics": [ga.GATE_DEPLOYED, "0x%064x" % GATE], "data": "0x" + "5a" * 32,
           "blockNumber": hex(DEPLOY_BLOCK), "transactionHash": "0x" + "77" * 32, "logIndex": "0x0", "removed": False}
    return {"head": head, "fork": b"main", "chain": CHAIN, "codes": {DEPLOYER: ga.DEPLOYER_CODE,
                                                                     fac: factory_runtime(logic), GATE: clone_hex(logic)},
            "logs": [log], "lie": {}, "mode": None, "calls": [], "pad": None}


class RpcError(Exception):
    pass


def answer(st, method, params):
    if method == "eth_chainId":
        r = hex(st["chain"])
    elif method == "eth_blockNumber":
        r = hex(st["head"])
    elif method == "eth_getBlockByNumber":
        n = int(params[0], 16)
        r = None if n > st["head"] else {"number": hex(n), "hash": chain_hash(n, st["fork"])}
    elif method == "eth_getCode":
        a, at = int(params[0], 16), params[1]
        if type(at) is not dict or at.get("blockHash") not in HASHES:
            raise RpcError("unknown block")
        n = HASHES[at["blockHash"]][1]
        r = st["codes"].get(a, "0x") if (a != GATE or n >= DEPLOY_BLOCK) else "0x"
    elif method == "eth_getLogs":
        to = int(params[0]["toBlock"], 16)
        r = [dict(g, blockHash=g.get("blockHash", chain_hash(int(g["blockNumber"], 16), st["fork"])))
             for g in st["logs"] if int(g["blockNumber"], 16) <= to]
    else:
        r = None
    f = st["lie"].get(method)
    return f(params, r) if f else r


def code_at(p):
    """Block number of an EIP-1898 getCode read."""
    return HASHES[p[1]["blockHash"]][1]


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reply(self, req):
        st = self.server.state
        mode = st["mode"]
        st["calls"].append(req["method"])
        if mode == "hang":
            time.sleep(3)
            return
        if mode == "status500":
            return self._send(500, b"oops", "text/plain")
        if mode == "notjson":
            return self._send(200, b"<html>no</html>", "text/html")
        if mode and mode.startswith("redirect"):
            code, target = mode.split(" ", 2)[1:]
            loc = target + "/?body=" + urllib.parse.quote(json.dumps(req))
            return self._send(int(code), b"", extra=(("Location", loc),))
        if mode == "drip":   # 20 bytes promised, one every 0.25 s: never idle for the socket timeout
            self.send_response(200)
            self.send_header("Content-Length", "20")
            self.end_headers()
            for _ in range(20):
                try:
                    self.wfile.write(b" ")
                    self.wfile.flush()
                except OSError:
                    return
                time.sleep(0.25)
            return
        if mode == "truncated":     # promises 1000 bytes, sends a valid reply's first 10, closes
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(b'{"jsonrpc"')
            self.close_connection = True
            return
        if mode == "badstatus":     # not an HTTP status line
            self.wfile.write(b"HELLO THERE\r\n\r\n")
            self.close_connection = True
            return
        if mode == "rpcerror":
            out = {"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32000, "message": "nope"}}
        else:
            try:
                r = answer(st, req["method"], req["params"])
                out = {"jsonrpc": "2.0", "id": req["id"] if mode != "badid" else 2}
                if r is not _DROP:
                    out["result"] = r
            except RpcError as e:
                out = {"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32001, "message": str(e)}}
        body = json.dumps(out).encode()
        if st["pad"] and req["method"] == "eth_chainId":   # whitespace after the JSON up to exactly `pad` bytes
            body += b" " * (st["pad"] - len(body))
        self._send(200, body)

    def do_POST(self):
        self._reply(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))

    def do_GET(self):   # a redirected request would arrive as GET; the redirecting endpoint put the body in the query
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        self._reply(json.loads(q["body"][0]))


class Server:
    def __init__(self, state):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.httpd.state = state
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, args=(0.05,), daemon=True).start()

    @property
    def state(self):
        return self.httpd.state

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def short_timeouts(deadline=2.0, sock=1):
    return mock.patch.multiple(gm, _RPC_DEADLINE=deadline, _RPC_SOCKET_TIMEOUT=sock)


@unittest.skipUnless(HAS_ARTIFACT, "no forge artifact out/PQGate.sol/PQGateFactory.json")
class Base(unittest.TestCase):
    def setUp(self):
        self.a, self.b = Server(honest_state(105)), Server(honest_state(100))

    def tearDown(self):
        self.a.close()
        self.b.close()

    def check(self, urls=None, gate=GATE, factory=None, chain_id=CHAIN, artifact=ARTIFACT):
        logic, limits = ga.check_existing(urls or (self.a.url, self.b.url), factory or genuine_factory(), gate,
                                          artifact, chain_id=chain_id)
        self.assertEqual(limits, ga.CHECK_EXISTING_LIMITS)
        return logic

    def refused(self, msg="", code=4, **kw):
        with self.assertRaises(gm.GateError, msg=msg) as cm:
            self.check(**kw)
        self.assertEqual(cm.exception.code, code, f"{msg}: {cm.exception}")

    def reset(self):
        for s, h in ((self.a, 105), (self.b, 100)):
            s.httpd.state = honest_state(h)


class OneLiar(Base):
    def test_genuine_passes_over_http(self):
        self.assertEqual(self.check(), ga.logic_address(genuine_factory()))
        self.assertIn("eth_chainId", self.a.state["calls"])

    def lies(self):
        fac = genuine_factory()
        logic = ga.logic_address(fac)
        other = logic ^ (1 << 7)
        code = lambda addr, val: {"eth_getCode": lambda p, r: val if int(p[0], 16) == addr else r}  # noqa: E731
        return {
            "gate code: none": code(GATE, "0x"),
            "gate code: clone of another logic": code(GATE, clone_hex(other)),
            "gate code: clone + byte": code(GATE, clone_hex(logic) + "00"),
            "factory code: other LOGIC": code(fac, factory_runtime(other)),
            "factory code: none": code(fac, "0x"),
            "deployer code: none": code(DEPLOYER, "0x"),
            "deployer code: other": code(DEPLOYER, ga.DEPLOYER_CODE[:-2] + "00"),
            "logic address (factory and clone both for another logic)": {"eth_getCode": lambda p, r: (
                clone_hex(other) if int(p[0], 16) == GATE else factory_runtime(other) if int(p[0], 16) == fac else r)},
            "log: missing": {"eth_getLogs": lambda p, r: []},
            "log: other tx": {"eth_getLogs": lambda p, r: [dict(r[0], transactionHash="0x" + "78" * 32)]},
            "log: other salt": {"eth_getLogs": lambda p, r: [dict(r[0], data="0x" + "5b" * 32)]},
            "log: other block": {"eth_getLogs": lambda p, r: [dict(r[0], blockNumber=hex(41))]},
            "log: other block hash": {"eth_getLogs": lambda p, r: [dict(r[0], blockHash=chain_hash(40, b"x"))]},
            "log: extra copy": {"eth_getLogs": lambda p, r: r + [dict(r[0], logIndex="0x1")]},
            "head: below deployment": {"eth_blockNumber": lambda p, r: hex(DEPLOY_BLOCK - 1)},
            "head: block it does not have": {"eth_blockNumber": lambda p, r: hex(10**6),
                                             "eth_getBlockByNumber": lambda p, r: None},
            "block hash: other fork": {"eth_getBlockByNumber": lambda p, r: dict(r, hash=chain_hash(int(p[0], 16), b"x"))},
            "block: other number": {"eth_getBlockByNumber": lambda p, r: dict(r, number=hex(int(p[0], 16) - 1))},
            "chain id: other": {"eth_chainId": lambda p, r: hex(CHAIN + 1)},
            "code read ignores block (served for a fork hash)": {"eth_getCode": lambda p, r: (
                "0x" if int(p[0], 16) == GATE and HASHES[p[1]["blockHash"]][0] == b"main" else r)},
        }

    def test_one_endpoint_lying_about_each_read_is_4(self):
        for name, lie in self.lies().items():
            for s in (self.a, self.b):
                self.reset()
                s.state["lie"] = lie
                self.refused(f"{name} on {'a' if s is self.a else 'b'}")

    def test_upward_head_lie_is_harmless_not_detected(self):
        # A head a million too high cannot be seen; B is the honest head and the liar must agree at B.
        self.a.state["head"] = 10**6 + 100
        self.check()
        self.a.state["lie"] = {"eth_getCode": lambda p, r: r if code_at(p) == 100 else "0x"}
        self.check()   # only block 100 is read


class ChainId(Base):
    def test_chain_id_argument_must_match_both(self):
        self.refused("argument differs", chain_id=CHAIN + 1)
        for bad in ("0x07a69", "0X7a69", "7a69", 31337, None, "", "0x"):
            for s in (self.a, self.b):
                self.reset()
                s.state["lie"] = {"eth_chainId": lambda p, r, _b=bad: _b}
                if bad == "0x07a69":       # a leading zero is still a quantity of the right value
                    self.check()
                else:
                    self.refused(f"chain id {bad!r}")
        with self.assertRaises(TypeError):     # keyword only, required
            ga.check_existing((self.a.url, self.b.url), genuine_factory(), GATE, ARTIFACT)

    def test_right_chain_id_once_then_another_chain(self):
        # eth_chainId is read once per endpoint; an endpoint that then switches to another chain's data is caught by
        # the block hashes, and one that only changes its later chain-id answers is never asked again (harmless).
        n = {"k": 0}

        def flip(p, r):
            n["k"] += 1
            if n["k"] > 1:
                self.b.state["fork"] = b"other-chain"
            return r if n["k"] == 1 else hex(1)
        self.b.state["lie"] = {"eth_chainId": flip}
        self.check()
        self.assertEqual(self.b.state["calls"].count("eth_chainId"), 1)
        self.reset()

        def switch(p, r):
            self.b.state["fork"] = b"other-chain"
            return r
        self.b.state["lie"] = {"eth_chainId": switch}
        self.refused("switched chain after the chain id")


class Malformed(Base):
    def replies(self):
        return [None, 7, [], {}, "", "0x", "0X64", "64", "0x" + "z" * 4, _DROP, True]

    def test_each_read_malformed_on_one_endpoint_is_4(self):
        for method in ("eth_chainId", "eth_blockNumber", "eth_getBlockByNumber", "eth_getCode", "eth_getLogs"):
            for bad in self.replies():
                for s in (self.a, self.b):
                    self.reset()
                    s.state["lie"] = {method: lambda p, r, _b=bad: _b}
                    self.refused(f"{method} -> {bad!r}")

    def test_odd_length_and_field_level_junk_is_4(self):
        cases = {
            "code odd length": {"eth_getCode": lambda p, r: r + "0" if int(p[0], 16) == GATE else r},
            "hash odd length": {"eth_getBlockByNumber": lambda p, r: dict(r, hash=r["hash"][:-1])},
            "hash null": {"eth_getBlockByNumber": lambda p, r: dict(r, hash=None)},
            "number null": {"eth_getBlockByNumber": lambda p, r: dict(r, number=None)},
            "number 65 digits": {"eth_getBlockByNumber": lambda p, r: dict(r, number="0x" + "0" * 63 + r["number"][2:])},
            "log blockNumber odd junk": {"eth_getLogs": lambda p, r: [dict(r[0], blockNumber="0x2g")]},
            "log blockNumber signed": {"eth_getLogs": lambda p, r: [dict(r[0], blockNumber="0x+28")]},
            "log missing logIndex": {"eth_getLogs": lambda p, r: [{k: v for k, v in r[0].items() if k != "logIndex"}]},
            "log data odd": {"eth_getLogs": lambda p, r: [dict(r[0], data=r[0]["data"] + "0")]},
            "log not a dict": {"eth_getLogs": lambda p, r: ["x"]},
            "log topics null": {"eth_getLogs": lambda p, r: [dict(r[0], topics=None)]},
            "head with space": {"eth_blockNumber": lambda p, r: "0x 64"},
            "head with underscore": {"eth_blockNumber": lambda p, r: "0x6_4"},
        }
        for name, lie in cases.items():
            for s in (self.a, self.b):
                self.reset()
                s.state["lie"] = lie
                self.refused(name)
        self.reset()
        self.a.state["lie"] = self.b.state["lie"] = cases["hash null"]
        self.refused("both hash null")

    def test_transport_faults_are_4(self):
        for mode in ("rpcerror", "status500", "notjson", "badid", "truncated", "badstatus"):
            for s in (self.a, self.b):
                self.reset()
                s.state["mode"] = mode
                self.refused(mode)

    def test_hang_is_4(self):
        with short_timeouts():
            self.b.state["mode"] = "hang"
            self.refused("hang")

    def test_drip_feed_stops_at_the_deadline(self):
        # one byte every 0.25 s for 5 s never trips the 1 s socket timeout; the 2 s overall deadline ends it
        with short_timeouts(2.0, 1):
            self.b.state["mode"] = "drip"
            t = time.monotonic()
            self.refused("drip")
            self.assertLess(time.monotonic() - t, 4.0)

    def test_reply_of_exactly_the_cap_passes_one_byte_over_is_4(self):
        cap = gm._RPC_MAX_BYTES
        self.assertEqual(cap, 8 << 20)
        self.b.state["pad"] = cap
        self.check()
        self.b.state["pad"] = cap + 1
        self.refused("cap + 1")

    def test_closed_port_is_4(self):
        self.b.close()
        self.refused("closed")
        self.b = Server(honest_state(100))   # for tearDown


class Endpoints(Base):
    def test_same_endpoint_in_other_spellings_is_refused(self):
        p = self.a.port
        for u2 in (f"http://127.0.0.1:{p}", f"http://127.0.0.1:{p}/other/path", f"HTTP://127.0.0.1:{p}",
                   f"http://user:pw@127.0.0.1:{p}", f"http://127.0.0.1:{p}?x=1", f"http://127.0.0.1:{p}#f",
                   f"https://127.0.0.1:{p}"):
            self.refused(u2, urls=(self.a.url, u2))
        self.refused("LOCALHOST", urls=(f"http://LOCALHOST:{p}", f"http://localhost:{p}"))
        self.refused("default port", urls=("http://localhost", "http://localhost:80"))
        self.refused("https default port", urls=("https://localhost", "https://localhost:443"))
        self.refused("one url", urls=(self.a.url,))
        self.refused("three urls", urls=(self.a.url, self.b.url, self.b.url))

    def test_limit_aliases_of_one_server_count_as_two(self):
        # Text differs, server is the same: check_existing accepts (listed in CHECK_EXISTING_LIMITS).
        p = self.a.port
        for u2 in (f"http://localhost:{p}", f"http://localhost.:{p}", f"http://127.1:{p}", f"http://2130706433:{p}",
                   f"http://[::ffff:127.0.0.1]:{p}"):
            self.a.state["calls"] = []
            try:
                self.check(urls=(self.a.url, u2))
            except gm.GateError as e:    # name not resolvable here: transport fault, still never genuine
                self.assertEqual(e.code, 4, u2)
                continue
            self.assertEqual(self.a.state["calls"].count("eth_blockNumber"), 2, u2)

    def test_redirects_are_refused_and_not_followed(self):
        for code in (301, 302, 303, 307, 308):
            self.reset()
            self.a.state["mode"] = f"redirect {code} {self.b.url}"
            self.refused(f"{code}")
            self.assertEqual(self.b.state["calls"], [], code)   # the redirect target is never asked

    def test_proxy_in_environment_is_ignored(self):
        proxy = Server(honest_state(100))
        proxy.state["lie"] = {"eth_getCode": lambda p, r: "0x"}
        env = {k: proxy.url for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy",
                                      "ALL_PROXY")}
        env.update(no_proxy="", NO_PROXY="")
        try:
            with mock.patch.dict(os.environ, env):
                self.check()
                self.refused("unreachable hosts through a proxy", urls=("http://one.invalid", "http://two.invalid"))
        finally:
            proxy.close()
        self.assertEqual(proxy.state["calls"], [])

    def test_proxy_set_before_start_is_ignored(self):
        # urllib reads proxy settings when an opener is built (gatemsg builds one at import): start a fresh process
        import subprocess
        proxy = Server(honest_state(100))
        env = dict(os.environ, http_proxy=proxy.url, HTTP_PROXY=proxy.url, no_proxy="", NO_PROXY="")
        code = ("import sys; sys.path.insert(0, %r); import gatemsg as gm\n"
                "try: gm.rpc('http://one.invalid', 'eth_chainId', []); print('ANSWERED')\n"
                "except gm.GateError as e: print('REFUSED', e.code)" % HERE)
        try:
            out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True,
                                 timeout=120).stdout
        finally:
            proxy.close()
        self.assertEqual(out.strip(), "REFUSED 4")
        self.assertEqual(proxy.state["calls"], [])

    def test_non_http_scheme_is_refused(self):
        with self.assertRaises(gm.GateError):
            self.check(urls=("ftp://127.0.0.1:1", self.b.url))


class Heads(Base):
    def test_heads_differ_by_one_and_by_a_million(self):
        for hi in (101, 100 + 10**6):
            self.reset()
            self.a.state["head"] = hi
            self.check()
            self.assertIn("eth_getBlockByNumber", self.a.state["calls"])
        self.reset()
        self.b.state["head"] = DEPLOY_BLOCK          # B = deployment block: passes
        self.check()
        self.reset()
        self.b.state["head"] = DEPLOY_BLOCK - 1      # gate not yet deployed at B
        self.refused("B before deployment")

    def test_reorg_between_reads(self):
        # b reorgs to a fork without the gate during the code reads
        def reorg(st):
            def code(p, r):
                st["fork"] = b"other"
                return "0x" if int(p[0], 16) == GATE else r
            return {"eth_getCode": code}
        self.b.state["lie"] = reorg(self.b.state)
        self.refused("reorg removes gate")
        self.reset()
        self.b.state["fork"] = b"other"            # b already on another fork at B
        self.refused("hash at B differs")

    def test_reorg_between_hash_read_and_log_read(self):
        def at_logs(st):
            def logs(p, r):
                st["fork"] = b"reorged"
                return [dict(g, blockHash=chain_hash(int(g["blockNumber"], 16), b"reorged")) for g in r]
            return {"eth_getLogs": logs}
        for who in ((self.b,), (self.a,), (self.a, self.b)):   # one endpoint, or both
            self.reset()
            for s in who:
                s.state["lie"] = at_logs(s.state)
            self.refused(f"reorg at log read on {len(who)}")

    def test_both_switch_fork_after_hash_read_is_refused(self):
        # codes are read at the agreed hash; the fork switch shows in the final reread of B
        for s in (self.a, self.b):
            st = s.state
            st["lie"] = {"eth_getCode": lambda p, r, _st=st: (_st.update(fork=b"new") or r)}
        self.refused("fork switch after the hash read")

    def test_log_block_hash_right_on_one_endpoint_only(self):
        # both return the same log (main-fork blockHash); b's block 40 hash is another fork's
        self.b.state["lie"] = {"eth_getBlockByNumber": lambda p, r: (
            dict(r, hash=chain_hash(DEPLOY_BLOCK, b"x")) if int(p[0], 16) == DEPLOY_BLOCK else r)}
        self.refused("log block hash on one endpoint only")
        self.reset()                                  # both agree on a log whose blockHash is no block's hash
        fake = chain_hash(DEPLOY_BLOCK, b"invented")
        for s in (self.a, self.b):
            s.state["lie"] = {"eth_getLogs": lambda p, r: [dict(r[0], blockHash=fake)]}
        self.refused("log block hash agreed but not the chain's")


class NotByFactory(Base):
    def both(self, lie):
        self.reset()
        self.a.state["lie"] = self.b.state["lie"] = lie

    def test_clone_not_made_by_factory_or_lookalike_code(self):
        fac, logic = genuine_factory(), ga.logic_address(genuine_factory())
        logs = {
            "no log": lambda p, r: [],
            "log for another gate": lambda p, r: [dict(r[0], topics=[ga.GATE_DEPLOYED, "0x%064x" % (GATE ^ 1)])],
            "log from another address": lambda p, r: [dict(r[0], address="0x%040x" % DEPLOYER)],
            "log with extra topic": lambda p, r: [dict(r[0], topics=r[0]["topics"] + ["0x" + "00" * 32])],
            "log with gate as data, not topic": lambda p, r: [dict(r[0], topics=[ga.GATE_DEPLOYED],
                                                                   data="0x%064x" % GATE)],
            "log of another event": lambda p, r: [dict(r[0], topics=["0x" + keccak256(b"X(address)").hex(),
                                                                     r[0]["topics"][1]])],
            "log after B": lambda p, r: [dict(r[0], blockNumber=hex(101))],
            "log removed": lambda p, r: [dict(r[0], removed=True)],
            "log gate topic not padded": lambda p, r: [dict(r[0], topics=[ga.GATE_DEPLOYED, "0x%040x" % GATE])],
        }
        for name, f in logs.items():
            self.both({"eth_getLogs": f})
            self.refused(name)
        rt = clone_hex(logic)
        for name, code in (("clone + 00", rt + "00"), ("clone + logic code", rt + factory_runtime(logic)[2:]),
                           ("clone minus last byte", rt[:-2]), ("clone head only", rt[:24]),
                           ("init code instead of runtime", "0x" + ga.clone_init_code(logic).hex())):
            self.both({"eth_getCode": lambda p, r, _c=code: _c if int(p[0], 16) == GATE else r})
            self.refused(name)
        self.reset()
        self.refused("gate is the logic", gate=logic)
        self.refused("gate is the factory", gate=fac)
        self.refused("gate is the deployer", gate=DEPLOYER)
        self.refused("no code at gate", gate=GATE ^ 2)

    def test_upper_case_answers_are_fine(self):
        self.both({"eth_getCode": lambda p, r: r.upper().replace("0X", "0x"),
                   "eth_getLogs": lambda p, r: [dict(g, address=g["address"].upper().replace("0X", "0x")) for g in r]})
        self.check()


class Pinned(Base):
    def tampered(self, field, pos):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(ARTIFACT) as f:
            a = json.load(f)
        s = a[field]["object"]
        pos %= len(s)
        a[field]["object"] = s[:pos] + ("0" if s[pos] != "0" else "1") + s[pos + 1:]
        p = os.path.join(d, "PQGateFactory.json")
        with open(p, "w") as f:
            json.dump(a, f)
        return p

    def test_pinned_creation_code_hash(self):
        with open(ARTIFACT) as f:
            code = bytes.fromhex(json.load(f)["bytecode"]["object"][2:])
        self.assertEqual("0x" + keccak256(code).hex(), ga.FACTORY_CREATION_CODE_HASH)
        for pos in (2, 3, 1000, -1):
            p = self.tampered("bytecode", pos)
            with self.assertRaises(gm.GateError) as cm:
                ga.check_factory(genuine_factory(), p)
            self.assertEqual(cm.exception.code, 4, pos)
            self.refused(f"creation byte {pos}", artifact=p)

    def test_runtime_byte_changed_is_refused_by_the_chain_not_the_pin(self):
        # deployedBytecode is not covered by the pin; a changed byte there only refuses more (honest code differs)
        p = self.tampered("deployedBytecode", 200)
        self.assertIsNone(ga.check_factory(genuine_factory(), p))
        self.refused("runtime byte", artifact=p)


class BothLie(Base):
    def test_limit_identical_fabrication_is_accepted(self):
        # Both endpoints invent the same chain: clone code at any address plus an invented GateDeployed log.
        fake_gate = 0x000000000000000000000000000000000000BAD1
        logic = ga.logic_address(genuine_factory())

        def lie(st):
            st["codes"][fake_gate] = clone_hex(logic)
            st["logs"] = [dict(st["logs"][0], topics=[ga.GATE_DEPLOYED, "0x%064x" % fake_gate])]
        lie(self.a.state)
        lie(self.b.state)
        self.assertEqual(self.check(gate=fake_gate), logic)

    def test_identical_lie_about_factory_or_logic_is_still_4(self):
        f = genuine_factory() ^ (1 << 3)
        lf = ga.logic_address(f)
        for s in (self.a, self.b):
            st = s.state
            st["codes"] = {DEPLOYER: ga.DEPLOYER_CODE, f: factory_runtime(lf), GATE: clone_hex(lf)}
            st["logs"] = [dict(st["logs"][0], address="0x%040x" % f)]
        self.refused("wrong factory", factory=f)
        self.reset()
        other = ga.logic_address(genuine_factory()) ^ 1
        for s in (self.a, self.b):
            s.state["codes"][GATE] = clone_hex(other)
            s.state["codes"][genuine_factory()] = factory_runtime(other)
        self.refused("factory code with another LOGIC on both")


class Predict(unittest.TestCase):
    def test_every_settings_field_changes_the_address(self):
        F = 0x00000000000000000000000000000000000F00D1
        k = [bytes.fromhex("0000000600000003") + bytes([i]) * 48 for i in range(3)]
        base = gm.GateInit(0x1111111111111111111111111111111111111111, 2, 3 * 86400, 7 * 86400, tuple(k))
        salt = bytes(range(32))
        flip = bytearray(k[1])
        flip[-1] ^= 1
        variants = {
            "base": (F, salt, base),
            "factory": (F ^ 1, salt, base),
            "salt": (F, salt[:-1] + b"\x20", base),
            "classical": (F, salt, dataclasses.replace(base, classical=base.classical ^ 1)),
            "classical 0": (F, salt, dataclasses.replace(base, classical=0)),
            "threshold": (F, salt, dataclasses.replace(base, threshold=3)),
            "drop_delay": (F, salt, dataclasses.replace(base, drop_delay=base.drop_delay + 1)),
            "hatch_delay": (F, salt, dataclasses.replace(base, hatch_delay=base.hatch_delay + 1)),
            "hatch_delay 0": (F, salt, dataclasses.replace(base, hatch_delay=0)),
            "key byte": (F, salt, dataclasses.replace(base, lms_keys=(k[0], bytes(flip), k[2]))),
            "key order": (F, salt, dataclasses.replace(base, lms_keys=(k[1], k[0], k[2]))),
            "key removed": (F, salt, dataclasses.replace(base, lms_keys=(k[0], k[1]))),
            "key added": (F, salt, dataclasses.replace(base, lms_keys=tuple(k) + (k[0],))),
        }
        addrs = {name: ga.predict(f, gm.init_hash(s, i)) for name, (f, s, i) in variants.items()}
        self.assertEqual(len(set(addrs.values())), len(addrs), addrs)
        # worked out separately: LOGIC is CREATE at nonce 1 (rlp d6 94 ‖ factory ‖ 01), CREATE2 with the clone creation code
        logic = int.from_bytes(keccak256(bytes.fromhex("d694") + F.to_bytes(20, "big") + b"\x01")[12:], "big")
        self.assertEqual(ga.logic_address(F), logic)
        init = bytes.fromhex("3d602d80600a3d3981f3363d3d373d3d3d363d73") + logic.to_bytes(20, "big") \
            + bytes.fromhex("5af43d82803e903d91602b57fd5bf3")
        h = gm.init_hash(salt, base)
        self.assertEqual(addrs["base"], int.from_bytes(keccak256(b"\xff" + F.to_bytes(20, "big") + h
                                                                 + keccak256(init))[12:], "big"))
        self.assertEqual(len(ga.clone_init_code(1)), 55)

    def test_predict_refuses_bad_hash_length(self):
        for h in (b"", bytes(31), bytes(33)):
            with self.assertRaises(ValueError):
                ga.predict(1, h)


if __name__ == "__main__":
    unittest.main()
