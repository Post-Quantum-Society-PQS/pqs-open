#!/usr/bin/env python3
"""Cross-check of the browser signer (liveproof/web, JavaScript) against the project's Python signer, both ways.

  cd pq-gate
  python3 -B liveproof/tests/cross.py [count, default 120]

1. JavaScript signs `count` random messages with four of the gate's test keys; Python (signer/leg2.py) verifies
   each one and makes its own signature of the same message with the same leaf: the bytes must be identical.
   Tampered copies of the JavaScript signatures must be rejected by Python.
2. Python signs `count` random messages with all 20 test keys; JavaScript verifies each one and re-signs it from the
   key's secret: identical bytes again. Tampered copies (flipped byte, cut short, one byte longer, another leaf
   number) must be rejected by JavaScript.
3. The real signer path: a key made by pqgate/keydir.py's KeyDir (its own random secret, state file and journal)
   signs 30 messages through KeyDir.sign; JavaScript must derive the same public key from that secret and produce
   the same 30 signatures byte for byte.
4. The gate's messages and calldata: Python (pqgate/gatemsg.py) and JavaScript (web/gate.js) encode random
   actions; every byte must agree.

Reads pqgate/, signer/ and test/fixtures/ in place and writes nothing into pq-gate/ (python3 -B; scratch files in a temporary folder).
Exit 0 only if every line passes. Unaudited research code, test networks only.
"""
import hashlib
import hmac
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "pqgate"))
import gatemsg as gm  # noqa: E402  (puts signer/ on sys.path)
import keydir  # noqa: E402
import leg2  # noqa: E402

N = int(sys.argv[1]) if len(sys.argv) > 1 else 120
FIXTURE = os.path.join(ROOT, "test", "fixtures", "gate-keys.json")
JS = os.path.join(HERE, "cross_js.mjs")
rnd = random.SystemRandom()
hx = lambda b: "0x" + b.hex()  # noqa: E731
un = lambda s: bytes.fromhex(s[2:])  # noqa: E731
failed = []


def line(ok, text):
    print(("PASS  " if ok else "FAIL  ") + text)
    if not ok:
        failed.append(text)


def node(*args):
    p = subprocess.run(["node", JS, *args], capture_output=True, text=True)
    if p.returncode:
        sys.exit("node failed:\n" + p.stderr)
    return p.stdout


def c_of(seed, ident, q, message):
    """keydir.KeyDir.sign's randomiser, the formula of design section 5.6."""
    return hmac.new(seed, gm.pad32("pq-gate-signer/v1/lms-C") + ident + leg2.u32(q) + message, hashlib.sha256).digest()


def tampered(sig):
    """(name, bytes) of every tamper kind for one signature."""
    i = rnd.randrange(len(sig))
    flip = bytearray(sig)
    flip[i] ^= 1 << rnd.randrange(8)
    q = int.from_bytes(sig[:4], "big")
    other = rnd.choice([x for x in (0, 1, 511, 1023, (q + 1) % 1024) if x != q])
    return [("flipped byte", bytes(flip)), ("cut short", sig[:-rnd.choice((1, 32))]), ("one byte longer", sig + b"\0"),
            ("another leaf number", leg2.u32(other) + sig[4:])]


def main():
    fx = json.load(open(FIXTURE))
    keys = [dict(k, seed_b=un(k["seed"]), I_b=un(k["I"]), T=[un(t) for t in k["tree"]]) for k in fx["keys"]]
    for k in keys:   # the fixture's seed and I are the keydir derivation of its secret
        assert keydir._derive(un(k["secret"])) == (k["seed_b"], k["I_b"])
    tmp = tempfile.mkdtemp(prefix="pqs-liveproof-cross-")
    try:
        # ---------------------------------------------------------- 1. JavaScript signs, Python verifies
        node("sign", FIXTURE, str(N), os.path.join(tmp, "js.json"))
        cases = json.load(open(os.path.join(tmp, "js.json")))
        accepted = same = rejected = tried = 0
        lengths = set()
        for c in cases:
            k, m, sig = keys[c["key"]], un(c["message"]), un(c["sig"])
            lengths.add(len(m))
            accepted += leg2.lms_candidate_root(k["I_b"], 6, 3, m, sig) == (k["T"][1], c["q"])
            same += leg2.lms_sign(k["seed_b"], k["I_b"], c["q"], 6, 3, c_of(k["seed_b"], k["I_b"], c["q"], m), m, k["T"]) == sig
            for _, bad in tampered(sig):
                tried += 1
                r = leg2.lms_candidate_root(k["I_b"], 6, 3, m, bad)
                rejected += r is None or r[0] != k["T"][1]
        line(len(cases) == N and accepted == N, f"JavaScript signs, Python verifies: {accepted}/{N} accepted "
             f"(message lengths {min(lengths)} to {max(lengths)} bytes, {len(lengths)} different)")
        line(same == N, f"JavaScript signature equals Python's own signature of the same message and leaf, byte for byte: {same}/{N}")
        line(rejected == tried, f"tampered JavaScript signatures rejected by Python: {rejected}/{tried}")

        # ---------------------------------------------------------- 2. Python signs, JavaScript verifies
        sigs = []
        for n in range(N):
            k = keys[n % len(keys)]
            m = os.urandom(n if n < 4 else rnd.randrange(400))
            q = rnd.randrange(1024)
            sig = leg2.lms_sign(k["seed_b"], k["I_b"], q, 6, 3, c_of(k["seed_b"], k["I_b"], q, m), m, k["T"])
            good = {"publicKey": k["publicKey"], "message": hx(m), "sig": hx(sig), "expect": True, "q": q}
            if k["index"] < 4:       # JavaScript rebuilds these four keys from their secrets and re-signs
                good["secret"] = k["secret"]
            sigs.append(good)
            for _, bad in tampered(sig):
                sigs.append({"publicKey": k["publicKey"], "message": hx(m), "sig": hx(bad), "expect": False})
            other = bytearray(m or b"\0")
            other[-1] ^= 1
            sigs.append({"publicKey": k["publicKey"], "message": hx(bytes(other)), "sig": hx(sig), "expect": False})
        n_good, n_bad, n_resign = N, 5 * N, sum("secret" in s for s in sigs)

        # ---------------------------------------------------------- 3. the real KeyDir signer
        d = os.path.join(tmp, "key")
        with keydir.KeyDir(d) as kd:
            key = kd.create(6)
            kd.recover()
            secret = open(os.path.join(d, "secret"), "rb").read()
            for n in range(30):
                m = os.urandom(rnd.randrange(1, 300))
                q, sig = kd.sign(m, "pop", None, None, None, None, False, False)
                assert q == n
                sigs.append({"publicKey": key["publicKey"], "message": hx(m), "sig": hx(sig), "expect": True, "q": q,
                             "secret": hx(secret)})
            assert kd.state()["next"] == 30

        # ---------------------------------------------------------- 4. messages and calldata
        abi = []
        addr = lambda: int.from_bytes(os.urandom(20), "big")  # noqa: E731
        a = lambda n: "0x%040x" % n  # noqa: E731
        for n in range(40):
            calls = [gm.Call(addr(), rnd.randrange(1 << rnd.choice((1, 64, 256))), os.urandom(rnd.choice((0, 4, 36, 68, 100, 333))),
                             rnd.randrange(1 << 40)) for _ in range(rnd.randrange(0, 4))]
            lms_keys = tuple(un(keys[(n + j) % 20]["publicKey"]) for j in range(rnd.randrange(1, 4)))
            init = gm.GateInit(addr() if n % 2 else 0, rnd.randrange(1, len(lms_keys) + 1), rnd.randrange(259200, 1 << 32),
                               0 if n % 2 == 0 else rnd.randrange(604800, 1 << 32), lms_keys)
            salt, chain, gate, nonce, deadline, slot = os.urandom(32), rnd.randrange(2, 1 << 64), addr(), rnd.randrange(1 << 64), \
                rnd.randrange(1 << 64), rnd.randrange(16)
            pops = [os.urandom(2508) for _ in lms_keys]
            ss = [(j, os.urandom(2508)) for j in range(rnd.randrange(1, 3))]
            deploy = gm.deploy_calldata(init, salt, pops)
            abi.append({
                "chainId": str(chain), "gate": a(gate), "slot": slot, "classical": a(init.classical), "threshold": init.threshold,
                "dropDelay": init.drop_delay, "hatchDelay": init.hatch_delay, "lmsKeys": [hx(x) for x in lms_keys],
                "salt": hx(salt), "pops": [hx(x) for x in pops], "nonce": str(nonce), "deadline": str(deadline),
                "calls": [{"target": a(c.target), "value": str(c.value), "data": hx(c.data), "minGas": str(c.min_gas)} for c in calls],
                "sigs": [[j, hx(s)] for j, s in ss],
                "expect": {
                    "pop": hx(gm.pop_message(chain, gate, slot, lms_keys[0])),
                    "action": hx(gm.action_message(chain, gate, init.classical, nonce, deadline, calls)),
                    "execute": hx(gm.execute_calldata(nonce, deadline, calls, ss)),
                    "deploy": hx(deploy),
                    "open": hx(gm.selector(f"open({gm._INIT},bytes32,bytes[])") + deploy[4:]),
                    "predict": hx(gm.selector(f"predict({gm._INIT},bytes32)") + gm.abi_encode([gm._INIT, "bytes32"], [gm._init(init), salt])),
                    "actionView": hx(gm.selector(f"actionMessage({gm._ACTION})") + gm.abi_encode([gm._ACTION], [(nonce, deadline, gm._calls(calls))])),
                }})
        json.dump({"signatures": sigs, "abi": abi}, open(os.path.join(tmp, "py.json"), "w"))
        out = json.loads(node("check", os.path.join(tmp, "py.json")))
        clean = not out["wrong"]
        line(clean and out["accepted"] == n_good + 30, f"Python signs, JavaScript verifies: {out['accepted'] - 30}/{n_good} accepted "
             "(all 20 test keys)")
        line(clean and out["rejected"] == n_bad, f"tampered Python signatures (flipped byte, cut short, one byte longer, another "
             f"leaf number, changed message) rejected by JavaScript: {out['rejected']}/{n_bad}")
        line(clean and out["resigned"] == n_resign + 30, f"JavaScript, from the key's secret alone, reproduces Python's signature byte "
             f"for byte: {out['resigned'] - 30}/{n_resign} (test keys 0 to 3)")
        line(clean and out["resigned"] >= 30 and out["keysFromSecret"] == 5, "the real signer path (pqgate/keydir.py KeyDir.create and "
             "KeyDir.sign, its own random secret): JavaScript derives the same public key and the same 30 signatures, byte for byte")
        line(not out["abiWrong"] and out["abi"] == 7 * len(abi), f"gate messages and calldata, Python gatemsg.py against JavaScript "
             f"gate.js: {out['abi']}/{7 * len(abi)} identical (pop and action messages; execute, deploy, open, predict, "
             "actionMessage calldata)")
        if out["wrong"]:
            print("      wrong cases:", out["wrong"][:20])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("cross-check:", "ALL PASS" if not failed else f"{len(failed)} FAILED")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
