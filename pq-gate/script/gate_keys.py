#!/usr/bin/env python3
"""The 20 precomputed LMS test keys of the gate's tests (LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4).

TEST VALUES ONLY: every secret below is public. Never use these keys for anything real.

  python3 script/gate_keys.py --out test/fixtures/gate-keys.json     write the fixture
  python3 script/gate_keys.py --check test/fixtures/gate-keys.json   regenerate; exit 0 only if byte-identical

secret_i = SHA-256(pad32("pq-gate-test-key") || u32(i)); SEED and I from the secret as design section 5.6;
the trees come from the signer's LMS code (signer/leg2.py), imported, not copied.
Python 3 standard library only.
"""
import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "signer"))
from leg2 import lms_public_key, lms_tree, u32  # noqa: E402

COUNT, LMS_TYPE, OTS_TYPE = 20, 6, 3
NOTE = "TEST VALUES ONLY: never use these keys for anything real"


def pad32(s):
    return s.encode().ljust(32, b"\0")


def sha256(b):
    return hashlib.sha256(b).digest()


def key(i):
    secret = sha256(pad32("pq-gate-test-key") + u32(i))
    seed = sha256(pad32("pq-gate-signer/v1/lms-seed") + secret)
    I = sha256(pad32("pq-gate-signer/v1/lms-id") + secret)[:16]
    T = lms_tree(seed, I, LMS_TYPE, OTS_TYPE)  # T[0] unused (zero), T[1] the root, T[1024 + q] leaf q
    h = lambda b: "0x" + b.hex()  # noqa: E731
    return {"index": i, "secret": h(secret), "seed": h(seed), "I": h(I), "root": h(T[1]),
            "publicKey": h(lms_public_key(LMS_TYPE, OTS_TYPE, I, T[1])), "tree": [h(t) for t in T]}


def fixture():
    doc = {"version": "pq-gate/test-keys/1", "note": NOTE, "lmsType": LMS_TYPE, "otsType": OTS_TYPE,
           "keys": [key(i) for i in range(COUNT)]}
    return (json.dumps(doc, separators=(",", ":")) + "\n").encode()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--out")
    g.add_argument("--check")
    a = ap.parse_args(argv)
    data = fixture()
    if a.out:
        with open(a.out, "wb") as f:
            f.write(data)
        return 0
    with open(a.check, "rb") as f:
        same = f.read() == data
    print("gate-keys: identical" if same else "gate-keys: DIFFERS from a fresh regeneration", file=sys.stderr)
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main())
