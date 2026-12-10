# SPDX-License-Identifier: Apache-2.0
"""ecrecover: public-key recovery checked against the EIP-155 example and the test's own signer. No network.

EIP-155 vector: https://eips.ethereum.org/EIPS/eip-155 (signing hash, v, r, s as printed there). The page
prints no sender address, so the test derives it from the example's private key with the test's own signer.
All keys below are made up.
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "exposure-scanner"))

import unittest

import classify
import ecrecover

# ---------------------------------------------------------------- a signer of the test's own (affine secp256k1)
P = 2 ** 256 - 2 ** 32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return x, (lam * (a[0] - x) - a[1]) % P


def _mul(k, pt=G):
    out = None
    while k:
        if k & 1:
            out = _add(out, pt)
        pt, k = _add(pt, pt), k >> 1
    return out


def address_of(key):
    x, y = _mul(key)
    return "0x" + classify.keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[12:].hex()


def sign(key, h):
    """-> (recovery id 0/1, r, s); nonce from SHA-256 of key and hash (test only)."""
    k = int.from_bytes(hashlib.sha256(key.to_bytes(32, "big") + h).digest(), "big") % N or 1
    rx, ry = _mul(k)
    assert rx < N
    s = pow(k, -1, N) * (int.from_bytes(h, "big") + rx * key) % N
    return ry & 1, rx, s


KEYS = [int.from_bytes(hashlib.sha256(b"made-up key %d" % i).digest(), "big") % N for i in range(50)]



class TestEcrecover(unittest.TestCase):
    def test_eip155_vector(self):
        signing_data = bytes.fromhex("ec098504a817c800825208943535353535353535353535353535353535353535"
                                     "880de0b6b3a764000080018080")
        h = bytes.fromhex("daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53")
        self.assertEqual(ecrecover.keccak256(signing_data), h)
        v, chain_id = 37, 1
        r = 18515461264373351373200002665853028612451056578545711640558177340181847433846
        s = 46948507304638947509940763649030358759909902576025900602547168820602576006531
        # the printed signed transaction carries the same r and s in hex
        self.assertEqual(r, 0x28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276)
        self.assertEqual(s, 0x67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83)
        sender = address_of(int("46" * 32, 16))
        self.assertEqual(sender, "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f")
        self.assertEqual(ecrecover.recover_address(h, v - 35 - 2 * chain_id, r, s), sender)

    def test_roundtrip_random(self):
        for i, key in enumerate(KEYS):
            h = hashlib.sha256(b"message %d" % i).digest()
            v, r, s = sign(key, h)
            self.assertEqual(ecrecover.recover_address(h, v, r, s), address_of(key))
            x, y = _mul(key)
            self.assertEqual(ecrecover.recover_pubkey(h, v, r, s), x.to_bytes(32, "big") + y.to_bytes(32, "big"))

    def test_high_s_recovers_same_address(self):
        """High s is accepted as the EVM precompile accepts it (Safe adds no check): (v ^ 1, r, n - s) gives the same key."""
        h = b"\x42" * 32
        v, r, s = sign(KEYS[0], h)
        self.assertEqual(ecrecover.recover_address(h, v ^ 1, r, N - s), address_of(KEYS[0]))

    def test_invalid_inputs(self):
        h = b"\x42" * 32
        v, r, s = sign(KEYS[1], h)
        rec = ecrecover.recover_address
        self.assertIsNone(rec(h, v, 0, s))
        self.assertIsNone(rec(h, v, r, 0))
        self.assertIsNone(rec(h, v, N, s))
        self.assertIsNone(rec(h, v, r, N))
        self.assertIsNone(rec(h, v, r, N + 5))
        self.assertIsNone(rec(h, v, -r, s))
        for bad_v in (2, 27, 28, -1, True):
            self.assertIsNone(rec(h, bad_v, r, s))
        self.assertIsNone(rec(h[:31], v, r, s))
        self.assertIsNone(rec("42" * 32, v, r, s))
        self.assertIsNone(rec(h, v, float(r), s))
        # x not on the curve: the first x with x^3 + 7 a non-residue mod p
        x = next(x for x in range(1, 100) if pow((x ** 3 + 7) % P, (P - 1) // 2, P) != 1)
        self.assertIsNone(rec(h, 0, x, s))
        self.assertIsNone(ecrecover.recover_pubkey(h, 0, x, s))
        # point at infinity: R = kG, s, and e = s*k (mod n) make sR - eG = 0
        k, s2 = 7, 11
        rx, ry = _mul(k)
        e = s2 * k % N
        self.assertIsNone(rec(e.to_bytes(32, "big"), ry & 1, rx, s2))

    def test_one_keccak(self):
        self.assertIs(classify.keccak256, ecrecover.keccak256)
        self.assertEqual(ecrecover.keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_ecrecover_imports_no_project_module(self):
        with open(ecrecover.__file__) as f:
            src = f.read()
        imported = {line.split()[1].split(".")[0] for line in src.splitlines()
                    if line.startswith(("import ", "from "))}
        self.assertTrue(imported <= set(sys.stdlib_module_names), imported)


if __name__ == "__main__":
    unittest.main()
