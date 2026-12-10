# SPDX-License-Identifier: Apache-2.0
"""Bitcoin additions to the scanner (package B01; index design R-BTC-2 to R-BTC-5, AT-BTC). No network; every key,
address, holder and file below is made up inside this test.

Signature scheme confirmed from (read 7 December 2026):
- https://raw.githubusercontent.com/bitcoin/bips/master/bip-0137.mediawiki  header 27-30 P2PKH uncompressed,
  31-34 P2PKH compressed, 35-38 P2SH-P2WPKH, 39-42 P2WPKH; recId = header - range start; 65 bytes header||r||s.
- https://raw.githubusercontent.com/bitcoin/bitcoin/master/src/common/signmessage.cpp  MessageHash = HashWriter
  << "Bitcoin Signed Message:\\n" << message; src/hash.h HashWriter.GetHash is double SHA-256;
  src/serialize.h writes a std::string as CompactSize length then bytes.
The signer, address encoders and curve code here are the test's own, independent of btc.py and ecrecover.py.
"""
import base64
import hashlib
import os
import sys
import tempfile
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "exposure-scanner"))

import btc  # noqa: E402

P = 2 ** 256 - 2 ** 32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(a, b):                                   # affine, independent of ecrecover's Jacobian code
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P


def _mul(k, pt):
    out = None
    while k:
        if k & 1:
            out = _add(out, pt)
        pt, k = _add(pt, pt), k >> 1
    return out


def sha(b):
    return hashlib.sha256(b).digest()


def h160(b):
    return hashlib.new("ripemd160", sha(b)).digest()


def b58(raw):
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = btc.B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def b58check(payload):
    return b58(payload + sha(sha(payload))[:4])


def bech32(version, program, const, extra=()):
    acc, bits, data = 0, 0, [version]
    for byte in program:
        acc, bits = (acc << 8) | byte, bits + 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    data += list(extra)
    gen = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    chk = 1
    for v in [3, 3, 0, 2, 3] + data + [0] * 6:
        top, chk = chk >> 25, (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    chk ^= const
    return "bc1" + "".join(btc.B32[d] for d in data + [(chk >> 5 * (5 - i)) & 31 for i in range(6)])


D = int.from_bytes(sha(b"made-up test key B01"), "big") % N
PUB = _mul(D, G)
UNC = b"\x04" + PUB[0].to_bytes(32, "big") + PUB[1].to_bytes(32, "big")
COMP = bytes([2 + (PUB[1] & 1)]) + PUB[0].to_bytes(32, "big")
ADDR = {"p2pkh-unc": b58check(b"\x00" + h160(UNC)), "p2pkh": b58check(b"\x00" + h160(COMP)),
        "p2sh-p2wpkh": b58check(b"\x05" + h160(b"\x00\x14" + h160(COMP))),
        "p2wpkh": bech32(0, h160(COMP), 1)}
OFFSET = {"p2pkh-unc": 27, "p2pkh": 31, "p2sh-p2wpkh": 35, "p2wpkh": 39}
OTHER = b58check(b"\x00" + h160(b"\x02" + _mul(D + 1, G)[0].to_bytes(32, "big")))   # a different made-up key
TAPROOT = bech32(1, PUB[0].to_bytes(32, "big"), 0x2bc830a3)
P2WSH = bech32(0, sha(b"made-up script"), 1)
MSG = "I control this made-up address for test B01"


def _checksum(data, const):
    gen = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    chk = 1
    for v in [3, 3, 0, 2, 3] + data + [0] * 6:
        top, chk = chk >> 25, (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    chk ^= const
    return [(chk >> 5 * (5 - i)) & 31 for i in range(6)]


def msg_hash(message):
    m = message.encode()
    assert len(m) < 253
    return sha(sha(b"\x18Bitcoin Signed Message:\n" + bytes([len(m)]) + m))


def sign(message, offset, high_s=False):
    """(header, r, s) with low s by default."""
    z = int.from_bytes(msg_hash(message), "big")
    k = int.from_bytes(sha(b"made-up nonce" + message.encode()), "big") % N
    R = _mul(k, G)
    r, recid = R[0] % N, R[1] & 1
    s = pow(k, -1, N) * (z + r * D) % N
    if (s > N // 2) != high_s:
        s, recid = N - s, recid ^ 1
    return offset + recid, r, s


def b64(header, r, s):
    return base64.b64encode(bytes([header]) + r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()


def stats(sat, spent=0):
    return {"balance_sat": sat, "spent_count": spent, "funded_count": 1}


class CrossCheck(unittest.TestCase):
    def test_api_mismatch_excluded(self):
        a, b, c, d = ADDR["p2pkh"], ADDR["p2wpkh"], ADDR["p2sh-p2wpkh"], ADDR["p2pkh-unc"]
        first = {a: stats(3 * 10 ** 8), b: stats(10 ** 8), c: {}, d: stats(10 ** 8)}
        second = {a: stats(3 * 10 ** 8), b: stats(2 * 10 ** 8), c: {}}     # b differs; c wrong shape; d fails

        def get2(addr):
            return second[addr]                                            # KeyError for d: a failed read
        apis = [first.__getitem__, get2]
        self.assertEqual(btc.cross_check(a, apis), {"match": True, "values": [stats(3 * 10 ** 8)] * 2})
        self.assertEqual(btc.cross_check(b, apis)["match"], False)
        self.assertEqual(btc.cross_check(c, apis), {"match": False, "values": [None, None]})
        self.assertEqual(btc.cross_check(d, apis), {"match": False, "values": [stats(10 ** 8), None]})
        self.assertFalse(btc.cross_check(a, [first.__getitem__])["match"])     # one API is no cross-check
        for wrong in ({}, [], "x", None, {"spent_count": 0, "funded_count": 1}, dict(stats(1), balance_sat="1"),
                      dict(stats(1), balance_sat=1.0), dict(stats(1), spent_count=True), dict(stats(1), balance_sat=-1)):
            self.assertEqual(btc.cross_check(a, [lambda x: wrong] * 2), {"match": False, "values": [None, None]}, wrong)
        rows, invalid = btc.scan_holder([a, b, c, d], cross=apis)
        self.assertEqual(invalid, [])
        self.assertEqual([(r.get("mismatch", False), r.get("unread", False)) for r in rows],
                         [(False, False), (True, False), (False, True), (False, True)])
        t = btc.totals(rows)
        self.assertEqual((t["addresses"], t["btc"], t["addresses_mismatch"], t["addresses_unread"]), (1, 3.0, 1, 2))
        self.assertEqual(set(t["by_type"]), {"P2PKH"})
        rows, _ = btc.scan_holder([a], cross=[first.__getitem__])
        self.assertEqual(btc.totals(rows)["addresses_unread"], 1)
        text = btc.markdown({"tip_start": 1, "tip_end": 2, "holders": [{"name": "H", "totals": t}]})
        self.assertIn("| H | 1 | 3.00 | 0.00 | 0.0% | 0.00 | 0.00 | 3.00 | 1 | 2 |", text)

    def test_reread_at_later_tip(self):
        tip, log = [900000], []

        def get(url):
            log.append(url)
            if url.endswith("/blocks/tip/height"):
                return tip[0]
            if "wrong" in url:
                return {"chain_stats": {"funded_txo_sum": "1"}}
            return {"chain_stats": {"funded_txo_sum": 5, "spent_txo_sum": 0, "spent_txo_count": 0,
                                    "funded_txo_count": 1}}
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cache.json")
            api = btc.Esplora(cache_path=path, apis=["a"], pause=0, get=get)
            self.assertEqual(api.address(ADDR["p2pkh"]), stats(5))
            api.save()
            again = btc.Esplora(cache_path=path, apis=["a"], pause=0, get=get)     # same tip: cached
            self.assertEqual(again.address(ADDR["p2pkh"]), stats(5))
            self.assertEqual(sum("/address/" in u for u in log), 1)
            tip[0] += 1
            later = btc.Esplora(cache_path=path, apis=["a"], pause=0, get=get)     # later tip: read again
            self.assertEqual(later.address(ADDR["p2pkh"]), stats(5))
            self.assertEqual(sum("/address/" in u for u in log), 2)
            self.assertEqual(later.cache["tip_start"], 900001)
            with self.assertRaises(ValueError):
                later.address("wrong")
            self.assertEqual(btc.cross_check("wrong", [later.address] * 2)["values"], [None, None])


class Signatures(unittest.TestCase):
    def test_valid_signature_visible(self):
        for kind, addr in ADDR.items():
            self.assertTrue(btc.verify_message_signature(addr, MSG, b64(*sign(MSG, OFFSET[kind]))), kind)
        long_msg = "made-up " * 40                                        # 320 bytes: 3-byte CompactSize
        m = long_msg.encode()
        z = sha(sha(b"\x18Bitcoin Signed Message:\n" + b"\xfd" + len(m).to_bytes(2, "little") + m))
        self.assertEqual(btc.message_hash(long_msg), z)
        self.assertEqual(btc.message_hash(MSG), msg_hash(MSG))
        rows, _ = btc.scan_holder([ADDR["p2wpkh"]], cross=[lambda a: stats(10 ** 8)] * 2,
                                  signatures={ADDR["p2wpkh"]: (MSG, b64(*sign(MSG, 39)))})
        self.assertEqual((rows[0]["class"], rows[0]["cause"]), (btc.VISIBLE, "published signature"))
        self.assertEqual(btc.totals(rows)["btc_visible"], 1.0)

    def test_invalid_signature_unchanged(self):
        header, r, s = sign(MSG, 31)
        bad = {
            "other address type (P2WPKH header on P2PKH)": (ADDR["p2pkh"], MSG, b64(header + 8, r, s)),
            "uncompressed header on compressed address": (ADDR["p2pkh"], MSG, b64(header - 4, r, s)),
            "P2PKH header on P2WPKH": (ADDR["p2wpkh"], MSG, b64(header, r, s)),
            "P2PKH header on P2SH": (ADDR["p2sh-p2wpkh"], MSG, b64(header, r, s)),
            "malleated s, recid adjusted": (ADDR["p2pkh"], MSG, b64(*sign(MSG, 31, high_s=True))),
            "malleated s only": (ADDR["p2pkh"], MSG, b64(header, r, N - s)),
            "wrong recid": (ADDR["p2pkh"], MSG, b64(31 + (1 - (header - 31)), r, s)),
            "header 26": (ADDR["p2pkh-unc"], MSG, b64(26, r, s)),
            "header 43": (ADDR["p2wpkh"], MSG, b64(43, r, s)),
            "recid 2": (ADDR["p2pkh"], MSG, b64(33, r, s)),
            "other message": (ADDR["p2pkh"], MSG + ".", b64(header, r, s)),
            "other address": (OTHER, MSG, b64(header, r, s)),
            "taproot (not covered)": (TAPROOT, MSG, b64(header, r, s)),
            "P2WSH (not covered)": (P2WSH, MSG, b64(header, r, s)),
            "bad address": ("not-an-address", MSG, b64(header, r, s)),
            "bad base64": (ADDR["p2pkh"], MSG, "!!not base64!!"),
            "64 bytes": (ADDR["p2pkh"], MSG, base64.b64encode(base64.b64decode(b64(header, r, s))[:64]).decode()),
            "66 bytes": (ADDR["p2pkh"], MSG, base64.b64encode(base64.b64decode(b64(header, r, s)) + b"\0").decode()),
            "r zero": (ADDR["p2pkh"], MSG, b64(header, 0, s)),
            "s >= n": (ADDR["p2pkh"], MSG, b64(header, r, N + 1)),
            "not a str": (ADDR["p2pkh"], MSG, None),
            "message not a str": (ADDR["p2pkh"], None, b64(header, r, s)),
        }
        self.assertTrue(btc.verify_message_signature(ADDR["p2pkh"], MSG, b64(header, r, s)))
        for name, args in bad.items():
            self.assertIs(btc.verify_message_signature(*args), False, name)
        rows, _ = btc.scan_holder([ADDR["p2pkh"]], cross=[lambda a: stats(10 ** 8)] * 2,
                                  signatures={ADDR["p2pkh"]: (MSG, b64(header + 8, r, s))})
        self.assertEqual((rows[0]["class"], rows[0]["cause"]), (btc.HIDDEN, None))
        self.assertEqual(btc.totals(rows)["btc_visible"], 0.0)


class Encodings(unittest.TestCase):
    def test_noncanonical_addresses_refused(self):
        sig = b64(*sign(MSG, 31))
        wsig = b64(*sign(MSG, 39))
        self.assertTrue(btc.verify_message_signature(ADDR["p2wpkh"].upper(), MSG, wsig))   # upper case is canonical
        mixed = ADDR["p2wpkh"][:5] + ADDR["p2wpkh"][5:].upper()
        bad = {"extra leading 1": ("1" + ADDR["p2pkh"], sig),
               "bech32 extra zero group": (bech32(0, h160(COMP), 1, extra=[0]), wsig),
               "mixed case": (mixed, wsig),
               "base58 checksum": (b58(b"\x00" + h160(COMP) + b"\0\0\0\0"), sig),
               "not mainnet": (b58check(b"\x6f" + h160(COMP)), sig),
               "bech32 checksum": (ADDR["p2wpkh"][:-1] + ("q" if ADDR["p2wpkh"][-1] != "q" else "p"), wsig),
               "bech32m for version 0": (bech32(0, h160(COMP), 0x2bc830a3), wsig)}
        for name, (addr, signature) in bad.items():
            self.assertIs(btc.verify_message_signature(addr, MSG, signature), False, name)
            with self.assertRaises(ValueError, msg=name):
                btc.addr_type(addr)
        # non-zero padding bits: build directly at the 5-bit level
        prog = h160(COMP)
        acc = int.from_bytes(prog, "big") << 5 | 1                        # 33 groups, last 5 bits are padding
        data = [0] + [(acc >> (5 * i)) & 31 for i in reversed(range(33))]
        addr = "bc1" + "".join(btc.B32[x] for x in data + _checksum(data, 1))
        with self.assertRaises(ValueError):
            btc.addr_type(addr)

    def test_signature_bytes_and_message(self):
        header, r, s = sign(MSG, 31)
        raw = base64.b64decode(b64(header, r, s))
        star = b64(header, r, s)
        self.assertIs(btc.verify_message_signature(ADDR["p2pkh"], MSG, base64.b64encode(raw + b"\x01").decode()), False)
        self.assertIs(btc.verify_message_signature(ADDR["p2pkh"], MSG, star[:10] + "*" + star[10:]), False)
        self.assertIs(btc.verify_message_signature(ADDR["p2pkh"], MSG, star[:10] + "\n" + star[10:]), False)
        self.assertIs(btc.verify_message_signature(ADDR["p2pkh"], "lone \ud800 surrogate", star), False)
        for size in (252, 253, 254, 255, 256, 65535, 65536):
            m = ("x" * size).encode()
            pre = bytes([size]) if size < 253 else (b"\xfd" + size.to_bytes(2, "little") if size < 65536
                                                    else b"\xfe" + size.to_bytes(4, "little"))
            self.assertEqual(btc.message_hash("x" * size), sha(sha(b"\x18Bitcoin Signed Message:\n" + pre + m)), size)
        uni = "Made-up caf\u00e9 \u2713"
        self.assertEqual(btc.message_hash(uni), msg_hash(uni))
        self.assertTrue(btc.verify_message_signature(ADDR["p2pkh"], uni, b64(*sign(uni, 31))))
        self.assertEqual(btc.SIG_HEADERS, {"P2PKH": ((27, False), (31, True)), "P2SH": ((35, True),),
                                           "P2WPKH": ((39, True),)})                     # no Taproot, no P2WSH


class ReserveFile(unittest.TestCase):
    def test_reserve_file_offline(self):
        header, r, s = sign(MSG, 39)
        text = ("coin,amount\nBTC,7.5\n\n"
                "coin,Type,Network,Snapshot Height,address,amount,message,signature,redeem script/ public key\n"
                "BTC,Non Staking,BTC,900,%s,5.0,%s,%s,\n" % (ADDR["p2wpkh"], MSG, b64(header, r, s))
                + "BTC,Non Staking,BTC,900,%s,2.5,\"made-up, quoted\",AAAA,\n" % ADDR["p2pkh"]
                + "BTC,Non Staking,OTHERNET,900,0xabc,9,msg,sig,\nETH,Non Staking,ETH,1,0xdef,1,msg,sig,\n")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "made-up-reserve.csv")
            with open(path, "w") as f:
                f.write(text)
            with mock.patch.object(urllib.request, "urlopen", side_effect=AssertionError("network")):
                rows = btc.read_reserve_file(path)
        self.assertEqual(rows, [
            {"address": ADDR["p2wpkh"], "amount_btc": 5.0, "message": MSG, "signature": b64(header, r, s),
             "snapshot_height": "900"},
            {"address": ADDR["p2pkh"], "amount_btc": 2.5, "message": "made-up, quoted", "signature": "AAAA",
             "snapshot_height": "900"}])
        self.assertTrue(btc.verify_message_signature(rows[0]["address"], rows[0]["message"], rows[0]["signature"]))
        self.assertFalse(btc.verify_message_signature(rows[1]["address"], rows[1]["message"], rows[1]["signature"]))

    def test_holder_record_fields(self):
        rec = btc.holder_record({"name": "Made-up", "source": "list.csv", "list_date": "2026-11-30",
                                 "snapshot_height": "900", "published_btc_total": 10.0,
                                 "published_btc_scanned": 7.5}, tip_start=901, tip_end=903, cap=200)
        self.assertEqual(rec, {"list_source": "list.csv", "list_date": "2026-11-30", "snapshot_height": "900",
                               "tip_start": 901, "tip_end": 903, "cap": 200, "share_of_published_covered": 0.75})
        self.assertIsNone(btc.holder_record({"source": "x"}, 1, 2, 5)["share_of_published_covered"])


if __name__ == "__main__":
    unittest.main()
