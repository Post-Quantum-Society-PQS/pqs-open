# SPDX-License-Identifier: Apache-2.0
"""Offline tests for btc.py: python3 -m unittest. No network."""
import io
import struct
import unittest
import zlib

import btc


class Addresses(unittest.TestCase):
    def test_types_from_format(self):
        cases = {"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": "P2PKH",
                 "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy": "P2SH",
                 "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4": "P2WPKH",
                 "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4": "P2WPKH",
                 "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3": "P2WSH",
                 "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0": "P2TR"}
        for addr, kind in cases.items():
            self.assertEqual(btc.addr_type(addr), kind, addr)

    def test_invalid_addresses_are_rejected(self):
        bad = ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",                       # checksum
               "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",               # checksum
               "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",  # v1 with bech32, not bech32m
               "0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "bitcoincash:qpnrayau0ax6", "",
               "../../etc/passwd", "LTC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KGMN4N9"]
        for addr in bad:
            with self.assertRaises(ValueError, msg=addr):
                btc.addr_type(addr)

    def test_classes(self):
        self.assertEqual(btc.classify("P2TR", 0), (btc.VISIBLE, "taproot"))
        self.assertEqual(btc.classify("P2WPKH", 3), (btc.VISIBLE, "spent-from reuse"))
        self.assertEqual(btc.classify("P2SH", 0), (btc.HIDDEN, None))
        self.assertNotIn("safe", (btc.VISIBLE + btc.HIDDEN).lower())


P2PKH, P2SH = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
P2WPKH = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
P2TR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
STATS = {P2PKH: (10 * 10 ** 8, 4 * 10 ** 8, 2), P2SH: (5 * 10 ** 8, 0, 0),
         P2WPKH: (10 ** 8, 0, 0), P2TR: (2 * 10 ** 8, 0, 0)}


def fake_get(log, down=()):
    def get(url):
        log.append(url)
        if any(url.startswith(d) for d in down):
            raise OSError("down")
        if url.endswith("/blocks/tip/height"):
            return 900000
        funded, spent, count = STATS[url.rsplit("/", 1)[1]]
        return {"chain_stats": {"funded_txo_sum": funded, "spent_txo_sum": spent,
                                "spent_txo_count": count, "funded_txo_count": 1}}
    return get


class Scan(unittest.TestCase):
    def test_holder_totals_split_by_cause(self):
        log = []
        api = btc.Esplora(apis=["a"], pause=0, get=fake_get(log))
        rows, invalid = btc.scan_holder([P2PKH, P2SH, P2WPKH, P2TR, P2TR, "not-an-address"], api)
        self.assertEqual((len(rows), len(invalid)), (4, 1))
        self.assertFalse(any("not-an-address" in url for url in log))     # never sent to the API
        t = btc.totals(rows)
        self.assertEqual((t["btc"], t["btc_visible"], t["btc_taproot"], t["btc_spent_from"]), (14.0, 8.0, 2.0, 6.0))
        self.assertAlmostEqual(t["share_visible"], 8 / 14)
        self.assertEqual(t["by_type"]["P2SH"], {"addresses": 1, "btc": 5.0, "btc_visible": 0.0})
        self.assertEqual(api.cache["tip_start"], 900000)
        sent = len(log)
        btc.scan_holder([P2PKH], api)
        self.assertEqual(len(log), sent)                                  # cached
        text = btc.markdown({"tip_start": 1, "tip_end": 2, "holders": [{"name": "H", "totals": t}]})
        self.assertIn("| H | 4 | 14.00 | 8.00 | 57.1% | 2.00 | 6.00 | 6.00 |", text)
        self.assertNotIn(P2PKH, text)                                     # no addresses in the summary

    def test_falls_back_to_second_api(self):
        log = []
        api = btc.Esplora(apis=["a", "b"], pause=0, get=fake_get(log, down=("a",)))
        self.assertEqual(api.address(P2SH)["balance_sat"], 5 * 10 ** 8)
        self.assertEqual(api.apis[0], "b")
        with self.assertRaises(RuntimeError):
            btc.Esplora(apis=["a"], pause=0, get=fake_get([], down=("a",))).tip()

    def test_okx_archive_rows(self):
        csv = ("coin,amount\nUSDT,5\nBTC,7.5\n\ncoin,Type,Network,Snapshot Height,address,amount,message\n"
               "BTC,Non Staking,BTC,900,%s,5.0,I am an OKX address,sig,with,commas\n"
               "BTC,Non Staking,BTC,900,%s,2.5,msg\nBTC,Non Staking,OTHERNET,900,0xabc,9,msg\n" % (P2PKH, P2SH)
               + "ETH,Non Staking,ETH,1,0xdef,1,msg\n" * 2500 + "BTC,Non Staking,BTC,900,late,1,msg\n")
        deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
        body = deflate.compress(csv.encode()) + deflate.flush()
        name = b"okx.csv"
        blob = b"PK\x03\x04" + b"\x00" * 22 + struct.pack("<HH", len(name), 0) + name + body

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        rows, total, height = btc.okx_rows("https://example.test/por.zip", open_url=lambda req, timeout: Resp(blob))
        self.assertEqual(rows, [(P2PKH, 5.0), (P2SH, 2.5)])               # stops after the BTC block
        self.assertEqual((total, height), (7.5, "900"))

    def okx_blob(self, csv):
        deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
        name = b"okx.csv"
        return b"PK\x03\x04" + b"\x00" * 22 + struct.pack("<HH", len(name), 0) + name + \
            deflate.compress(csv) + deflate.flush()

    def okx(self, blob, chunk=None):
        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read1(self, n=-1):
                return io.BytesIO.read1(self, n if chunk is None else min(n, chunk))
        return btc.okx_rows("https://example.test/por.zip", open_url=lambda req, timeout: Resp(blob))

    GOOD = ("coin,amount\nBTC,7.5\n" + "BTC,Non Staking,BTC,900,addr,7.5,msg\n"
            + "ETH,Non Staking,ETH,1,0xdef,1,msg\n" * 2100).encode()

    def test_okx_limits_raise_never_partial_rows(self):            # confirm read N4
        from unittest import mock
        blob = self.okx_blob(self.GOOD)
        self.assertEqual(self.okx(blob)[0], [("addr", 7.5)])
        cut = self.okx_blob(self.GOOD[:len(self.GOOD) // 2])             # the stream ends inside the rows after BTC
        with self.assertRaisesRegex(btc.OkxError, "ended before"):
            self.okx(cut)
        with self.assertRaisesRegex(btc.OkxError, "zip header"):
            self.okx(blob[:20])
        for const, value, words in (("OKX_MAX_RAW", 100, "compressed bytes"),
                                    ("OKX_MAX_INFLATED", 1000, "decompressed bytes"),
                                    ("OKX_MAX_PIECE", 1000, "inflates past"),
                                    ("OKX_MAX_LINE", 20, "a line over")):
            with mock.patch.object(btc, const, value), self.assertRaisesRegex(btc.OkxError, words, msg=const):
                self.okx(blob)
        long_line = self.okx_blob(b"BTC,Non Staking,BTC,900," + b"x" * 5000)       # a line that never ends
        with mock.patch.object(btc, "OKX_MAX_LINE", 1000), self.assertRaisesRegex(btc.OkxError, "a line over"):
            self.okx(long_line)
        clock = iter(range(0, 10 ** 6, 400))
        with mock.patch.object(btc.time, "monotonic", lambda: next(clock)), \
                self.assertRaisesRegex(btc.OkxError, "took over"):
            self.okx(blob, chunk=64)


if __name__ == "__main__":
    unittest.main()
