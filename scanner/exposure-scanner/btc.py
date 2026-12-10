#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bitcoin holder scan: for each listed address, is a public key visible on chain?

    python3 btc.py Holder=list.txt[@DATE] [...] [--okx ZIP_URL] [--reserve Holder=stored.csv[@DATE]]
                   [--top 200] [--out out]

A list file has one address per line (anything after the address is ignored, # starts a
comment). --okx streams OKX's published proof-of-reserves archive and takes its BTC rows.
--reserve reads a stored copy of a reserve CSV and checks its message signatures (offline).
Every address is read on both keyless Esplora-style APIs (GET only); addresses whose answers
differ are marked and left out of totals. Values in BTC only. Writes <out>/btc_results.json
with address-level detail and <out>/btc_results.md with per-holder totals.
"""
import argparse
import base64
import binascii
import csv
import hashlib
import json
import os
import struct
import sys
import time
import urllib.request
import zlib

import ecrecover
import net

APIS = ["https://mempool.space/api", "https://blockstream.info/api"]
STAT_KEYS = ("balance_sat", "spent_count", "funded_count")
VISIBLE, HIDDEN = "visible key", "hidden key (no key seen on chain)"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            chk ^= g if (top >> i) & 1 else 0
    return chk


def _bech32_encode(version, program, const):
    acc, bits, data = 0, 0, [version]
    for byte in program:
        acc, bits = acc << 8 | byte, bits + 8
        while bits >= 5:
            bits -= 5
            data.append(acc >> bits & 31)
    if bits:
        data.append(acc << (5 - bits) & 31)
    chk = _polymod([3, 3, 0, 2, 3] + data + [0] * 6) ^ const
    return "bc1" + "".join(B32[d] for d in data + [chk >> 5 * (5 - i) & 31 for i in range(6)])


def _b58_encode(raw):
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def addr_decode(addr):
    """(output type, program bytes) from the address format, checksum verified. Raises ValueError if
    invalid. Program: the 20-byte hash for P2PKH, P2SH, P2WPKH; the 32-byte witness program for P2WSH, P2TR."""
    if addr.lower().startswith("bc1"):
        if addr != addr.lower() and addr != addr.upper():
            raise ValueError("mixed case bech32: " + addr)
        low = addr.lower()
        try:
            data = [B32.index(ch) for ch in low[3:]]
        except ValueError:
            raise ValueError("bad bech32 character: " + addr)
        check = _polymod([3, 3, 0, 2, 3] + data)          # hrp "bc" expanded
        if len(data) < 8 or check not in (1, 0x2bc830a3):
            raise ValueError("bad bech32 checksum: " + addr)
        version, bits = data[0], (len(data) - 7) * 5
        size = bits // 8                                   # witness program length in bytes
        acc = 0
        for d in data[1:-6]:
            acc = acc << 5 | d
        program = (acc >> (bits - 8 * size)).to_bytes(size, "big")
        if version == 0 and check == 1 and size in (20, 32):
            kind = "P2WPKH" if size == 20 else "P2WSH"
        elif version == 1 and check == 0x2bc830a3 and size == 32:
            kind = "P2TR"
        else:
            raise ValueError("unsupported witness program: " + addr)
        if _bech32_encode(version, program, check) != low:      # padding of 5 bits or more, or not zero
            raise ValueError("non-canonical bech32: " + addr)
        return kind, program
    try:
        number = 0
        for ch in addr:
            number = number * 58 + B58.index(ch)
        raw = number.to_bytes(25, "big")
    except (ValueError, OverflowError):
        raise ValueError("not a base58 address: " + addr)
    if hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] != raw[21:]:
        raise ValueError("bad base58 checksum: " + addr)
    if raw[0] not in (0x00, 0x05):
        raise ValueError("not a mainnet address: " + addr)
    if _b58_encode(raw) != addr:                                  # extra leading "1"s
        raise ValueError("non-canonical base58: " + addr)
    return ("P2PKH" if raw[0] == 0 else "P2SH"), raw[1:21]


def addr_type(addr):
    """Output type from the address format, checksum verified. Raises ValueError if invalid."""
    return addr_decode(addr)[0]


# ---------------------------------------------------------------- message signatures (R-BTC-3)
# Scheme confirmed 7 December 2026 from:
#   https://raw.githubusercontent.com/bitcoin/bips/master/bip-0137.mediawiki  (header ranges below;
#     recId = header - range start; 65 bytes header || r || s)
#   https://raw.githubusercontent.com/bitcoin/bitcoin/master/src/common/signmessage.cpp  (MessageHash =
#     HashWriter << "Bitcoin Signed Message:\n" << message), src/hash.h (HashWriter.GetHash = double
#     SHA-256), src/serialize.h (a string is written as CompactSize length, then its bytes).
# Covered: P2PKH (uncompressed 27-30, compressed 31-34), P2SH only as P2SH-P2WPKH (35-38), P2WPKH (39-42).
# Not covered, always False: P2TR (BIP-137 has no Taproot form), P2WSH and P2SH multisig (no single key).
# Stricter than Bitcoin Core: high s (s > n/2) is refused as a malleated form; ids 2, 3 are not
# supported by ecrecover.recover_pubkey and give False.
SIG_HEADERS = {"P2PKH": ((27, False), (31, True)), "P2SH": ((35, True),), "P2WPKH": ((39, True),)}


def _compact_size(n):
    if n < 253:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def message_hash(message):
    """Double SHA-256 of the length-prefixed magic and the length-prefixed UTF-8 message."""
    magic, m = b"Bitcoin Signed Message:\n", message.encode("utf-8")
    data = _compact_size(len(magic)) + magic + _compact_size(len(m)) + m
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _hash160(b):
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


def verify_message_signature(address, message, signature_b64):
    """True only if the key recovered from this BIP-137 signature, hashed for the address's own type,
    equals the address. Any other input (wrong type header, malformed, uncovered type) gives False."""
    try:
        if not (isinstance(address, str) and isinstance(message, str) and isinstance(signature_b64, str)):
            return False
        kind, program = addr_decode(address)
        sig = base64.b64decode(signature_b64, validate=True)
        digest = message_hash(message)                     # a lone surrogate raises UnicodeEncodeError here
    except (ValueError, binascii.Error):                   # UnicodeEncodeError is a ValueError
        return False
    if len(sig) != 65:
        return False
    header, r, s = sig[0], int.from_bytes(sig[1:33], "big"), int.from_bytes(sig[33:65], "big")
    for start, compressed in SIG_HEADERS.get(kind, ()):
        if start <= header < start + 4:
            break
    else:
        return False
    if s > ecrecover.N // 2:
        return False
    pub = ecrecover.recover_pubkey(digest, header - start, r, s)
    if pub is None:
        return False
    key = bytes([2 + (pub[63] & 1)]) + pub[:32] if compressed else b"\x04" + pub
    h = _hash160(key)
    if kind == "P2SH":
        h = _hash160(b"\x00\x14" + h)                    # P2SH-P2WPKH redeem script
    return h == program


def classify(kind, spent_count):
    """(class, cause). Taproot outputs carry the key; hashed outputs show it once spent."""
    if kind == "P2TR":
        return VISIBLE, "taproot"
    if spent_count > 0:
        return VISIBLE, "spent-from reuse"
    return HIDDEN, None


def http_get(url):
    return net.fetch(url, timeout=30)                      # probe review P1: no redirect, no proxy, bounded


class Esplora:
    def __init__(self, cache_path=None, apis=None, pause=0.4, get=http_get, log=None):
        self.apis, self.pause, self.get = list(apis or APIS), pause, get
        self.cache_path, self.log, self.requests = cache_path, log or (lambda m: None), 0
        self.cache, self.run_tip = {"tip_start": None, "addresses": {}}, None
        if cache_path and os.path.exists(cache_path):
            with open(cache_path) as f:
                self.cache = json.load(f)

    def _fetch(self, path):
        errors = []
        for _ in range(2 * len(self.apis)):
            if self.requests:
                time.sleep(self.pause)
            self.requests += 1
            try:
                return self.get(self.apis[0] + path)
            except Exception as exc:  # rate limit or outage: try the other API
                errors.append("%s: %s" % (self.apis[0], exc))
                self.log("api failed, rotating: " + errors[-1])
                self.apis.append(self.apis.pop(0))
                time.sleep(self.pause * 5)
        raise RuntimeError("all APIs failed: " + "; ".join(errors[-2:]))

    def tip(self):
        return int(self._fetch("/blocks/tip/height"))

    def address(self, addr):
        """Confirmed-chain stats only: {"balance_sat", "spent_count", "funded_count"}. A cached answer is
        reused only if it was read at this run's tip (R-BTC-2: a mismatch is read again at a later tip).
        ValueError for an answer of the wrong shape."""
        if self.run_tip is None:
            self.run_tip = self.cache["tip_start"] = self.tip()
        hit = self.cache["addresses"].get(addr)
        if not isinstance(hit, dict) or hit.get("tip") != self.run_tip:
            answer = self._fetch("/address/" + addr)
            s = answer.get("chain_stats") if isinstance(answer, dict) else None
            names = ("funded_txo_sum", "spent_txo_sum", "spent_txo_count", "funded_txo_count")
            if not isinstance(s, dict) or not all(_count(s.get(k)) for k in names) \
                    or s["funded_txo_sum"] < s["spent_txo_sum"]:
                raise ValueError("wrong-shaped answer for " + addr)
            hit = self.cache["addresses"][addr] = {
                "balance_sat": s["funded_txo_sum"] - s["spent_txo_sum"],
                "spent_count": s["spent_txo_count"], "funded_count": s["funded_txo_count"], "tip": self.run_tip}
            if self.cache_path and len(self.cache["addresses"]) % 20 == 0:
                self.save()
        return {k: hit[k] for k in STAT_KEYS}

    def save(self):
        if self.cache_path:
            with open(self.cache_path, "w") as f:
                json.dump(self.cache, f)


def cross_check(address, apis):
    """Read one address on every API (callables address -> stats) and compare (R-BTC-2).
    {"match", "values"}: match only if at least two APIs answered and all answers are equal; a failed
    or wrong-shaped read is None in values."""
    values = []
    for get in apis:
        try:
            values.append(_stats(get(address)))           # wrong shape counts as a failed read
        except Exception:  # an API that does not answer cannot confirm the other
            values.append(None)
    return {"match": len(values) >= 2 and None not in values and all(v == values[0] for v in values),
            "values": values}


def _count(x):
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def _stats(v):
    """A stats answer as {"balance_sat", "spent_count", "funded_count"} (non-negative ints), else None."""
    if isinstance(v, dict) and set(v) == set(STAT_KEYS) and all(_count(v[k]) for k in STAT_KEYS):
        return v
    return None


def scan_holder(addresses, api=None, cross=None, signatures=None):
    """Rows and invalid addresses. With `cross` (list of callables) every address is read on each and a
    mismatch marks the row, which totals() leaves out. `signatures`: {address: (message, base64 signature)}
    from a reserve file; a valid one makes an otherwise hidden key visible (R-BTC-3)."""
    rows, invalid = [], []
    for addr in dict.fromkeys(addresses):
        try:
            kind = addr_type(addr)
        except ValueError as exc:
            invalid.append(str(exc))
            continue
        if cross is None:
            stats = api.address(addr)
        else:
            check = cross_check(addr, cross)
            if len(check["values"]) < 2 or None in check["values"]:
                rows.append({"address": addr, "type": kind, "class": None, "cause": "api unread",
                             "unread": True, "values": check["values"]})
                continue
            if not check["match"]:
                rows.append({"address": addr, "type": kind, "class": None, "cause": "api mismatch",
                             "mismatch": True, "values": check["values"]})
                continue
            stats = check["values"][0]
        cls, cause = classify(kind, stats["spent_count"])
        row = {"address": addr, "type": kind, "class": cls, "cause": cause, **stats}
        if signatures and addr in signatures:
            row["signature_verified"] = verify_message_signature(addr, *signatures[addr])
            if row["signature_verified"] and cls == HIDDEN:
                row["class"], row["cause"] = VISIBLE, "published signature"
        rows.append(row)
    return rows, invalid


def totals(rows):
    """Per-holder totals in BTC; rows whose APIs disagreed or failed to answer are counted only in
    addresses_mismatch and addresses_unread."""
    mismatch = sum(1 for r in rows if r.get("mismatch"))
    unread = sum(1 for r in rows if r.get("unread"))
    rows = [r for r in rows if not (r.get("mismatch") or r.get("unread"))]
    btc = lambda sel: sum(r["balance_sat"] for r in rows if sel(r)) / 1e8
    out = {"addresses": len(rows), "btc": btc(lambda r: True),
           "btc_visible": btc(lambda r: r["class"] == VISIBLE),
           "btc_taproot": btc(lambda r: r["cause"] == "taproot"),
           "btc_spent_from": btc(lambda r: r["cause"] == "spent-from reuse"),
           "btc_published_signature": btc(lambda r: r["cause"] == "published signature"),
           "addresses_visible": sum(r["class"] == VISIBLE for r in rows), "addresses_mismatch": mismatch,
           "addresses_unread": unread,
           "by_type": {}}
    out["share_visible"] = out["btc_visible"] / out["btc"] if out["btc"] else None
    for r in rows:
        t = out["by_type"].setdefault(r["type"], {"addresses": 0, "btc": 0.0, "btc_visible": 0.0})
        t["addresses"] += 1
        t["btc"] += r["balance_sat"] / 1e8
        t["btc_visible"] += r["balance_sat"] / 1e8 if r["class"] == VISIBLE else 0
    return out


def read_reserve_file(path):
    """BTC rows of a stored copy of a proof-of-reserves CSV (offline): [{"address", "amount_btc", "message",
    "signature", "snapshot_height"}]. Only sections whose header row names address, amount, message and a
    signature column are read; rows are kept when coin and network (where those columns exist) are BTC.
    # ponytail: column names follow the made-up layout of the tests (one signature column); check them
    # against a real stored copy before a live run. Multisig rows with several signatures are not read.
    """
    out, cols = [], None
    with open(path, newline="", encoding="utf-8") as f:
        for rec in csv.reader(f):
            low = [c.strip().lower() for c in rec]
            if {"address", "amount", "message"} <= set(low) and any("signature" in c for c in low):
                cols = {name: low.index(name) for name in ("address", "amount", "message")}
                cols["signature"] = next(i for i, c in enumerate(low) if "signature" in c)
                for name in ("coin", "network", "snapshot height"):
                    if name in low:
                        cols[name] = low.index(name)
                continue
            if cols is None or len(rec) <= max(cols.values()):
                continue
            if any(rec[cols[n]].strip() != "BTC" for n in ("coin", "network") if n in cols):
                continue
            try:
                amount = float(rec[cols["amount"]])
            except ValueError:
                continue
            out.append({"address": rec[cols["address"]].strip(), "amount_btc": amount,
                        "message": rec[cols["message"]], "signature": rec[cols["signature"]].strip(),
                        "snapshot_height": rec[cols["snapshot height"]].strip() if "snapshot height" in cols
                        else None})
    return out


def holder_record(holder, tip_start, tip_end, cap):
    """R-BTC-4 fields of one holder row."""
    total, scanned = holder.get("published_btc_total"), holder.get("published_btc_scanned")
    return {"list_source": holder.get("source"), "list_date": holder.get("list_date"),
            "snapshot_height": holder.get("snapshot_height"), "tip_start": tip_start, "tip_end": tip_end,
            "cap": cap, "share_of_published_covered": scanned / total if total and scanned is not None else None}


def read_list(path):
    with open(path) as f:
        return [line.split()[0] for line in f if line.strip() and not line.startswith("#")]


# The OKX stream's own limits (probe confirm read N4); hitting one is an error, never partial rows.
OKX_TOTAL_SECONDS = 600          # the whole stream
OKX_MAX_RAW = 256 << 20          # compressed bytes read
OKX_MAX_INFLATED = 1 << 30       # decompressed bytes
OKX_MAX_PIECE = 64 << 20         # decompressed bytes from one compressed chunk
OKX_MAX_LINE = 1 << 20           # one CSV line
OKX_AFTER = 2000                 # non-BTC rows after the BTC block that end it


class OkxError(Exception):
    pass


def okx_rows(url, open_url=None):
    """Stream OKX's proof-of-reserves zip (one large CSV, all coins) and return
    (rows, published BTC total, snapshot height); rows are (address, published BTC amount).
    Stops once the BTC block of rows has passed, so only the start of the file is read. An early end of the
    stream or any OKX_* limit raises OkxError: never partial rows.
    # ponytail: assumes OKX's layout (single deflate member, rows grouped by coin); the
    # published BTC total is returned so the caller can check nothing was missed.
    """
    deadline = time.monotonic() + OKX_TOTAL_SECONDS
    with net.deadline(OKX_TOTAL_SECONDS, net.host(url)):      # the total covers connect and headers too
        return _okx_stream(url, open_url, deadline)


def _okx_stream(url, open_url, deadline):
    rows, total, height, after, tail = [], None, None, 0, b""
    raw = inflated = 0
    resp = net.open_url(url, timeout=60) if open_url is None else \
        open_url(urllib.request.Request(url, headers={"user-agent": net.USER_AGENT}), timeout=60)
    with resp:
        read = getattr(resp, "read1", resp.read)       # read1: returns what has arrived, so the deadline is checked

        def exact(n):
            out = b""
            while len(out) < n:
                if time.monotonic() > deadline:
                    raise OkxError("okx: stream took over %ss" % OKX_TOTAL_SECONDS)
                piece = read(n - len(out))
                if not piece:
                    raise OkxError("okx: stream ended inside the zip header")
                out += piece
            return out
        head = exact(30)
        name_len, extra_len = struct.unpack("<HH", head[26:30])
        exact(name_len + extra_len)
        inflate = zlib.decompressobj(-15)
        while after < OKX_AFTER:
            if time.monotonic() > deadline:
                raise OkxError("okx: stream took over %ss" % OKX_TOTAL_SECONDS)
            chunk = read(1 << 18)
            if time.monotonic() > deadline:
                raise OkxError("okx: stream took over %ss" % OKX_TOTAL_SECONDS)
            if not chunk:
                raise OkxError("okx: stream ended before the BTC block was complete")
            raw += len(chunk)
            if raw > OKX_MAX_RAW:
                raise OkxError("okx: over %d compressed bytes" % OKX_MAX_RAW)
            text = inflate.decompress(chunk, OKX_MAX_PIECE)
            if inflate.unconsumed_tail:
                raise OkxError("okx: one chunk inflates past %d bytes" % OKX_MAX_PIECE)
            inflated += len(text)
            if inflated > OKX_MAX_INFLATED:
                raise OkxError("okx: over %d decompressed bytes" % OKX_MAX_INFLATED)
            lines = (tail + text).split(b"\n")
            tail = lines.pop()
            if len(tail) > OKX_MAX_LINE or any(len(line) > OKX_MAX_LINE for line in lines):
                raise OkxError("okx: a line over %d bytes" % OKX_MAX_LINE)
            for line in lines:
                f = line.decode("utf-8", "replace").strip().split(",", 6)
                if len(f) == 2 and f[0] == "BTC":
                    total = float(f[1])
                elif len(f) >= 6 and f[0] == "BTC" and f[2] == "BTC":
                    rows.append((f[4], float(f[5])))
                    height, after = f[3], 0
                elif len(f) >= 6 and rows:
                    after += 1
                    if after >= OKX_AFTER:
                        break
    return rows, total, height


def markdown(report):
    out = ["Chain tip height %d at start of the run, %d at the end. Confirmed outputs only.\n" % (
        report["tip_start"], report["tip_end"]),
        "| Holder | Addresses scanned | BTC scanned | BTC behind visible keys | Share | of which Taproot "
        "| of which spent-from reuse | BTC behind hidden keys | Left out: APIs differ | Left out: API unread |",
        "|---|---|---|---|---|---|---|---|---|---|"]
    for h in report["holders"]:
        t = h["totals"]
        out.append("| %s | %d | %.2f | %.2f | %s | %.2f | %.2f | %.2f | %d | %d |" % (
            h["name"], t["addresses"], t["btc"], t["btc_visible"],
            "%.1f%%" % (100 * t["share_visible"]) if t["share_visible"] is not None else "n/a",
            t["btc_taproot"], t["btc_spent_from"], t["btc"] - t["btc_visible"],
            t.get("addresses_mismatch", 0), t.get("addresses_unread", 0)))
    out += ["", "| Holder | Output type | Addresses | BTC | BTC behind visible keys |", "|---|---|---|---|---|"]
    for h in report["holders"]:
        for kind, t in sorted(h["totals"]["by_type"].items()):
            out.append("| %s | %s | %d | %.2f | %.2f |" % (h["name"], kind, t["addresses"], t["btc"], t["btc_visible"]))
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("lists", nargs="*", help="Holder=path/to/list.txt[@list date]")
    ap.add_argument("--okx", help="URL of OKX's published proof-of-reserves zip")
    ap.add_argument("--reserve", action="append", default=[], help="Holder=stored reserve CSV[@list date]")
    ap.add_argument("--top", type=int, default=200, help="cap per holder (largest published amounts, else first N)")
    ap.add_argument("--out", default="out")
    ap.add_argument("--cache", default="btc_cache.json")
    net.add_live_flag(ap)
    args = ap.parse_args(argv)
    net.apply_live(args)
    os.makedirs(args.out, exist_ok=True)
    holders = []
    for item in args.lists:
        name, path = item.split("=", 1)
        path, _, date = path.partition("@")
        addrs = read_list(path)
        holders.append({"name": name, "source": path, "list_date": date or None, "listed": len(addrs),
                        "addresses": addrs[:args.top]})
    for item in args.reserve:
        name, path = item.split("=", 1)
        path, _, date = path.partition("@")
        rows = sorted(read_reserve_file(path), key=lambda r: -r["amount_btc"])
        heights = {r["snapshot_height"] for r in rows}
        holders.append({"name": name, "source": path, "list_date": date or None, "listed": len(rows),
                        "published_btc_total": sum(r["amount_btc"] for r in rows),
                        "published_btc_scanned": sum(r["amount_btc"] for r in rows[:args.top]),
                        "snapshot_height": heights.pop() if len(heights) == 1 else None,
                        "addresses": [r["address"] for r in rows[:args.top]],
                        "signatures": {r["address"]: (r["message"], r["signature"]) for r in rows}})
    if args.okx:
        rows, total, height = okx_rows(args.okx)
        rows.sort(key=lambda r: -r[1])
        holders.append({"name": "OKX", "source": args.okx, "listed": len(rows),
                        "published_btc_total": total, "published_btc_in_rows": sum(a for _, a in rows),
                        "published_btc_scanned": sum(a for _, a in rows[:args.top]),
                        "snapshot_height": height, "addresses": [a for a, _ in rows[:args.top]]})
        print("OKX: %d BTC rows, %.2f BTC in rows, published total %s" % (len(rows), holders[-1]["published_btc_in_rows"], total))
    log = lambda m: print(m, file=sys.stderr)
    readers = [Esplora(cache_path=args.cache if i == 0 else "%s.%d" % (args.cache, i), apis=[url], log=log)
               for i, url in enumerate(APIS)]
    api = readers[0]
    for h in holders:
        h["rows"], h["invalid"] = scan_holder(h.pop("addresses"), cross=[r.address for r in readers],
                                              signatures=h.pop("signatures", None))
        h["totals"] = totals(h["rows"])
        print("%-10s %d addresses, %.2f BTC, %.2f behind visible keys" % (
            h["name"], h["totals"]["addresses"], h["totals"]["btc"], h["totals"]["btc_visible"]))
    for r in readers:
        r.save()
    report = {"tip_start": api.cache["tip_start"], "tip_end": api.tip(), "holders": holders}
    for h in holders:
        h["record"] = holder_record(h, report["tip_start"], report["tip_end"], args.top)
    with open(os.path.join(args.out, "btc_results.json"), "w") as f:
        json.dump(report, f, indent=1)
    with open(os.path.join(args.out, "btc_results.md"), "w") as f:
        f.write(markdown(report))
    print("%d HTTP requests; tip %d to %d" % (sum(r.requests for r in readers), report["tip_start"], report["tip_end"]))


if __name__ == "__main__":
    main()
