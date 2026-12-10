# SPDX-License-Identifier: Apache-2.0
"""What sits behind each entry: token supply, or the ETH and main-token balances it holds.

Read-only chain calls through rpc.Rpc, plus one dated ETH and BTC price snapshot from a
keyless public endpoint. Stablecoins are counted at $1. Dollar figures are rough.
"""
import datetime

import net
from classify import as_uint, call

# Main tokens whose balance is read for bridge and custody contracts: symbol -> (address, unit)
HELD = {
    "USDT": ("0xdac17f958d2ee523a2206206994597c13d831ec7", "usd"),
    "USDC": ("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", "usd"),
    "DAI": ("0x6b175474e89094c44da98b954eedeac495271d0f", "usd"),
    "WETH": ("0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", "eth"),
    "stETH": ("0xae7ab96520de3a18e5e111b5eaab095312d7fe84", "eth"),   # counted 1:1 with ETH
    "wstETH": ("0x7f39c581f595b53c5cb19bd0b3f8da6c935e2ca0", "wsteth"),
    "WBTC": ("0x2260fac5e5542a773aa44fbcfedf7c193bc2c599", "btc"),
}
PRICE_URL = "https://api.coinbase.com/v2/prices/%s-USD/spot"


def http_get(url):
    return net.fetch(url, timeout=20)                      # probe review P1: no redirect, no proxy, bounded


def fetch_prices(get=http_get):
    """One snapshot: {"ETH": usd, "BTC": usd, "source", "time_utc"}."""
    out = {sym: float(get(PRICE_URL % sym)["data"]["amount"]) for sym in ("ETH", "BTC")}
    out["source"] = PRICE_URL % "<ETH|BTC>"
    out["time_utc"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
    return out


def read_values(entries, chain, prices):
    """One dict per entry: {"basis": "supply"|"held", "units": {symbol: amount}, "usd", "note"}.

    An entry with "value": "supply" is a token: its totalSupply() is what its roles govern,
    priced by "unit" (usd, eth, btc, reth). Every other entry is valued by what the address
    itself holds: ETH plus the HELD tokens.
    """
    global_calls = [call(a, "decimals()") for a, _ in HELD.values()] \
        + [call(HELD["wstETH"][0], "stEthPerToken()")]
    answers = chain.batch(global_calls)
    decimals = {sym: as_uint(d) for sym, d in zip(HELD, answers)}
    usd = {"usd": 1.0, "eth": prices["ETH"], "btc": prices["BTC"],
           "wsteth": prices["ETH"] * (as_uint(answers[-1]) or 0) / 1e18}
    per = 4 + len(HELD)
    calls = []
    for e in entries:
        a = e["address"].lower()
        calls += [("eth_getBalance", [a]), call(a, "totalSupply()"), call(a, "decimals()"),
                  call(a, "getExchangeRate()")] + [call(t, "balanceOf(address)", a) for t, _ in HELD.values()]
    flat = chain.batch(calls)
    out = []
    for i, e in enumerate(entries):
        bal, supply, dec, rate, *held = flat[i * per:(i + 1) * per]
        if e.get("value") == "supply":
            if as_uint(supply) is None or as_uint(dec) is None:
                out.append({"basis": "supply", "units": {}, "usd": None, "note": "totalSupply() not readable"})
                continue
            amount = as_uint(supply) / 10 ** as_uint(dec)
            unit = e.get("unit", "usd")
            price = usd["eth"] * (as_uint(rate) or 0) / 1e18 if unit == "reth" else usd[unit]
            out.append({"basis": "supply", "units": {e.get("expect") or "tokens": amount},
                        "raw": {"totalSupply": str(as_uint(supply)), "decimals": as_uint(dec)},
                        "usd": amount * price, "note": "supply priced as " + unit})
            continue
        units = {"ETH": int(bal, 16) / 1e18}
        total = units["ETH"] * usd["eth"]
        for (sym, (_, unit)), raw in zip(HELD.items(), held):
            amount = (as_uint(raw) or 0) / 10 ** (decimals[sym] or 18)
            units[sym] = amount
            total += amount * usd[unit]
        out.append({"basis": "held", "units": {k: v for k, v in units.items() if v >= 0.01},
                    "usd": total, "note": "ETH and main tokens held at this address only"})
    return out


def money(x):
    if x is None:
        return "not read"
    for size, suffix in ((1e9, "B"), (1e6, "M"), (1e3, "k")):
        if x >= size:
            return "$%.2f%s" % (x / size, suffix)
    return "$%.0f" % x


def amount(x):
    for size, suffix in ((1e9, "B"), (1e6, "M"), (1e3, "k")):
        if x >= size:
            return "%.2f%s" % (x / size, suffix)
    return "%.2f" % x


def describe(v):
    """'$61.20B (61.20B USDC supply)' or '$1.20B held (300.00k ETH, ...)'."""
    if not v or v["usd"] is None:
        return "not read"
    parts = ", ".join("%s %s" % (amount(n), sym) for sym, n in
                      sorted(v["units"].items(), key=lambda kv: -kv[1])[:3])
    if v["basis"] == "supply":
        return "%s (%s supply)" % (money(v["usd"]), parts)
    return "%s held (%s)" % (money(v["usd"]), parts or "nothing")
