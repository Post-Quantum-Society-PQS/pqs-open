#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A measurement for the exposure index. Not product code, and it changes no stored result.

    python3 other_chains.py [RESULTS.json] [--json OUT.json]

Takes the plain accounts that a stored Ethereum scan (default out/results.json) found with nonce 0 and
asks other EVM chains for their code and nonce at the newest block. An account "has signed" on a chain
by classify.shows_key. Every answer is asked again at a second endpoint.

bnb is the chain table's row. base, arbitrum, optimism and polygon are evidence chains for this
measurement only: they are not in the chain table and nothing else is read on them.
Default output names no address. --json writes the per-account answers (a target map: keep it local).
"""
import argparse
import json

import classify as c
import net
import rpc
from rpc import CHAINS, Rpc, RpcError, http_post

# name -> (chain id, two public endpoints that need no key)
EVIDENCE = dict({"bnb": (CHAINS["bnb"][0], CHAINS["bnb"][2][:2])}, **rpc.EVIDENCE)
GROUPS = (("hidden", c.NOT_SEEN), ("inferred", c.PROBABLY))   # the scan's two words for a nonce-0 account


def quiet_accounts(results):
    """{address: exposure} for the plain accounts with nonce 0 anywhere in the scan's trees."""
    found = {}
    for row in results:
        for node in c.walk(row["tree"]) if row.get("tree") else ():
            if node["kind"] == "eoa" and node["nonce"] == 0 and found.get(node["address"]) != c.PROBABLY:
                found[node["address"]] = node["exposure"]
    return found


def routes(results):
    """[(usd, [address of each key])] for each entry with a value: the route the index counts
    (fewest keys, pause/freeze-only roles left out)."""
    out = []
    for row in results:
        route = c.cost(row["tree"], strong_only=True) if row.get("tree") else None
        usd = (row.get("value") or {}).get("usd")
        if route and usd:
            out.append((usd, [leaf["address"] for leaf in route["leaves"]]))
    return out


def signed_on(accounts, client):
    """The accounts whose key has signed on the client's chain."""
    got = client.batch([(m, [a]) for a in accounts for m in ("eth_getCode", "eth_getTransactionCount")])
    return {a for i, a in enumerate(accounts) if c.shows_key(got[2 * i], c._nonce(got[2 * i + 1]))}


def value_behind(routes, keys):
    """USD behind `keys`: each route's value is split evenly over the keys on it."""
    return sum(usd * sum(a in keys for a in leaves) / len(leaves) for usd, leaves in routes)


def main(argv=None, out=print):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("results", nargs="?", default="out/results.json")
    ap.add_argument("--json")
    net.add_live_flag(ap)
    args = ap.parse_args(argv)
    net.apply_live(args)
    with open(args.results) as f:
        stored = json.load(f)
    quiet, counted = quiet_accounts(stored["results"]), routes(stored["results"])
    groups = [(label, {a for a, e in quiet.items() if e == exposure}) for label, exposure in GROUPS]
    out("stored scan: Ethereum block %d; %d plain accounts with nonce 0: %s" % (
        stored["block"], len(quiet), ", ".join("%d %s" % (len(g), label) for label, g in groups)))
    out("per chain: accounts that have signed there, and the value behind them on the routes the index counts "
        "(a route's value split evenly over its keys)")
    def line(title, hit):
        out("%-9s %s" % (title, "; ".join("%s %d of %d accounts, $%.0f of $%.0f (%.1f%%)" % (
            label, len(g & hit), len(g), value_behind(counted, g & hit), value_behind(counted, g),
            100 * value_behind(counted, g & hit) / (value_behind(counted, g) or 1)) for label, g in groups)))
    signed, detail = {}, {"ethereum_block": stored["block"], "chains": {}}
    for name, (chain_id, urls) in EVIDENCE.items():
        first, second = (Rpc(endpoints=[url], chunk=10, pause=0.5) for url in urls)   # some refuse larger or faster batches
        try:
            for url in urls:
                said = int(http_post(url, {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}, 30)["result"], 16)
                if said != chain_id:
                    raise RpcError("%s says chain id %d, not %d" % (url, said, chain_id))
            signed[name], again = signed_on(sorted(quiet), first), signed_on(sorted(quiet), second)
        except (RpcError, OSError) as exc:
            out("%-9s not read, left out below: %s" % (name, " ".join(str(exc).split())[:160]))
            signed.pop(name, None)
            continue
        detail["chains"][name] = {"blocks": [first.cache["block"], second.cache["block"]], "signed": sorted(signed[name])}
        line(name, signed[name])
        out("          blocks %d and %d; the second endpoint differs on %d account(s)" % (
            first.cache["block"], second.cache["block"], len(signed[name] ^ again)))
    line("any of " + "/".join(signed), set().union(*signed.values()))
    if args.json:
        with open(args.json, "w") as f:
            json.dump(dict(detail, quiet=quiet), f, indent=1)


if __name__ == "__main__":
    main()
