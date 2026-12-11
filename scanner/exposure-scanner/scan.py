#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Key exposure scanner: which keys control each address in a list, and how exposed are they.

    python3 scan.py LIST.json [--out out] [--cache cache.json] [--refresh] [--depth 6]

Reads public chain state only (see rpc.py). Writes <out>/results.json and <out>/results.md.

    python3 scan.py ROWS.json --rules control-1 --out RUN_DIR [--block N] [--depth 8] [--logs none|rpc|blockscout]
                    [--values] [--bundles] [--record FIXTURE_DIR] [--replay FIXTURE_DIR ...]

Index rules `control-1` (S12b, index design 5.10): one snapshot over a row list through discover.py and routes.py;
writes RUN_DIR/graphs, annotations, results, evidence/<row>.json, summary.json and results.md, and sets each row's
record to `scanned`. Exit 0 done; 1 some rows failed (listed); 3 no endpoint serves the block.
"""
import argparse
import contextlib
import datetime
import hashlib
import json
import os
import re
import sys
import urllib.parse

import value
from classify import EXPOSED, PROBABLY, Scanner, describe_node, summarise
import rpc
from rpc import ALLOWED, CHAINS, EVIDENCE, FIXTURE_FORMAT, Rpc, RpcError, _data, _quantity, _usable, serves
from rules import RULES
import net


def load_list(path):
    """JSON {"entries": [{name, category, address, source, expect, candidates}], "labels": {}}
    or plain text lines of `address name`."""
    with open(path) as f:
        text = f.read()
    if text.lstrip().startswith("{"):
        data = json.loads(text)
        return data["entries"], {k.lower(): v for k, v in data.get("labels", {}).items()}
    entries = []
    for line in text.splitlines():
        parts = line.split(None, 1)
        if parts and parts[0].startswith("0x"):
            entries.append({"address": parts[0], "name": parts[1] if len(parts) > 1 else parts[0]})
    return entries, {}


def scan(entries, chain, labels, depth=6, log=print, others=None):
    """others: {chain name: client} for the other EVM chains, where a key may have signed too."""
    results = []
    for entry in entries:
        row = {k: entry.get(k) for k in ("name", "category", "address", "source")}
        try:
            root = Scanner(chain, entry.get("candidates", ()), depth, others, deep=True).resolve(entry["address"])
        except RpcError as exc:
            row["error"] = str(exc)
            log("FAILED %s: %s" % (entry["name"], exc))
            results.append(row)
            continue
        seen = [root.get(k) for k in ("symbol", "name") if root.get(k)]
        expect = entry.get("expect")
        row["onchain_identity"] = {
            "symbol": root.get("symbol"), "name": root.get("name"), "expected": expect,
            "confirmed": bool(expect) and any(expect.lower() in s.lower() for s in seen)}
        override = set(entry.get("limited_roles", ()))     # documented per row: these root roles cannot upgrade or move funds
        for ctl in root.get("controllers", []) if override else ():
            if set(ctl["roles"]) <= override:
                ctl["limited"] = True
        row["summary"] = s = summarise(root)
        if override:          # a documented reading, not one taken from chain: never "high"
            s["confidence"] = "medium" if s["confidence"] == "high" else s["confidence"]
            s["gaps"].insert(0, "limited_roles override (%s): %s" % (", ".join(sorted(override)),
                                                                     entry.get("limited_roles_source", "no source given")))
        if entry.get("caveat"):  # something the list author knows the probes cannot see
            s["gaps"].insert(0, "caveat: " + entry["caveat"])
            if not s["any_role"]:
                s["headline"], s["confidence"] = "unresolved (see caveat)", "low"
            elif s["confidence"] == "high":
                s["confidence"] = "medium"
        row["path_text"] = describe_node(root, labels)
        row["tree"] = root
        log("%-34s %s" % (entry["name"], row["summary"]["headline"]))
        results.append(row)
    return results


def sort_key(row):
    s = row.get("summary") or {}
    up, lim = s.get("upgrade_owner_mint"), s.get("limited_role")
    return (up["keys"] if up else 10 ** 6, up["delay_hours"] if up else 0, lim["keys"] if lim else 10 ** 6, row["name"])


def public_share(c):
    """(keys with a public key on chain, probably exposed, all leaf keys) on a route."""
    return c["exposure"].get(EXPOSED, 0), c["exposure"].get(PROBABLY, 0), sum(c["exposure"].values())


def cell(c):
    if not c:
        return "none found", "", ""
    pub, prob, total = public_share(c)
    share = "%d of %d (%d%%)" % (pub, total, round(100 * pub / total))
    if prob:
        share += ", %d more probably" % prob
    delay = "%g h" % c["delay_hours"] if c["delay_hours"] else "none"
    return "%d%s" % (c["keys"], " (inferred)" if c["inferred"] else ""), delay, share


def ranked(results):
    """Largest values behind an upgrade/owner/mint route whose keys are all already public.

    Returns (strict, probable): strict routes have every leaf key on chain from its own
    transactions; probable routes need the inferred Safe-owner exposure as well.
    """
    strict, probable = [], []
    for row in results:
        c, v = (row.get("summary") or {}).get("upgrade_owner_mint"), row.get("value")
        if not c or not v or not v["usd"]:
            continue
        pub, prob, total = public_share(c)
        if pub == total:
            strict.append(row)
        elif pub + prob == total:
            probable.append(row)
    by_value = lambda row: -row["value"]["usd"]
    return sorted(strict, key=by_value), sorted(probable, key=by_value)


def markdown(results, block, when, value_note=None, other_blocks=None):
    out = ["Snapshot: Ethereum mainnet block %d (%s UTC).\n" % (block, when)]
    if other_blocks:
        out.append("A plain account that has sent nothing on Ethereum was also looked up on: %s. One key controls "
                   "the same address on every EVM chain. No other chain was looked at.\n"
                   % ", ".join("%s (block %d)" % kv if kv[1] else "%s (newest block at the time of the scan)" % kv[0]
                               for kv in sorted(other_blocks.items())))
    if value_note:
        out.append(value_note + "\n")
    out += ["Two separate counts per row. \"Upgrade, move funds or mint\" leaves out every route through a pause, "
            "freeze or veto-only role. \"Pause or other limited role\" is the route through such a role with the "
            "fewest keys, named, shown only when no route without one needs as few keys. A count is a floor only when "
            "the Flags cell is empty.\n",
            "| # | Asset | Category | Keys to upgrade, move funds or mint | Role | Delay | Leaf keys already public "
            "| Keys for a pause or other limited role | Role | Delay | Leaf keys already public "
            "| Value behind the role (rough) | Token vote in tree | Flags | Confidence |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    ordered = sorted(results, key=sort_key)
    for i, row in enumerate(ordered, 1):
        s = row.get("summary")
        if not s:
            out.append("| %d | %s | %s | scan failed |%s" % (i, row["name"], row.get("category") or "", " |" * 11))
            continue
        k1, d1, e1 = cell(s["upgrade_owner_mint"])
        k2, d2, e2 = cell(s["limited_role"])
        if not s["upgrade_owner_mint"]:
            k1 = s["headline"]
            if s["timelocks_in_tree"]:
                d1 = "timelock %g h in tree" % max(t["delay_hours"] for t in s["timelocks_in_tree"])
        if not s["limited_role"] and s["upgrade_owner_mint"]:
            k2 = "none found with fewer keys"
        out.append("| %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            i, row["name"], row.get("category") or "", k1, (s["upgrade_owner_mint"] or {}).get("role", ""), d1, e1,
            k2, (s["limited_role"] or {}).get("role", ""), d2, e2,
            value.describe(row.get("value")) if "value" in row else "not read",
            "yes" if s["token_vote_in_tree"] else "no", "; ".join(s["flags"]), s["confidence"]))
    strict, probable = ranked(results)
    if strict or probable:
        out.append("\n## Largest values behind keys that are already public\n")
        out.append("Route counted: fewest keys leaving out pause/freeze-only roles. Supply or holdings are the size "
                   "of what the role governs, not a measured loss.\n")
        for title, rows in (("Every key on the route has sent a transaction", strict),
                            ("Route also needs Safe owners that are probably exposed (inferred)", probable)):
            out += ["%s:\n" % title, "| Asset | Value behind the role | Keys | Delay |", "|---|---|---|---|"]
            for row in rows:
                c = row["summary"]["upgrade_owner_mint"]
                out.append("| %s | %s | %d | %s |" % (row["name"], value.describe(row["value"]), c["keys"],
                                                     "%g h" % c["delay_hours"] if c["delay_hours"] else "none"))
            out.append("")
    out.append("\n## Control paths\n")
    for row in ordered:
        s = row.get("summary")
        out.append("### %s\n" % row["name"])
        if not s:
            out.append("Scan failed: %s\n" % row.get("error"))
            continue
        ident = row["onchain_identity"]
        out.append("Address `%s`. On chain: symbol %s, name %s%s. Source: %s\n" % (
            row["address"], ident["symbol"], ident["name"],
            " (matches expected %r)" % ident["expected"] if ident["confirmed"] else
            (" (expected %r NOT confirmed)" % ident["expected"] if ident["expected"] else ""),
            row.get("source") or "not recorded"))
        for label, key in (("Keys to upgrade, move funds or mint", "upgrade_owner_mint"),
                           ("Keys for a pause or other limited role", "limited_role")):
            c = s[key]
            if c:
                out.append("%s: %d key(s)%s%s, delay %g h, route: %s\n" % (
                    label, c["keys"], " (inferred link on route)" if c["inferred"] else "",
                    ", role %s" % c["role"] if key == "limited_role" else "", c["delay_hours"], c["route"]))
            elif key == "limited_role" and s["upgrade_owner_mint"]:
                out.append("%s: none found with fewer keys than the route above.\n" % label)
            else:
                out.append("%s: no key-only route resolved.\n" % label)
        for flag in s["flags"]:
            out.append("Flag: %s.\n" % flag)
        for t in s["timelocks_in_tree"]:
            if "executors" in t:
                out.append("Timelock `%s` (%g h): executors %s.\n" % (t["address"], t["delay_hours"], (
                    "anyone (EXECUTOR_ROLE held by the zero address)" if t["executor_open"]
                    else ", ".join("`%s`" % e for e in t["executors"]) or "none found among the checked candidates")))
        for lead in s["leads_not_counted"]:
            out.append("Lead, not counted: %s on intermediate contract `%s` is held by `%s`, reachable with "
                       "%d key(s); %s.\n" % (
                           "/".join(lead["roles"]), lead["on"], lead["holder"], lead["keys"],
                           lead.get("why", "what that role permits was not determined")))
        out.append("Confidence: %s.%s\n" % (s["confidence"], "".join("\n- gap: " + g for g in s["gaps"])))
        out += row["path_text"] + [""]
    return "\n".join(out) + "\n"


def main_control0(args):
    """`--rules control-0`: the scanner as it was before the index (S12b keeps it unchanged)."""
    log = lambda m: print(_clean(m), file=sys.stderr)    # rpc.py's rotation lines hold node text
    # The other EVM chains of the table: one cache file each, and one block each, pinned at its first read.
    other_caches = {name: "%s.%s.json" % (os.path.splitext(args.cache)[0], name) for name in CHAINS if name != "ethereum"}
    for path in [args.cache, args.value_cache] + list(other_caches.values()) if args.refresh else ():
        if os.path.exists(path):
            os.remove(path)
    entries, labels = load_list(args.address_list)
    chain = Rpc(cache_path=args.cache, log=log, main=True)
    others = {name: Rpc(cache_path=path, endpoints=CHAINS[name][2], log=log) for name, path in other_caches.items()}
    for name, (chain_id, urls) in EVIDENCE.items():        # after the table chains, so those are asked first
        urls = [url for url in urls if serves(url, chain_id)]
        if urls:
            others[name] = Rpc(endpoints=urls, log=log, latest=True)
        else:      # X-02 fix round, point 4: kept, so an account it would show fails its row instead of not seen
            print("evidence chain %s not read: no endpoint answered with chain id %d" % (name, chain_id))
            others[name] = _NoEndpoint("evidence chain %s: no endpoint answered with chain id %d" % (name, chain_id))
    block, ts = chain.pin_block()
    when = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
    print("block %d (%s UTC), %d entries" % (block, when, len(entries)))
    results = scan(entries, chain, labels, args.depth, others=others)
    other_blocks = {name: o.cache["block"] for name, o in others.items() if o.latest or o.cache["block"] is not None}
    value_note = None
    if args.values:  # separate cache and block: free endpoints only serve recent state
        vchain = Rpc(cache_path=args.value_cache, log=log)
        vblock, vts = vchain.pin_block()
        if "prices" not in vchain.cache:
            vchain.cache["prices"] = value.fetch_prices()
            vchain.save()
        prices = vchain.cache["prices"]
        for row, v in zip(results, value.read_values(entries, vchain, prices)):
            row["value"] = v
        value_note = ("Values: supply and holdings read at block %d (%s UTC); prices ETH $%.2f, BTC $%.2f from %s "
                      "at %s UTC; stablecoins counted at $1." % (
                          vblock, datetime.datetime.fromtimestamp(vts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M"),
                          prices["ETH"], prices["BTC"], prices["source"], prices["time_utc"]))
        print(value_note)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "results.json"), "w") as f:
        json.dump({"block": block, "block_time_utc": when, "other_blocks": other_blocks, "value_note": value_note,
                   "results": results}, f, indent=1)
    with open(os.path.join(args.out, "results.md"), "w") as f:
        f.write(markdown(results, block, when, value_note, other_blocks))
    print("%d HTTP requests; wrote %s/results.json and results.md" % (
        chain.http_requests + sum(o.http_requests for o in others.values()), args.out))


# ---------------------------------------------------------------- control-1 (S12b): fixtures, record and replay

STATE_METHODS = ("eth_call", "eth_getCode", "eth_getBalance", "eth_getTransactionCount", "eth_getStorageAt",
                 "eth_getProof")      # their last param is the block tag; a fixture line keeps it in "block"
ROW_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
TARGET = re.compile(r"eip155:[1-9][0-9]*:0x[0-9a-f]{40}")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PATH = re.compile(r"""(?P<url>[A-Za-z][A-Za-z0-9+.-]*://[^\s'"<>()]+)"""          # a URL
                   r"""|(?:[A-Za-z]:|\\\\[^\s\\/'"]+)(?:[\\/][^\s\\/'"]*)+"""   # C:\... or \\host\...
                   r"""|(?<![\w.])(?:/[^\s/'"]+)+/?""")                            # /a/b


class MissingRead(Exception):
    """A replay asked for a read no fixture holds. Not an RpcError: it must never become `read-failed` doubt."""
    stops_run = True          # ROW-INDEP R-3: discover_rows lets it stop the run, never fail one row


def _clean(text):
    """The one cleaner for text written to a run file: a URL keeps scheme and host, a path its last part."""
    def cut(m):
        if m.group("url"):                     # keys sit in the path, query or user-info: scheme and host only
            try:
                u = urllib.parse.urlsplit(m.group(0))
                return "%s://%s" % (u.scheme, u.hostname or "")
            except ValueError:                 # e.g. "host[key]" read as a bad IPv6 netloc: keep less, never more
                return m.group(0).split(":", 1)[0] + "://unknown-host"
        return re.split(r"[\\/]", m.group(0).rstrip("\\/"))[-1]
    text = rpc.redact(text)                    # a private URL's key, in any shape, first
    return _PATH.sub(cut, _ECHO.sub(_host_only, text))   # an echoed host/path: its host


def _merge_line(a, b):
    """Two fixture answers for one read. A revert with its data beats one without; a value beats an error; an error
    beats a revert (X-02 fix round: a node limit may have been recorded as a revert, never the reverse); anything
    else that differs is a conflict and raises."""
    if a["outcome"] == b["outcome"] and (a["result"] == b["result"] or (b["outcome"] == "revert" and b["result"] is None)):
        return a
    if a["outcome"] == b["outcome"] == "revert" and a["result"] is None:
        return b
    if "error" in (a["outcome"], b["outcome"]):
        if "revert" in (a["outcome"], b["outcome"]):
            return a if a["outcome"] == "error" else b
        return a if b["outcome"] == "error" else b
    raise ValueError("two answers for one read: %s" % json.dumps([a, b], sort_keys=True)[:300])


def _fkey(chain, block, method, params):
    return json.dumps([chain, block, method, params], sort_keys=True)


ERROR_TEXT = 500   # an error line may keep the node's text (cleaned, cut); a reader before it refuses the line


def _failed(x):
    return RpcError("recorded as failed after every endpoint" + (": " + x["error"] if "error" in x else ""))


# any URL, with a scheme or as a node may echo it (host/path): only its host is kept, never path, query or key
_ECHO = r"""\b[\w-]+(?:\.[\w-]+)+(?::\d+)?/[^\s'"<>()\[\],;]*"""
_ANY_URL = re.compile(r"""[A-Za-z][A-Za-z0-9+.-]*://[^\s'"<>()\[\],;]+|""" + _ECHO)
_ECHO = re.compile(_ECHO)


def _host_only(m):
    u = m.group(0) if "://" in m.group(0) else "https://" + m.group(0)
    h = rpc._host(u)
    return "unknown-host" if h == u else h


def _error_line(line, exc):
    return dict(line, result=None, outcome="error", error=_clean(_ANY_URL.sub(_host_only, rpc.redact(exc)))[:ERROR_TEXT])


def _check_line(x):
    if isinstance(x, dict) and "error" in x:
        return x.get("outcome") == "error" and isinstance(x["error"], str) and _check_line(
            {k: v for k, v in x.items() if k != "error"})
    ok = isinstance(x, dict) and sorted(x) == ["block", "chain", "method", "outcome", "params", "result"] \
        and isinstance(x["chain"], str) and isinstance(x["params"], list) and x["method"] in ALLOWED \
        and (x["block"] == "latest" or (type(x["block"]) is int and x["block"] >= 0))
    if ok and x["outcome"] == "value":
        ok = _usable(x["method"], x["result"])             # X-NULL: what a live read refuses is never replayed as a value
    elif ok and x["outcome"] == "revert":
        ok = x["method"] == "eth_call" and (x["result"] is None or _data(x["result"]))   # whole bytes, as _revert_hex
    elif ok:
        ok = x["outcome"] == "error" and x["result"] is None
    return ok


# X-NET-3 round 2: a recording of a run that stopped ends with the line {"stop": reason}. It is kept in the fixture
# table under this key (no read key is a bare word) and a replay stops at the first read the recording lacks.
# A reader without this rule refuses the line ("not a fixture line"): a stopped recording is never read as complete.
STOP = "stop"

# F2: an evidence chain's newest block (the only read at "latest"). F2b: read once per reading for the floor
# (Tape.pin_head, tape chain `<ref>#head`) and once per row that reads the chain (Tape._row_pin, tape chain `<ref>#row`,
# the row id after HEAD's params), so a row reads at its own head; never under the bare chain name (that is F2's)
HEAD = ("eth_getBlockByNumber", ["latest", False])
HEAD_TAPE, ROW_TAPE = "#head", "#row"
# F2b review F1: a row reads an evidence chain ROW_LAG blocks behind the head it read, so one load-balanced backend a
# block or two behind the one that gave the head still holds the block (its canary there would error: a drop)
ROW_LAG = 2   # ponytail: fixed K for every chain, raise if pilots show more lag (the pilot's `dropped` field shows it)
# F2 canary: how many blocks before N are searched for an ordinary signed transaction when N holds none.
CANARY_TAPE = "#canary"   # F2: the chain field of a recorded evidence-canary answer (Tape._canary_lines)
# ponytail: a fixed 10; a quiet chain with no such transaction in 11 blocks is doubt for the run (raise if seen)
CANARY_LOOKBACK = 10

FORMAT_FILE = "format.json"      # beside calls.jsonl: the stamp of the revert rule the set was recorded under


def stamped(d):
    """Was the fixture set in `d` recorded under the current revert rule (its `format.json` is rpc.FIXTURE_FORMAT)?"""
    try:
        with open(os.path.join(d, FORMAT_FILE), encoding="utf-8") as f:
            return json.load(f) in rpc.FIXTURE_FORMATS_READ
    except (OSError, ValueError):
        return False


def load_fixtures(dirs):
    """Every `<dir>/calls.jsonl` -> {key: line}; also {chain: {blocks}}. A malformed line or a conflict raises.
    In a set that is not stamped, every `revert` line is read as an error (no answer): X-02 fix round, point 1b."""
    table, chains = {}, {}
    for d in dirs:
        trusted = stamped(d)
        stop_at = None
        with open(os.path.join(d, "calls.jsonl"), encoding="utf-8") as f:
            for n, text in enumerate(f, 1):
                if not text.strip():
                    continue
                if stop_at:                   # X-NET-3 T-4: a stop line is the last line, and the only one
                    raise ValueError("%s/calls.jsonl line %d: a line after the stop line of line %d"
                                     % (os.path.basename(d), n, stop_at))
                x = json.loads(text)
                if isinstance(x, dict) and sorted(x) == [STOP] and isinstance(x[STOP], str) and x[STOP]:
                    table.setdefault(STOP, x[STOP])
                    stop_at = n
                    continue
                if not _check_line(x):
                    why = ("%s result is not a usable answer" % x["method"]
                           if isinstance(x, dict) and x.get("method") in ALLOWED and (x.get("outcome") == "value" or
                                                                           x.get("outcome") == "revert" and x.get("method") == "eth_call")
                           and _check_line(dict(x, outcome="error", result=None)) else "not a fixture line")
                    raise ValueError("%s/calls.jsonl line %d: %s" % (os.path.basename(d), n, why))
                if x["outcome"] == "revert" and not trusted:
                    x = dict(x, outcome="error", result=None)
                k = _fkey(x["chain"], x["block"], x["method"], x["params"])
                table[k] = _merge_line(table[k], x) if k in table else x
                chains.setdefault(x["chain"], set()).add(x["block"])
    return table, chains


class Tape:
    """One chain as the scan sees it: answers from fixtures where they hold the read, else from `inner` (live), which
    is then recorded. With no `inner` a read the fixtures lack raises MissingRead (and is listed in `missing`).
    `block` None: the block is unknown (offline, no fixture for the chain); every read is then missing.
    `latest` (an evidence chain, `block` "latest"): its newest block is read once per reading (pin_head: the floor's
    and `block`), then once per row that reads the chain (F2b, _row_pin), and that row's reads are ROW_LAG blocks
    behind it, at a block whose own header is read and checked."""

    def __init__(self, ref, block, inner=None, fixtures=None, latest=False):
        self.ref, self.block, self.inner, self.fx, self.latest = ref, block, inner, fixtures or {}, latest
        self.ts, self.recorded, self.missing, self.first_live, self.chain_id = None, {}, [], None, None
        self.head, self.failed, self.floor = None, None, None
        # F2b: the main block's time (pin_head), the floor transaction's sender, and the row being read (new_row): its
        # id, its head and number, or why it has none (that row's reads on this chain fail, never not-seen)
        self.not_before, self.floor_sender = None, None
        self.row, self.row_head, self.row_block, self.row_failed = None, None, None, None
        self.oldest_read = None           # F2b review F4: the header of the oldest block any row read at (end_check)
        # F2 pilot report (summary.json evidence_canary): a full-transaction block served (None: never asked), block
        # N read again after the last row, rows in doubt; `unread`: addresses whose read here last failed; `blind`: a
        # read that names no account (eth_chainId) failed, so every row with a read-failed account may be this chain's
        self.full_tx, self.end_readable, self.rows_in_doubt, self.unread, self.blind = None, None, 0, set(), False
        if inner is None or hasattr(inner, "revert_data"):     # a chain without it gives no revert data (sweep.py)
            self.revert_data = self._revert_data

    def _key(self, method, params):
        params = json.loads(json.dumps(list(params)))
        blk = self.block
        if method in STATE_METHODS:
            tag, params = params[-1], params[:-1]
            blk = tag if tag == "latest" else int(tag, 16)
        return blk, params, _fkey(self.ref, blk, method, params)

    def _put(self, method, params, result, outcome, exc=None):
        blk, bare, k = self._key(method, params)
        line = {"chain": self.ref, "block": blk, "method": method, "params": bare, "result": result,
                "outcome": outcome}
        if exc is not None:
            line = _error_line(line, exc)
        self.recorded[k] = _merge_line(self.recorded[k], line) if k in self.recorded else line

    def _answered(self, m, p, r):
        self._put(m, p, r, "revert" if r is None and m == "eth_call" else "value")

    def _miss(self, k):
        self.missing.append(k)
        raise MissingRead(k)

    def _gate(self, lacking):
        """A stopped run reads nothing more, and records nothing it did not send. A replayed recording that stopped
        stops here at the first read it lacks: that read was refused by the stop when it was recorded."""
        if net.stopped() is None and lacking and self.fx.get(STOP):
            net.stop("replayed: " + self.fx[STOP])
        if net.stopped() is not None:
            raise RpcError("run stopped: " + net.stopped())

    def _pick_canary(self):
        if self.first_live:               # X-CANARY: the canary is picked before the first live read
            f, self.first_live = self.first_live, None
            f()

    def _live(self, items):
        start = len(getattr(self.inner, "canary_log", []))
        try:
            return self._live1(items)
        finally:
            if self.latest:
                self._canary_lines(start)

    def _live1(self, items):
        self._pick_canary()
        try:
            got = self.inner.send(items)
        except RpcError as exc:
            self._gate(False)                     # refused by the stop: not a read that failed at the hosts
            if len(items) == 1:
                self._put(*items[0], None, "error", exc)
                raise
            got, failed = [], None
            for it in items:                      # find which read failed; record every answer and every failure
                try:
                    r = self.inner.send([it])[0]
                except RpcError as exc:
                    self._gate(False)
                    self._put(*it, None, "error", exc)
                    got.append(None)
                    failed = exc
                else:
                    self._answered(*it, r)
                    got.append(r)
            if failed:
                raise failed
            return got
        for (m, p), r in zip(items, got):
            self._answered(m, p, r)
        return got

    def pin_head(self, not_before=None):
        """F2: an evidence chain's newest block, read once per reading (scan.py: before the first row), where the floor
        is picked (F2b: each row then reads its own head, _row_pin); no read on the chain is at "latest", so one read
        has one answer and a replay (which takes each number from its recorded head line) reads what the run read.
        F2b (review 09, finding 3): the floor's block must not be older than the main block either. A failed or
        malformed head read, a head older than `not_before` (the main block's time, review F4), or no canary (review F3: whatever the reason)
        leaves the chain in doubt: every later read raises RpcError, so its accounts are read-failed (as
        _NoEndpoint), never not-seen. A replay that lacks the head or the pick's block lines raises MissingRead
        here, and at every later read."""
        if not self.latest or self.failed or self.floor is not None:
            return
        if not_before is not None:
            self.not_before = not_before
        if self.not_before is None:       # F2b review F7: no main-block time to check against is doubt, not no check
            self.failed = "%s: no main-block time to check the newest block against" % self.ref
            return
        if self.head is None:
            try:
                head = self._own_read(HEAD_TAPE, "latest", HEAD, [])
                if not (isinstance(head, dict) and _quantity(head.get("number")) and _quantity(head.get("timestamp"))):
                    raise RpcError("not a block header: %s" % json.dumps(head)[:80])
            except RpcError as exc:
                self.failed = "%s: newest block not read (%s)" % (self.ref, exc)
                return
            self.head, self.block, self.ts = head, int(head["number"], 16), int(head["timestamp"], 16)
            if self.ts < self.not_before:
                self.failed = "%s: newest block %d is older than the main block (%d < %d)" % (
                    self.ref, self.block, self.ts, not_before)
                return
        if self.inner is not None and not hasattr(self.inner, "canary"):
            self.failed = "%s: no canary (the chain client carries none)" % self.ref
            return
        try:
            self._pick_floor()
        except MissingRead:
            raise
        except Exception as exc:          # review F1: whatever goes wrong in the pick, this chain is in doubt
            self.failed = "%s: no canary (%s: %s)" % (self.ref, type(exc).__name__, exc)

    def _pick_floor(self):
        """F2: the evidence chain's canary, rpc.Rpc's X-CANARY with a floor. Its expected value comes from a signed
        transaction, not from a host: in block N - ROW_LAG, or up to CANARY_LOOKBACK blocks before it, the first ordinary
        signed transaction (sigrecover.tx_floor: sender recovered from its signature, its nonce n) gives "the
        sender's nonce at N is at least n + 1". That read then rides in every request to the chain's hosts (F2b: at
        the row's block, which holds as a nonce never falls). A block
        not read or malformed, or no such transaction within the bound: the chain is in doubt for the run."""
        import sigrecover
        cid = int(self.ref.split(":")[1])
        # F2b review F1: the look-back starts ROW_LAG blocks below the head, so a row's read block (its own head less
        # ROW_LAG, never below the floor's block) exists whenever the row's head is at or past the reading's
        top = self.block - ROW_LAG
        for b in range(top, max(top - CANARY_LOOKBACK, 0) - 1, -1):
            try:
                blk = self._send([("eth_getBlockByNumber", [hex(b), True])])[0]
            except RpcError as exc:
                self.full_tx = self.full_tx or False
                self.failed = "%s: no canary, block %d not read (%s)" % (self.ref, b, exc)
                return
            if not (isinstance(blk, dict) and _quantity(blk.get("number")) and int(blk["number"], 16) == b
                    and isinstance(blk.get("transactions"), list)):
                self.full_tx = self.full_tx or False
                self.failed = "%s: no canary, block %d is not a block with its transactions" % (self.ref, b)
                return
            if blk["transactions"] and all(isinstance(x, dict) for x in blk["transactions"]):
                self.full_tx = True       # tester: hashes only, or no transaction, is no proof of a full block
            else:
                self.full_tx = self.full_tx or False
            # F2b (CTO review 09, finding 3): the floor proves state at its own block, so that block must not be older
            # than the main block; blocks only get older going back, so the pick ends here (doubt)
            if not (_quantity(blk.get("timestamp")) and int(blk["timestamp"], 16) >= self.not_before):
                self.failed = "%s: no canary, block %d is older than the main block and no block after it up to %d " \
                              "holds an ordinary signed transaction" % (self.ref, b, top)
                return
            for tx in blk["transactions"]:
                got = sigrecover.tx_floor(tx, cid) if isinstance(tx, dict) else None
                if got:
                    self.floor, self.floor_sender = {"block": b, "floor": got[1]}, got[0]
                    if self.inner is not None:
                        self.inner.canary = [("eth_getTransactionCount", [got[0], hex(self.block)], got[1])]
                        self.inner.canary_drop_all = True
                    return
        self.failed = "%s: no canary, no ordinary signed transaction in blocks %d to %d" % (
            self.ref, max(top - CANARY_LOOKBACK, 0), top)

    def canary_summary(self):
        """F2, summary.json `evidence_canary` (a report: no consumer reads it yet): the floor's block and its
        look-back depth (`source`, blocks below N: ROW_LAG or more), the canary answers judged in this run, the hosts of this chain
        dropped, why the chain is in doubt (null if it is not), whether a block with its transactions was served
        (null: never asked), whether block N was still readable after the last row (null: not asked), and how
        many rows ended in doubt because of this chain."""
        log = getattr(self.inner, "canary_log", [])
        hosts = {h for h, *_ in log}
        b = (self.floor or {}).get("block")
        return {"block": b, "source": None if b is None else self.block - b, "checks": len(log),
                "dropped": sorted(h for h in hosts if h in net.counts()["dropped_hosts"]), "doubt": self.failed,
                "full_tx_block": self.full_tx, "end_readable": self.end_readable,
                "rows_in_doubt": self.rows_in_doubt}

    def end_check(self):
        """F2 pilot report: ONE read, after the last row, of the header of the OLDEST block any row read at on this
        chain (F2b review F4: the one most likely gone; null if no row read here), on the tape (recorded, replayed);
        true when it gives the hash that row read. A report field only: no figure depends on it, a failure is false. Not asked
        for a chain in doubt, in a stopped run, or in a replay whose recording lacks it (null). SR part 2 review F3: not
        asked either (null) when the read, with every retry rpc.py may make, could reach a ceiling or the time bound:
        a report-only read must never stop a finished reading and so lose its rows."""
        if not self.latest or self.oldest_read is None or self.failed or net.stopped():
            return
        n = 2 * len(getattr(self.inner, "endpoints", None) or [None])           # rpc.Rpc._send's attempts at most
        if net.past_bound(n, n * (net.TOTAL_SECONDS + net.TIMEOUT + 1)):     # each bounded by net, plus its pause
            return
        item = ("eth_getBlockByNumber", [self.oldest_read["number"], False])
        if self.inner is None and self.fx.get(self._key(*item)[2]) is None:
            return
        try:
            with self._no_canary():               # F2b: a header read; the canary rides at the last row's block
                got = self._send([item])[0]
        except (RpcError, MissingRead):
            self.end_readable = False
            return
        self.end_readable = isinstance(got, dict) and got.get("hash") == self.oldest_read.get("hash")

    def _canary_lines(self, start):
        """F2: every canary answer of an evidence chain goes on the tape under its own key (review F6 and the
        tester's two cases): chain `<ref>#canary`, the canary's block (F2b: its row's), params [host, its place in the run's canary log, sender],
        a passing answer as the host gave it, any other as `error`. So a canary answer never merges with a row's
        read of the same account (a row's failed read stays failed in the replay), and two hosts' answers never
        clash. A replay reads none of them: it sends no canary, and picks the floor from the block lines."""
        for i, (h, m, p, r, ok) in enumerate(getattr(self.inner, "canary_log", [])[start:], start):
            line = {"chain": self.ref + CANARY_TAPE, "block": int(p[-1], 16), "method": m, "params": [h, i] + p[:-1],
                    "result": r if ok else None, "outcome": "value" if ok else "error"}
            self.recorded[_fkey(line["chain"], line["block"], m, line["params"])] = line

    def _own_read(self, suffix, block, item, extra):
        """F2b: one header read (the newest block, or the block a row reads at), on the tape under its own key (chain
        `<ref><suffix>`, `block`, params the item's and `extra`), so no such line ever answers another read. Sent
        without the canary: its floor rides at the previous row's block, which a host keeping a short history may no
        longer hold (a wrong drop); a header's own checks are its number and time. A replay takes the answer from
        that line, or raises MissingRead."""
        params = item[1] + extra
        k = _fkey(self.ref + suffix, block, item[0], params)
        x = self.fx.get(k)
        self._gate(x is None)
        if x is not None:
            if x["outcome"] == "error":
                raise _failed(x)
            return x["result"]
        if self.inner is None:
            self._miss(k)
        line = {"chain": self.ref + suffix, "block": block, "method": item[0], "params": params}
        try:
            with self._no_canary():
                r = self.inner.send([item])[0]
        except RpcError as exc:
            self._gate(False)                     # refused by the stop: not a read that failed at the hosts
            self.recorded[k] = _error_line(line, exc)
            raise
        self.recorded[k] = dict(line, result=r, outcome="value")
        return r

    @contextlib.contextmanager
    def _no_canary(self):
        """F2b: a header read (a head, the end check) goes without the canary, which rides at the last row's block:
        a host with a short history may no longer hold it, and would be dropped for a read that needs no state."""
        canary = getattr(self.inner, "canary", None)
        if canary:
            self.inner.canary = None
        try:
            yield
        finally:
            if canary:
                self.inner.canary = canary

    def new_row(self, row_id):
        """F2b (discover.discover_rows, before each row): this chain's next read reads the row's own newest block."""
        self.row, self.row_head, self.row_block, self.row_failed = row_id, None, None, None

    def _row_pin(self):
        """F2b (CTO review 09, finding 1; review F1): at the row's first read on this chain, its newest block n, then
        the header of block n - ROW_LAG, the block the row reads at; the floor's canary rides at it. Either header
        failed or malformed, or the read block's time before the main block's (the same second passes, as the floor
        and pin_head), or the read block below the floor's block: this row's reads on the chain fail (read-failed,
        never not-seen); the next row reads its own. A host dropped (its canary failed) is lost for every later row
        of the reading. Both headers are on the tape (`<ref>#row`, the row id after the params)."""
        if self.row_head is not None or self.row_failed:
            return
        try:
            if self.not_before is None or self.floor is None:      # review F7: never a skipped check
                raise RpcError("no main-block time or floor to check against")
            head = self._own_read(ROW_TAPE, "latest", HEAD, [self.row])
            if not (isinstance(head, dict) and _quantity(head.get("number"))):
                raise RpcError("newest block: not a block header: %s" % json.dumps(head)[:80])
            n = int(head["number"], 16) - ROW_LAG
            if n < self.floor["block"]:
                raise RpcError("block %d (newest - %d) is below the canary's block %d" % (n, ROW_LAG, self.floor["block"]))
            blk = self._own_read(ROW_TAPE, n, ("eth_getBlockByNumber", [hex(n), False]), [self.row])
            if not (isinstance(blk, dict) and _quantity(blk.get("number")) and int(blk["number"], 16) == n
                    and _quantity(blk.get("timestamp")) and isinstance(blk.get("hash"), str)):
                raise RpcError("block %d: not its block header: %s" % (n, json.dumps(blk)[:80]))
            ts = int(blk["timestamp"], 16)
            if ts < self.not_before:
                raise RpcError("block %d is older than the main block (%d < %d)" % (n, ts, self.not_before))
        except RpcError as exc:
            self.row_failed = "%s: row %s: block to read not usable (%s)" % (self.ref, self.row, exc)
            return
        self.row_head, self.row_block = blk, n
        if self.oldest_read is None or n < int(self.oldest_read["number"], 16):
            self.oldest_read = blk
        if self.inner is not None:        # a nonce never falls: "at least n + 1" holds at every later block
            self.inner.canary = [("eth_getTransactionCount", [self.floor_sender, hex(n)], self.floor["floor"])]

    def _ready(self):
        self.pin_head()
        if self.failed:
            raise RpcError(self.failed)
        if self.latest:
            self._row_pin()
            if self.row_failed:
                raise RpcError(self.row_failed)

    def _tracked(self, items, f):
        """F2 pilot report (rows_in_doubt) only: every read through send and batch notes whom it was for. It
        returns or raises exactly what `f` does."""
        who = {p[0].lower() for m, p in items if m in STATE_METHODS and p and isinstance(p[0], str)}
        try:
            out = f()
        except RpcError:
            self.unread |= who
            self.blind = self.blind or not who
            raise
        self.unread -= who
        return out

    def send(self, items):
        items = [(m, list(p)) for m, p in items]
        return self._tracked(items, lambda: self._send_items(items))

    def _send_items(self, items):
        self._ready()
        if self.latest and items == [HEAD]:
            return [self.row_head]        # F2b (accounts.py:32): the header of the row's read block (_row_pin)
        if items == [("eth_chainId", [])] and self.chain_id is not None:
            return [self.chain_id]        # X-BATCH (accounts.py:28): a chain's id once per run, the same answer
        if items == [("eth_chainId", [])]:
            self.chain_id = self._send(items)[0]
            return [self.chain_id]
        return self._send(items)

    def _send(self, items):
        self._gate(any(self.fx.get(self._key(m, p)[2]) is None for m, p in items))
        out, live = [None] * len(items), []
        for i, (m, p) in enumerate(items):
            k = self._key(m, p)[2]
            x = self.fx.get(k)
            if x is None:
                if self.inner is None or self.block is None:
                    self._miss(k)
                live.append(i)
            elif x["outcome"] == "error":
                raise _failed(x)
            else:
                out[i] = None if x["outcome"] == "revert" else x["result"]
        if live:
            for i, r in zip(live, self._live([items[i] for i in live])):
                out[i] = r
        return out

    def prefetch(self, items):
        """X-BATCH: the live reads among `items`, as one request -> [((method, params), answer)], each recorded as a
        read made. No split on a failure, nothing recorded then: RpcError, and the caller reads one by one as before.
        Nothing in a replay without --record, nor in a recording that stopped."""
        if self.inner is None or self.block is None or self.fx.get(STOP) or net.stopped():
            raise RpcError("no prefetch")
        live = [(m, list(p)) for m, p in items if self.fx.get(self._key(m, p)[2]) is None]
        if not live:
            return []
        self._gate(True)
        self._pick_canary()               # X-BATCH review X-1: a prefetch is a live read like any other
        from discover import _sound       # X-BATCH fix round 2: the one-by-one path's own check, before any record
        got = [(q, r) for q, r in zip(live, self.inner.send(live)) if _sound(q[0], r)]
        for (m, p), r in got:             # a refused answer is as if not asked: the one-by-one read decides
            self._answered(m, p, r)
        return got

    def _revert_data(self, call, block_tag):
        k = self._key("eth_call", [call, block_tag])[2]
        x = self.fx.get(k)
        self._gate(x is None or (x["outcome"] == "revert" and x["result"] is None))
        if x is not None and not (x["outcome"] == "revert" and x["result"] is None):   # a revert without its data
            if x["outcome"] == "error":
                raise _failed(x)
            return None if x["outcome"] == "value" else x["result"]
        if self.inner is None:
            self._miss(k)
        try:
            data = self.inner.revert_data(call, block_tag)
        except RpcError as exc:
            self._gate(False)
            self._put("eth_call", [call, block_tag], None, "error", exc)
            raise
        if data is None:
            self._live([("eth_call", [call, block_tag])])     # record the answer itself, not a bare "no revert"
        else:
            self._put("eth_call", [call, block_tag], data, "revert")
        return data

    def batch(self, calls):
        calls = [(m, list(p)) for m, p in calls]
        self._tracked(calls, self._ready)  # F2: an evidence chain too reads at its block number (F2b: its row's)
        if self.block is None:
            self._miss(_fkey(self.ref, None, "batch", json.loads(json.dumps(calls))))
        return self.send([(m, p + [hex(self.row_block if self.latest else self.block)]) for m, p in calls])

    def pin_block(self):
        if self.block is None:
            self._miss(_fkey(self.ref, None, "pin_block", []))
        return self.block, self.ts


def _dump(obj):
    return json.dumps(obj, sort_keys=True, indent=1, ensure_ascii=False) + "\n"


def load_rows(path):
    """index/rows.json (S14): a list of rows; ids are plain slugs, targets CAIP-10 with a lower-case address."""
    with open(path, encoding="utf-8") as f:
        rows = json.load(f)
    if not isinstance(rows, list) or not rows:
        raise ValueError("%s: not a non-empty list of rows" % os.path.basename(path))
    seen = set()
    for i, r in enumerate(rows):
        rid, target = r.get("row_id") if isinstance(r, dict) else None, r.get("target") if isinstance(r, dict) else None
        if not isinstance(rid, str) or not ROW_ID.fullmatch(rid) or rid in seen:
            raise ValueError("row %d: row_id %r is not a new plain slug" % (i, rid))
        if not isinstance(target, str) or not TARGET.fullmatch(target):
            raise ValueError("row %s: target %r is not eip155:<id>:<lower-case address>" % (rid, target))
        seen.add(rid)
    if len({r["target"].rsplit(":", 1)[0] for r in rows}) != 1:
        raise ValueError("rows on more than one chain")
    return rows


def _version(records_dir, rows, ts):
    """Plan's call: the next free `YYYY-MM-DD.N` of the block's date over the rows' records."""
    day = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d")
    n = 0
    for r in rows:
        path = os.path.join(records_dir, r["row_id"] + ".json")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                for v in json.load(f).get("versions", []):
                    head, _, tail = str(v.get("version")).partition(".")
                    if head == day and tail.isdigit():
                        n = max(n, int(tail))
    return "%s.%d" % (day, n + 1)


def _all_in_doubt(chain, e, rows):
    """F2: the one line a run prints when an evidence chain in doubt (or with every host dropped) made every
    account read-failed: the chain is in doubt, or every row of the run is in doubt because of it."""
    if e.get("rows_in_doubt") and (e.get("doubt") or e["rows_in_doubt"] >= rows):
        return "all %d rows in doubt: evidence chain %s had no usable host" % (e["rows_in_doubt"], chain)
    return None


def results_markdown(summary, results):
    """Every figure here is copied from `results` (CS 5 strings) or `summary`; none is computed here."""
    out = ["# Scanner run %s" % summary["run_id"], "",
           "Rules %s, count_default false. Chain %s, block %s." % (summary["rules"], summary["chain"], summary["block"]),
           "Two lines per row: the full-power headline, then the limited-power headline, each with its power.",
           ""]
    if summary.get("error"):
        out += ["Run failed: %s" % summary["error"], ""]
    out += [_all_in_doubt(c, e, len(summary["rows"])) for c, e in sorted((summary.get("evidence_canary") or {}).items())
            if _all_in_doubt(c, e, len(summary["rows"]))]
    for row in summary["rows"]:
        out.append("## %s" % row["row_id"])
        res = results.get(row["row_id"])
        if res is None:
            out += ["- %s: %s" % (row["state"], row.get("error", "")), ""]
            continue
        for label, key in (("full", "headline_full"), ("limited", "headline_limited")):
            r = res["powers"][res[key]]
            out.append("- %s power, %s: %s%s" % (label, res[key], r["display"],
                                                  " (%s)" % r["display_also"] if r["display_also"] else ""))
        out.append("")
    return "\n".join(out)


def _other_chains(main_id):
    """{CAIP-2 id: (latest, endpoints)}: every chain a live run reads besides the main one."""
    out = {"eip155:%d" % cid: (False, urls) for cid, _, urls in CHAINS.values() if cid != main_id}
    out.update({"eip155:%d" % cid: (True, urls) for cid, urls in EVIDENCE.values()})
    return out


class _NoEndpoint:
    """An evidence chain no endpoint serves: every read raises RpcError (discover: `read-failed`; control-0: the row
    fails)."""
    # ponytail: the raise discards the main chain's own evidence too, so one evidence chain down makes every account
    # read-failed, a visible key included (review point 7: over-doubt only); a per-chain catch in account_class that
    # adds doubt only where the class would be not-seen keeps the information, if whole runs go unresolved too often.
    latest = True
    http_requests = 0

    def __init__(self, why):
        self.why = why

    def send(self, items):
        raise RpcError(self.why)

    batch = send


def _others_live(main_id, log):
    others = {}
    for ref, (latest, urls) in _other_chains(main_id).items():
        if latest:
            cid = int(ref.split(":")[1])
            urls = [url for url in urls if serves(url, cid)]
            if not urls:      # X-03: kept, every read fails, so each account is read-failed doubt, never not-seen
                print("evidence chain %s not read: no endpoint answered with its chain id" % ref)
                others[ref] = _NoEndpoint("%s: no endpoint answered with its chain id" % ref)
                continue
        others[ref] = Rpc(endpoints=urls, log=log, latest=latest)
    return others


def _record_state(records, r, version, run_id, block):
    """The row's record with its version set to `scanned` (5.7), not written. Raises if the move is refused."""
    import graph
    path = os.path.join(records, r["row_id"] + ".json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            rec = json.load(f)
    else:
        rec = {k: r.get(k) for k in ("row_id", "name", "category", "target", "address_source")}
        rec["versions"] = []
    graph.set_state(rec, version, "scanned", "scan.py")
    [v for v in rec["versions"] if v["version"] == version][-1].update(block=block, scan_run=run_id)
    return path, rec


def _row_error(exc):
    import graph
    if isinstance(exc, graph.LockedError):
        return "record locked by another command (%s)" % _clean(exc)
    return _clean("%s: %s" % (type(exc).__name__, exc))


def _strict_json(data):
    """index/cmd.py's strict_json (stdlib, graph and net only), loaded by path under reconcile's module name."""
    import importlib.util
    name = "pqs_index_cmd"
    if name not in sys.modules:
        path = os.path.join(ROOT, "index", "cmd.py")
        if not os.path.isfile(path):
            raise ValueError("index/cmd.py is not in this folder, so overrides cannot be used")
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    return sys.modules[name].strict_json(data)


def main_control1(args, chain=None, others=None, packs_dir=None):
    import discover
    import graph
    import logsource
    import overrides
    import routes
    log = lambda m: print(_clean(m), file=sys.stderr)    # rpc.py's rotation lines hold node text
    out, run_id = args.out, os.path.basename(os.path.normpath(args.out))
    records = args.records or os.path.join(ROOT, "index", "records")
    over_dir = args.overrides or os.path.join(ROOT, "index", "overrides")
    try:
        rows = load_rows(args.address_list)
        fx, fx_chains = load_fixtures(args.replay) if args.replay else (None, {})
    except (OSError, ValueError) as exc:
        print("refused: %s" % _clean(exc))
        return 1
    old = sorted({x["chain"] for x in (fx or {}).values() if isinstance(x, dict) and x["block"] == "latest"
                  and "#" not in x["chain"]})
    if old:     # F2: recorded when an evidence chain was read at "latest" per read; F2b: or with F2's one head per
        # reading (its head line sits under the bare chain name); never replayed as an answer
        print("refused: fixtures hold reads at \"latest\" on %s (recorded before F2b's head per row); record again"
              % ", ".join(old))
        return 1
    ref = rows[0]["target"].rsplit(":", 1)[0]
    main_id = int(ref.split(":")[1])
    offline = bool(args.replay) and not args.record
    if offline:
        inner = None
    elif chain is not None:
        inner = chain
    else:
        urls = [u for c_id, _, u in CHAINS.values() if c_id == main_id]
        if not urls:
            print("refused: no endpoints for %s" % ref)
            return 1
        inner = Rpc(endpoints=urls[0], log=log, main=True)
    try:      # every chain read at one block names its newest block, before the run folder exists: exit 3 if none does
        block = args.block if args.block is not None else inner.pin_block()[0]
        live = {} if offline else {c: ("latest" if getattr(o, "latest", False) else o.pin_block()[0], o) for c, o in
                                   (others if others is not None else _others_live(main_id, log)).items()}
    except RpcError:
        if net.stopped():
            print("run stopped: %s" % _clean(net.stopped()), file=sys.stderr)
            return 1
        if net.is_live():
            print("no host answered when asked for the newest block, so nothing was read or written (the hosts tried "
                  "are in the request log)", file=sys.stderr)
        else:
            print("live reads are off, so no host was asked and nothing was written; --live LOG turns them on "
                  "(exposure-scanner/LIVE-READS.md)", file=sys.stderr)
        return 3
    tape = Tape(ref, block, inner, fx)
    if offline:   # every chain a live run would read; one the fixtures lack fails as a missing read when asked
        wanted = {c: getattr(o, "latest", False) for c, o in others.items()} if others is not None else \
            {c: latest for c, (latest, _) in _other_chains(main_id).items()}
        built = {}
        for c, latest in wanted.items():
            blocks = fx_chains.get(c, set())
            if latest:
                b = "latest"
            elif len(blocks) > 1:
                print("refused: fixtures hold %s at more than one block" % c)
                return 1
            else:
                b = next(iter(blocks)) if blocks else None
            built[c] = Tape(c, b, None, fx, latest=latest)
        others = built
    else:
        others = {c: Tape(c, b, o, fx, latest=getattr(o, "latest", False)) for c, (b, o) in live.items()}
    others = dict(sorted(others.items()))
    tapes = [tape] + list(others.values())

    def write_fixtures():
        if args.record:
            os.makedirs(args.record, exist_ok=True)
            lines = sorted(json.dumps(x, sort_keys=True, separators=(",", ":")) + "\n"
                           for t in tapes for x in t.recorded.values())
            if net.stopped():             # X-NET-3 round 2: the recording carries the stop; its replay stops the same
                lines.append(json.dumps({STOP: net.stopped()}) + "\n")
            graph.write_atomic(os.path.join(args.record, "calls.jsonl"), "".join(lines))
            graph.write_atomic(os.path.join(args.record, FORMAT_FILE), json.dumps(FIXTURE_FORMAT, sort_keys=True) + "\n")

    summary = {"run_id": run_id, "rules": "control-1", "count_default": False, "chain": ref, "block": block,
               "block_hash": None, "block_time_utc": None, "version": args.version, "depth": args.depth,
               "logs": args.logs or "none", "replay": bool(args.replay),
               "record": bool(args.record),
               "rows": [{"row_id": r["row_id"], "target": r["target"], "state": "not-reached"} for r in rows],
               "failed": [], "log": [], "requests": [], "error": None}
    results, failed = {}, {}

    def finish(code):
        """summary.json and results.md, whatever happened (item 5 of the S12b review)."""
        for row in summary["rows"]:
            if row["row_id"] in failed:
                row.update(state="failed", error=failed[row["row_id"]])
        summary["failed"] = [{"row_id": k, "error": failed[k]} for k in sorted(failed)]
        summary.update(net.counts())      # X-NET-3 R4: equal to the `send` lines of this process's log
        summary["halts_as_reverts"] = rpc.halts_read   # ruling A: classed live in this process; a replay reads 0
        summary["evidence_canary"] = {t.ref: t.canary_summary() for t in tapes[1:] if t.latest}   # F2
        for c, e in summary["evidence_canary"].items():
            if _all_in_doubt(c, e, len(summary["rows"])):
                print(_all_in_doubt(c, e, len(summary["rows"])))
        # R2-FLOOR 8 (b): the operator of each host asked (its last two labels), and the endpoint lists the run had
        summary["host_operators"] = {h: rpc.operator("https://" + h) for h in summary["http_requests"]}
        summary["endpoints_sha256"] = hashlib.sha256(json.dumps({"chains": CHAINS, "evidence": EVIDENCE},
                                                                sort_keys=True).encode()).hexdigest()
        os.makedirs(out, exist_ok=True)
        graph.write_atomic(os.path.join(out, "results.md"), results_markdown(summary, results))
        graph.write_atomic(os.path.join(out, "summary.json"), _dump(summary))
        write_fixtures()                  # X-NET-3 M-1: here, so a stop in --values or --bundles gets its stop line
        for k in sorted(failed):
            print("FAILED %s: %s" % (k, failed[k]))
        print("block %d: %d rows scanned, %d failed; wrote %s" % (block, len(results), len(failed), run_id))
        return code

    def body():
        agreed = []                       # round 2, L-4: the hash two operators gave, compared after the header
        canaried = hasattr(inner, "pick_canary") and getattr(inner, "main", None) is True   # live main chain only
        if canaried and not fx:           # X-CANARY C2/C3 before the first row; a replay alone sends nothing
            try:
                agreed.append(inner.pick_canary(block))
            except RpcError as exc:
                summary["error"] = ("run stopped: %s" % _clean(net.stopped()) if net.stopped() else
                                    "refused: %s" % _clean(exc))
                print(summary["error"])
                return finish(1)
        elif canaried:                    # --replay with --record: only before the first read the fixtures lack
            def first_live():
                try:
                    agreed.append(inner.pick_canary(block))
                    if summary["block_hash"] not in (None, agreed[0]):   # a header read from the fixtures before
                        raise RpcError("block %d hash is not the one two operators gave" % block)
                except RpcError as exc:   # sticky: no later read goes out without the canary
                    net.stop(net.stopped() or "canary refused: %s" % _clean(exc))
                    raise
            tape.first_live = first_live
        try:              # exit 3: no endpoint (or fixture) serves the block
            header = tape.send([("eth_getBlockByNumber", [hex(block), False])])[0]
            if not isinstance(header, dict) or header.get("number") != hex(block) or not header.get("hash"):
                raise RpcError("no header for block %d" % block)
            tape.send([("eth_getCode", [rows[0]["target"].rsplit(":", 1)[1], hex(block)])])
        except (RpcError, MissingRead) as exc:
            summary["error"] = ("run stopped: %s" % _clean(net.stopped()) if net.stopped() else
                                "block %d not served: %s" % (block, _clean(exc)))
            print(summary["error"])
            return finish(1 if net.stopped() else 3)
        if agreed and header["hash"] != agreed[0]:   # L-4: after every read of this block, the fixtures' too
            net.stop(net.stopped() or "canary refused: block %d hash is not the one two operators gave" % block)
            summary["error"] = "run stopped: %s" % _clean(net.stopped())
            print(summary["error"])
            return finish(1)
        tape.ts = int(header["timestamp"], 16)
        summary["block_hash"] = header["hash"]
        summary["block_time_utc"] = datetime.datetime.fromtimestamp(
            tape.ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        for t in tapes[1:]:   # F2: each evidence chain's newest block, once, before the first row, for the floor
            try:              # (F2b: each row then reads its own head there, so it reads in the run as alone, R1)
                t.pin_head(not_before=tape.ts)    # review F4: a head older than the main block is doubt
            except MissingRead:
                pass          # listed in the tape's `missing`: the run ends with the missing reads, no row written
        for r in rows:
            path = os.path.join(over_dir, r["row_id"] + ".json")
            if os.path.exists(path):
                try:
                    with open(path, "rb") as f:
                        doc = _strict_json(f.read())    # O-1: a duplicate key is refused, as reconcile does
                    overrides.validate_override(doc)
                    if doc["row_id"] != r["row_id"]:
                        raise ValueError("override names row %r" % doc["row_id"])
                    r["override"] = doc
                except (OSError, ValueError) as exc:
                    failed[r["row_id"]] = "override refused: %s" % _clean(exc)
        todo = [r for r in rows if r["row_id"] not in failed]
        logs = None if args.logs in (None, "none") else \
            logsource.LogSource("rpc", chain=tape) if args.logs == "rpc" else logsource.LogSource("blockscout")
        got = {"rows": {}, "log": [], "requests": []}
        try:
            if todo:
                got = discover.discover_rows(tape, todo, block=block, block_hash=header["hash"], others=others,
                                                  logs=logs, max_depth=args.depth, packs_dir=packs_dir)
            error = None
        except MissingRead:
            error = "missing read"
        except Exception as exc:          # outside any row (a row's own failure is in got["failed"])
            error = "discovery failed, no row written: %s" % _clean("%s: %s" % (type(exc).__name__, exc))
        for t in tapes[1:]:               # F2 pilot report: block N read again after the last row; rows in doubt
            # ponytail: `blind` counts every row with a read-failed account, another chain's doubt too (more doubt in
            # the report, never less); an account id passed to Tape.send would make it exact
            t.end_check()
            t.rows_in_doubt = sum(1 for part in got["rows"].values() if t.failed or any(
                n["id"].rsplit(":", 1)[-1].lower() in t.unread or t.blind and n.get("kind") == "account"
                and {"code": "read-failed"} in (n.get("reasons") or []) for n in part["graph"]["nodes"]))
        for rid, exc in got.get("failed", {}).items():    # ROW-INDEP R-3: that row only, as any row's failure
            failed[rid] = "discovery failed: %s" % _row_error(exc)
        todo = [r for r in todo if r["row_id"] not in failed]
        if net.stopped() is None and fx and fx.get(STOP):
            # X-NET-3 M-1: the recorded run stopped after discovery (in --values or --bundles), which a replay does
            # not read through its fixtures. It stops here, before any row: never more rows than the recorded run.
            net.stop("replayed: " + fx[STOP])
        if net.stopped():                 # X-NET-3 R4: every row was in progress (one global walk): none is written
            error = "run stopped, no row written: %s" % _clean(net.stopped())
        summary["log"], summary["requests"] = [_clean(x) for x in got["log"]], [_clean(x) for x in got["requests"]]
        missing = sorted({k for t in tapes for k in t.missing})
        if missing and not net.stopped():  # a replay never fills a default: no row is written
            for k in missing:
                print("missing read: %s" % k)
            summary["error"] = "%d missing reads" % len(missing)
            summary["missing_reads"] = missing
            return finish(1)
        if error:
            summary["error"] = error
            print(error)
            return finish(1)
        for r in list(todo):  # X-CANARY C1: a target with no code at block N is never a one-key row (self-destructed too)
            k = _fkey(ref, block, "eth_getCode", [r["target"].rsplit(":", 1)[1].lower()])
            x = tape.recorded.get(k) or (fx or {}).get(k)             # the answer discovery got, live or replayed
            if x is not None and x["outcome"] == "value" and x["result"] == "0x":
                failed[r["row_id"]] = ("could not be checked: no code at block %d (a host without the block's state "
                                       "answers so; a self-destructed target too)" % block)
                todo.remove(r)
        if args.values:                   # network reads before any row is marked (item 5 of the S12b review)
            try:
                vchain = Rpc(cache_path=os.path.join(out, "value_cache.json"), log=log)
                vblock, _ = vchain.pin_block()
                prices = value.fetch_prices()
                vals = value.read_values([{"address": r["target"].rsplit(":", 1)[1]} for r in rows], vchain, prices)
            except Exception as exc:
                summary["error"] = "values not read, no row written: %s" % _clean("%s: %s" % (type(exc).__name__, exc))
                print(summary["error"])
                return finish(1)
            summary["values"] = {"block": vblock, "prices": prices, "rows": {r["row_id"]: v for r, v in zip(rows, vals)}}
        os.makedirs(records, exist_ok=True)
        version = args.version or _version(records, rows, tape.ts)
        summary["version"] = version
        for r in todo:
            rid = r["row_id"]
            part = got["rows"][rid]
            written = []
            try:
                res = dict(routes.results(part["graph"], r["target"], False), row_id=rid, target=r["target"],
                           block=block, rules="control-1", count_default=False, scan_run=run_id)
                _record_state(records, r, version, run_id, block)          # refused moves fail before any file
                g_text = graph.dumps(part["graph"])
                docs = {"graphs": g_text, "annotations": _dump(part["annotations"]),
                        "results": _dump(res),
                        "evidence": _dump({"schema": "pqs-scanner-evidence/1", "row_id": rid, "target": r["target"],
                                           "block": block, "block_hash": header["hash"], "rules": "control-1",
                                           "scan_run": run_id,      # R2-FLOOR Q2: ties the graph file to the result
                                           "graph_sha256": hashlib.sha256(g_text.encode("utf-8")).hexdigest(),
                                           "evidence": part["evidence"]})}
                with graph.record_lock(records, rid):
                    for sub, text in docs.items():
                        os.makedirs(os.path.join(out, sub), exist_ok=True)
                        graph.write_atomic(os.path.join(out, sub, rid + ".json"), text)
                        written.append(os.path.join(out, sub, rid + ".json"))
                    rec_path, rec = _record_state(records, r, version, run_id, block)
                    graph.write_atomic(rec_path, _dump(rec))              # marked only after the row's files
                results[rid] = res
                next(x for x in summary["rows"] if x["row_id"] == rid)["state"] = "scanned"
            except BaseException as exc:  # this row only (a lock held, a route bound, a refused state change)
                for p in written:
                    os.remove(p)
                if not isinstance(exc, Exception):
                    raise                 # interrupted: the row leaves no file
                failed[rid] = _row_error(exc)
        if args.bundles:
            bundles, summary["bundles"] = _bundles_module(), {}
            for rid in sorted(results):
                try:
                    bundles.build_row_bundle(out, rid, live_state=inner,
                                             out_path=os.path.join(out, "bundles", rid + ".bundle.json.gz"))
                    summary["bundles"][rid] = "built"
                except Exception as exc:  # R-BUN-4: the row goes on without one
                    summary["bundles"][rid] = "not built: %s" % _clean("%s: %s" % (type(exc).__name__, exc))
        if net.stopped():                 # during values or bundles: rows already written stay; the run still failed
            summary["error"] = "run stopped: %s" % _clean(net.stopped())
            print(summary["error"])
            return finish(1)
        return finish(1 if failed else 0)

    try:
        return body()
    except BaseException as exc:      # interrupted: say so in summary.json, then stop
        summary["error"] = _clean("%s: %s" % (type(exc).__name__, exc))
        finish(1)                         # also writes the fixtures: a long recording keeps the reads made so far
        raise




def _bundles_module():
    """index/bundles.py (R04), loaded by path; None until R04 is built."""
    path = os.path.join(ROOT, "index", "bundles.py")
    if not os.path.exists(path):
        return None
    import importlib.util
    spec = importlib.util.spec_from_file_location("pqs_index_bundles", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(argv=None, *, chain=None, others=None, packs_dir=None):
    """`chain`, `others` ({CAIP-2 id: chain}) and `packs_dir` are for tests: a fake chain and made-up packs."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("address_list")
    ap.add_argument("--out", default="out")
    ap.add_argument("--cache", default=None, help="control-0 only (default cache.json)")
    ap.add_argument("--refresh", action="store_true", help="control-0 only: drop the cache and pin a new block")
    ap.add_argument("--depth", type=int, default=None, help="6 under control-0, 8 under control-1")
    ap.add_argument("--values", action="store_true",
                    help="also read supply and holdings (own block, cached in value_cache.json) and prices")
    ap.add_argument("--value-cache", default="value_cache.json")
    ap.add_argument("--rules", default="control-1", choices=RULES)
    new = ap.add_argument_group("control-1 only")
    new.add_argument("--block", type=int)
    new.add_argument("--logs", choices=("none", "rpc", "blockscout"))
    new.add_argument("--bundles", action="store_true")
    new.add_argument("--record", metavar="FIXTURE_DIR", help="a folder without calls.jsonl")
    new.add_argument("--replay", metavar="FIXTURE_DIR", action="append",
                     help="repeatable; without --record no network is used at all")
    new.add_argument("--records", metavar="DIR", help="row records (default index/records)")
    new.add_argument("--overrides", metavar="DIR", help="CS 6 overrides (default index/overrides)")
    new.add_argument("--version", help="dataset version id (default: YYYY-MM-DD.N of the block's date)")
    new.add_argument("--operators", metavar="A,B", help="only these operators' hosts (registrable domains), in this "
                     "order, on every chain")
    new.add_argument("--endpoints", metavar="FILE", help="your own keyed endpoints, `chain url` a line, asked first; "
                     "only their hosts are logged")
    net.add_live_flag(ap)
    net.add_ceiling_flags(ap)
    args = ap.parse_args(argv)
    if args.endpoints:
        rpc.add_private(args.endpoints)
    ops = None if args.operators is None else args.operators.split(",")
    lists = [us for _, _, us in CHAINS.values()] + [us for _, us in EVIDENCE.values()]
    for op in ops or ():                  # exit 2 before anything is sent
        if op in rpc.RELAYS or not any(rpc.operator(u) == op for us in lists for u in us):
            ap.error("--operators: %r is no operator of rpc.py's endpoints, or is a relay" % op)
    if ops is not None and not all(rpc.chosen(us, ops) for us in lists):
        ap.error("--operators: a chain is left with no host")
    if ops is not None and (args.values or args.logs == "blockscout"):
        ap.error("--operators: not with --values or --logs blockscout (they ask hosts outside the set)")
    rpc.OPERATORS = ops
    net.apply_ceilings(args, ap)
    net.apply_live(args)
    if args.rules == "control-0":
        used = ["--" + k for k in ("block", "logs", "bundles", "record", "replay", "records", "overrides", "version")
                if getattr(args, k) not in (None, False)]
        if used:
            ap.error("%s: only with --rules control-1" % ", ".join(used))
        args.depth = 6 if args.depth is None else args.depth
        args.cache = "cache.json" if args.cache is None else args.cache
        return main_control0(args)
    if args.refresh or args.cache is not None:
        ap.error("--refresh and --cache: only with --rules control-0 (control-1 keeps no cache)")
    args.depth = 8 if args.depth is None else args.depth
    offline = bool(args.replay) and not args.record
    if offline and args.block is None:
        ap.error("--replay needs --block")
    if offline and (args.values or args.bundles or args.logs == "blockscout"):
        ap.error("--values, --bundles and --logs blockscout need the network; --replay without --record has none")
    if args.record and (os.path.exists(os.path.join(args.record, "calls.jsonl")) or any(
            os.path.realpath(args.record) == os.path.realpath(d) for d in args.replay or [])):
        ap.error("--record: the folder already holds fixtures or is a --replay folder; nothing is overwritten")
    if os.path.isdir(args.out) and os.listdir(args.out) or os.path.exists(args.out) and not os.path.isdir(args.out):
        ap.error("--out: not an empty folder; a run is written into a new one")
    if args.bundles and _bundles_module() is None:
        print("--bundles: index/bundles.py (R04) is not built yet")
        return 2
    return main_control1(args, chain=chain, others=others, packs_dir=packs_dir)


if __name__ == "__main__":
    sys.exit(main())
