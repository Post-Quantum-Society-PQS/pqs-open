# SPDX-License-Identifier: Apache-2.0
"""Endpoint probe: which public endpoints answer in a form the scanner can trust. Read-only; never run it without the
owner's yes to live reads.

    python3 endpoints.py --out endpoints.json            # rpc.py's Ethereum list; refuses to overwrite
    python3 probe.py --endpoints endpoints.json --calls probe_calls.json --out probe-out
    python3 probe.py --endpoints endpoints.json --calls probe_calls.json --replay probe-out   # offline, from fixtures

endpoints.json: {"eip155:1": ["https://...", ...]} (written by endpoints.py, or the reader's own URLs; https only, or
http to a loopback host). A missing or unreadable --endpoints file is refused (exit 2). probe_calls.json: {"eip155:1": [call, ...]}; a call is {"name", "method", "params", "expect"} or
{"name", "batch": [{"method", "params"}, ...], "expect": [expect, ...]}. expect: {"class": "value" | "revert" |
"error", "value": exact answer, "old_state": true (X-CANARY C4: a value that must not be "0x"; the
endpoint serves old state only when it is), "object": {key: exact value} for an object answer, "chain": true (a wrong value is
"wrong chain"), "data": "some" | "empty" (a revert's data), "info": true (reported, never decides), "agree": true
(compared between endpoints)}. A params string "latest-N" is the first endpoint's eth_blockNumber answer
minus N (an earlier call), one absolute block for every endpoint of the chain (X-CANARY round 2); without one the
call is not sent and reads "failed". A call with "placeholder": true, or any FILL-ME left in it, refuses the run.

Classes: value; revert and error (well-formed JSON-RPC error replies, split by rpc.py's own rule); no answer (a reply
the scanner cannot decode); failed (timeout, transport failure, missing reply, request cap). "failed" never equals an
expectation. Every request goes through net.py (https, no redirect, no proxy, bounded).
"""
import argparse
import itertools
import json
import os
import re
import sys

import net
import rpc

METHODS = {"eth_chainId", "eth_call", "eth_getCode", "eth_getTransactionCount", "eth_getBlockByNumber",
           "eth_blockNumber", "eth_getBalance", "eth_getStorageAt"}
EXPECT_CLASSES = {"value", "revert", "error"}
HEADER = "endpoint probe: agreement is not proof: both can be wrong the same way"
SHOW = 80                    # characters of a value or error printed per line
USABLE_RULE = ("usable: every deciding row as expected (chain id, a call to an address without code, the genesis "
               "block object, the future-block error, the deposit contract's code 2000 blocks back (old state), both revert shapes, the batch matched by id); block number "
               "and the block-1,000,000 rows are informational (the scanner reads recent blocks)")
NOT_PROOF = "agreement between two endpoints is not proof that either is right"


def http_post(url, payload, timeout):
    return net.fetch(url, payload, timeout=timeout)


def check_calls(calls):
    """Refuse placeholders, FILL-ME, malformed calls and any method outside the read-only list, before any request."""
    if "FILL-ME" in json.dumps(calls):
        raise ValueError("a call still holds FILL-ME: fill it from a public source first")
    try:
        for chain, items in calls.items():
            for c in items:
                if c.get("placeholder"):
                    raise ValueError("%s %s is a placeholder: fill it from a public source first" % (chain, c["name"]))
                c["name"]
                expects = c["expect"] if "batch" in c else [c["expect"]]
                if "batch" in c and (not isinstance(expects, list) or len(expects) != len(c["batch"])):
                    raise ValueError("%s %s: one expect per batch item" % (chain, c["name"]))
                for ex in expects:
                    if not isinstance(ex, dict) or ex.get("class") not in EXPECT_CLASSES:
                        raise ValueError("%s %s: an expect needs a class among %s" % (chain, c["name"],
                                                                                      sorted(EXPECT_CLASSES)))
                for m in [x["method"] for x in c["batch"]] if "batch" in c else [c["method"]]:
                    if not isinstance(m, str) or m not in METHODS:
                        raise ValueError("%s %s: method %r is not allowed" % (chain, c["name"], m))
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("malformed call list (%s: %s)" % (type(exc).__name__, exc)) from None


def check_endpoints(endpoints):
    for chain, urls in endpoints.items():
        for u in urls:
            try:
                net.check_url(u)
            except net.NetError as exc:
                raise ValueError("%s: %s" % (chain, exc)) from None


def classify(method, item):
    """One reply item -> (class, value or error, shape). shape: for an eth_call error rpc.py does not read as a revert,
    {"code", "data" present?}, so a reader sees which shape that client uses."""
    if item is None:
        return "failed", None, None
    if not isinstance(item, dict):
        return "no answer", item, None
    if "limited" in item:                         # X-NET-3 M-2: the host is limited, nothing was read
        return "limited", item["limited"], None
    err = item.get("error")
    if err is not None and rpc._rate_limited(err):  # never equal to any expectation (a revert is checked first)
        return "limited", err, None
    if err is not None:
        if not (isinstance(err, dict) and type(err.get("code")) is int):
            return "no answer", err, None
        if method == "eth_call":
            data = rpc._revert_hex(err)
            if data is not None:
                return "revert", data, None
            return "error", err, {"code": err["code"], "data": err.get("data") is not None}
        return "error", err, None
    if "result" in item and rpc._usable(method, item["result"]):
        return "value", item["result"], None
    return "no answer", item.get("result"), None


def judge(got, value, expect):
    """The class reported: got's class, or wrong value / wrong chain against what a correct node says."""
    if got != expect["class"]:
        if got == "value" and expect.get("chain"):
            return "wrong chain"
        return got if got in ("failed", "no answer", "error", "limited") else "wrong value"
    if got == "value" and "object" in expect:
        if not isinstance(value, dict):
            return "wrong value"
        for k, v in expect["object"].items():
            if not isinstance(value.get(k), str) or value[k].lower() != v.lower():
                return "wrong value"
    elif got == "value" and "value" in expect:
        if not isinstance(value, str) or value.lower() != expect["value"].lower():
            return "wrong chain" if expect.get("chain") else "wrong value"
    if got == "value" and expect.get("old_state") and value == "0x":
        return "wrong value"
    if got == "revert" and expect.get("data") and (value == "0x") != (expect["data"] == "empty"):
        return "wrong value"
    return got


def show(value):
    s = json.dumps(value, sort_keys=True)
    return s if len(s) <= SHOW else s[:SHOW - 3] + "..."


class Endpoint:
    """One endpoint: at most `cap` HTTP requests, one retry on a failure, every raw reply kept (host only)."""

    def __init__(self, url, transport=http_post, cap=20, timeout=10):
        self.url, self.host, self.transport, self.cap, self.timeout = url, net.host(url), transport, cap, timeout
        self.sent, self.raw, self.limited = 0, [], None

    def _limit(self, why):
        self.limited = self.limited or why
        net.mark_limited(self.host, why)            # live runs: no other route asks it either

    def ask(self, name, reqs):
        payload = [{"jsonrpc": "2.0", "id": i + 1, "method": m, "params": p} for i, (m, p) in enumerate(reqs)]
        reply = {"failed": "request cap reached (%d)" % self.cap}
        for _ in range(2):                          # the request and at most one retry
            if self.limited or net.is_limited(self.host):
                self.limited = self.limited or "limited earlier in this run"
                reply = {"limited": "not sent: %s" % self.limited}
                break
            if self.sent >= self.cap:
                break
            self.sent += 1
            try:
                reply = self.transport(self.url, payload, self.timeout)
                break
            except Exception as exc:                # network, HTTP, size, time or JSON failure
                reply = {"failed": "%s: %s" % (type(exc).__name__, str(exc).replace(self.url, self.host))}
                why = rpc._rate_limited(exc) or (net.is_limited(self.host) and "HTTP limit")
                if why:
                    self._limit(why)
                    reply = {"limited": reply["failed"]}
                    break
        if isinstance(reply, dict) and "failed" not in reply and "limited" not in reply and rpc._rate_limited(reply):
            self._limit(rpc._rate_limited(reply))   # a whole reply that is a rate limit
            reply = {"limited": reply}
        elif isinstance(reply, list) and any(isinstance(x, dict) and x.get("error") is not None
                                             and rpc._rate_limited(x["error"]) for x in reply):
            self._limit("an item rate-limited")
        self.raw.append({"call": name, "request": payload, "reply": reply})
        if isinstance(reply, dict) and "limited" in reply:
            self.limited = self.limited or "limited when recorded"      # a replay reports it the same way
            return [{"limited": reply["limited"]}] * len(reqs)
        by_id = {x.get("id"): x for x in reply if isinstance(x, dict)} if isinstance(reply, list) else {}
        return [by_id.get(i + 1) for i in range(len(reqs))]     # matched by id, never by position


def probe(chain, url, calls, transport=http_post, cap=20, timeout=10, anchor=None):
    """anchor: {"latest": int} shared by the chain's endpoints; the first block number answered sets it."""
    ep = Endpoint(url, transport, cap, timeout)
    anchor = {} if anchor is None else anchor
    rows, latest = [], None
    for c in calls:
        reqs = [(x["method"], x["params"]) for x in c["batch"]] if "batch" in c else [(c["method"], c["params"])]
        expects = c["expect"] if "batch" in c else [c["expect"]]
        rel = [isinstance(p, str) and re.fullmatch(r"latest-([0-9]+)", p) for _, ps in reqs for p in ps]
        if any(rel) and latest is None:
            items = [None] * len(reqs)                  # no block number from this endpoint: not sent, "failed"
        else:
            reqs = [(m, [hex(latest - int(re.fullmatch(r"latest-([0-9]+)", p).group(1)))
                         if isinstance(p, str) and re.fullmatch(r"latest-([0-9]+)", p) else p for p in ps])
                    for m, ps in reqs]
            items = ep.ask(c["name"], reqs)
        for k, ((m, _), item, ex) in enumerate(zip(reqs, items, expects)):
            got, value, shape = classify(m, item)
            if m == "eth_blockNumber" and got == "value":
                latest = anchor.setdefault("latest", int(value, 16))
            rows.append({"call": "%s[%d]" % (c["name"], k) if "batch" in c else c["name"], "expect": ex,
                         "got": judge(got, value, ex), "value": value, "shape": shape})
    return {"url": url, "host": ep.host, "chain": chain, "rows": rows, "raw": ep.raw, "requests": ep.sent,
            "limited": ep.limited}


def ours_in_doubt(results):
    """Rows where every endpoint (two or more) answered the same way, and not as we expect: our expectation is
    checked first, the endpoints are not blamed."""
    out = set()
    if len(results) < 2:
        return out
    for i, row in enumerate(results[0]["rows"]):
        answers = {(r["rows"][i]["got"], show(r["rows"][i]["value"])) for r in results}
        if len(answers) == 1 and row["got"] not in ("failed", row["expect"]["class"]):
            out.add(row["call"])
    return out


def verdict(result, doubt):
    deciding = [r for r in result["rows"] if not r["expect"].get("info")]
    if any(r["got"] != r["expect"]["class"] for r in deciding if r["call"] not in doubt):
        return "NOT usable"
    if any(r["got"] != r["expect"]["class"] for r in deciding):
        return "UNDECIDED (check our expectation first)"
    return "usable" if deciding else "NOT usable"


def agreement(results):
    """Per call marked "agree" (value calls at a fixed block): the endpoints that gave the same value. A failed or
    undecodable answer agrees with nothing."""
    out = []
    for i, row in enumerate(results[0]["rows"] if results else []):
        if not row["expect"].get("agree"):
            continue
        groups = {}
        for r in results:
            x = r["rows"][i]
            if x["got"] in ("value", "wrong value", "wrong chain"):
                groups.setdefault(show(x["value"]), []).append(r["label"])
        out.append((row["call"], [hs for hs in groups.values() if len(hs) > 1]))
    return out


def old_state(results):
    """C4, round 2: the endpoints whose old-state rows are all as expected and whose answers (the deposit contract's
    code, balance and deposit_count at one block) equal those of endpoints of two operators, relays not counted: an
    endpoint that ignores the block tag answers newer values. None when the chain has no old-state call."""
    if not any(x["expect"].get("old_state") for r in results for x in r["rows"]):
        return None
    ok = [r for r in results if all(x["got"] == x["expect"]["class"] for x in r["rows"] if x["expect"].get("old_state"))]
    vals = {id(r): show([x["value"].lower() if isinstance(x["value"], str) else x["value"]
                         for x in r["rows"] if x["expect"].get("old_state")]) for r in ok}
    return [r for r in ok if len(operators([q for q in ok if vals[id(q)] == vals[id(r)]])) >= 2]


def operators(results):
    return {rpc.operator(r["url"]) for r in results} - set(rpc.RELAYS)


def fixture_names(urls):
    """host plus an index, so two URLs on one host never share a file; never the path."""
    seen = {}
    names = []
    for u in urls:
        h = net.host(u)
        seen[h] = seen.get(h, 0) + 1
        names.append("%s-%d.json" % (h, seen[h]))
    return names


def write_fixture(path, result):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump({"endpoint": result["host"], "chain": result["chain"], "answers": result["raw"]}, f, indent=1,
                  sort_keys=True)


def replay_transport(fixture_path):
    """Answers from a fixture file, by request; nothing is sent."""
    with open(fixture_path) as f:
        answers = {json.dumps(a["request"], sort_keys=True): a["reply"] for a in json.load(f)["answers"]}

    def t(url, payload, timeout):
        reply = answers.get(json.dumps(payload, sort_keys=True))
        if reply is None or (isinstance(reply, dict) and "failed" in reply):
            raise OSError("failed when recorded, or not in the fixture")
        return reply
    return t


def run(endpoints, calls, out_dir=None, transport=None, cap=20, timeout=10, replay=None, out=print):
    check_calls(calls)
    check_endpoints(endpoints)
    out(HEADER)
    summary = {}
    for chain, urls in sorted(endpoints.items()):
        results = []
        names = fixture_names(urls)
        hosts = [net.host(u) for u in urls]
        anchor = {}
        for url, name, h in zip(urls, names, hosts):
            t = transport or (replay_transport(os.path.join(replay, name)) if replay else http_post)
            r = probe(chain, url, calls.get(chain, []), t, cap, timeout, anchor)
            r["label"] = h if hosts.count(h) == 1 else name[:-len(".json")]     # host only, indexed if shared
            if out_dir and not replay:
                write_fixture(os.path.join(out_dir, name), r)
            results.append(r)
        doubt = ours_in_doubt(results)
        for r in results:
            for x in r["rows"]:
                line = "%s  %s  %s  expected %s  got %s  %s" % (r["label"], chain, x["call"], x["expect"]["class"],
                                                               x["got"], show(x["value"]))
                if x["shape"] and x["expect"]["class"] == "revert":
                    line += "  (error code %r, data %s)" % (x["shape"]["code"], "present" if x["shape"]["data"] else "absent")
                if x["expect"].get("info"):
                    line += "  [informational]"
                if x["call"] in doubt:
                    line += "  [every endpoint: check OUR expectation]"
                out(line)
        for r in results:
            ok = sum(x["got"] == x["expect"]["class"] for x in r["rows"])
            out("%s  %s  %d/%d as expected, %d requests: %s" % (r["label"], chain, ok, len(r["rows"]), r["requests"],
                                                                verdict(r, doubt)))
        for call, groups in agreement(results):
            out("%s  %s  agree: %s" % (chain, call, "; ".join(" = ".join(g) for g in groups) or "none"))
        old = old_state(results)
        for r in results if old is not None else ():
            out("%s  %s  old state: %s" % (r["label"], chain, "served" if r in old else "NOT served"))
        out("%s  %s. %s." % (chain, USABLE_RULE, NOT_PROOF))
        summary[chain] = {"usable": [r["label"] for r in results if verdict(r, doubt) == "usable"],
                          "limited": [r["label"] for r in results if r["limited"]],
                          "verdicts": {r["label"]: verdict(r, doubt) for r in results},
                          "check_ours": sorted(doubt), "agree": agreement(results),
                          "old_state": None if old is None else [r["label"] for r in old],
                          "old_state_operators": None if old is None else len(operators(old))}
    return summary


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--endpoints", required=True)
    ap.add_argument("--calls", required=True)
    ap.add_argument("--out", help="directory for the raw answers (one JSON per endpoint: host plus an index)")
    ap.add_argument("--replay", help="classify the fixtures in this directory; nothing is sent")
    ap.add_argument("--cap", type=int, default=20, help="HTTP requests per endpoint at most")
    ap.add_argument("--timeout", type=float, default=10)
    net.add_live_flag(ap)
    net.add_ceiling_flags(ap)
    args = ap.parse_args(argv)
    net.apply_ceilings(args, ap)
    net.apply_live(args)
    try:
        with open(args.endpoints) as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as exc:      # X-NULL part B: a refusal, never an uncaught error
        print("refused: --endpoints %s cannot be read (%s)" % (os.path.basename(args.endpoints), type(exc).__name__))
        return 2
    try:
        with open(args.calls) as f:
            calls_text = f.read()
    except (OSError, UnicodeDecodeError) as exc:      # X-NULL round 2 (F4): as --endpoints
        print("refused: --calls %s cannot be read (%s)" % (os.path.basename(args.calls), type(exc).__name__))
        return 2
    try:
        endpoints = json.loads(text)
        calls = json.loads(calls_text)
        summary = run(endpoints, calls, args.out, cap=args.cap, timeout=args.timeout, replay=args.replay)
    except ValueError as exc:
        print("refused: %s" % exc)
        return 1
    finally:                              # X-NET-3 R4: the same counts as summary.json, equal to the log's send lines
        print("http requests: %s" % json.dumps(net.counts(), sort_keys=True))
    # X-NET-3 M-2, L-4: a stop or a limited endpoint is no clean check
    # X-CANARY C4: fewer than two operators serving old state is no clean check either
    if any(v["old_state_operators"] is not None and v["old_state_operators"] < 2 for v in summary.values()):
        print("old state: served by fewer than two operators")
        return 1
    return 1 if net.stopped() or any(v["limited"] for v in summary.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
