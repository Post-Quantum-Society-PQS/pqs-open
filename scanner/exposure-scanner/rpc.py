# SPDX-License-Identifier: Apache-2.0
"""Read-only JSON-RPC client for Ethereum and the other chains in CHAINS: endpoint fallback, batching,
pauses, disk cache.

Only the read methods in ALLOWED are ever sent. No keys, no transactions, no API keys.
All state reads are pinned to one block, so a scan is a consistent snapshot.
"""
import collections
import json
import os
import re
import time
import urllib.parse
import net

# The chain table. One row per EVM chain: its name -> (chain id, the chain's own coin, public endpoints that need no
# key, tried in this order). A further chain is one more row. A host is listed when it needs no key and probe.py finds
# that it answers the scanner's reads in a form the scanner can check.
CHAINS = {
    "ethereum": (1, "ETH", [
        "https://ethereum-rpc.publicnode.com",
        "https://eth.drpc.org",
        "https://eth-mainnet.public.blastapi.io",
        "https://public-eth.nownodes.io",
        "https://eth.llamarpc.com",
        "https://cloudflare-eth.com",
        "https://1rpc.io/eth",
        "https://api.zan.top/eth-mainnet",
        "https://eth.meowrpc.com",
    ]),
    "bnb": (56, "BNB", [
        "https://bsc-mainnet.public.blastapi.io",
        "https://bsc-rpc.publicnode.com",
        "https://public-bsc.nownodes.io",
    ]),
}
ENDPOINTS = CHAINS["ethereum"][2]
# Evidence chains: name -> (chain id, public endpoints). Only an account's code and transaction count
# are read there, as evidence that its key has signed. F2b: each row reads them at its own block, ROW_LAG blocks
# behind the newest block it found (scan.Tape._row_pin), checked by a floor canary; no proof file.
# They are not in the chain table.
EVIDENCE = {
    "base": (8453, ["https://base-rpc.publicnode.com", "https://base-mainnet.public.blastapi.io"]),
    "arbitrum": (42161, ["https://arbitrum-one-rpc.publicnode.com", "https://arbitrum-one.public.blastapi.io"]),
    "optimism": (10, ["https://optimism-rpc.publicnode.com", "https://mainnet.optimism.io"]),
    "polygon": (137, ["https://matic.drpc.org", "https://gateway.tenderly.co/public/polygon"]),
}
ALLOWED = {"eth_blockNumber", "eth_getBlockByNumber", "eth_getCode", "eth_getBalance",
           "eth_getTransactionCount", "eth_getStorageAt", "eth_call", "eth_chainId",
           "eth_getProof",  # a read too; the scanner itself never sends it
           # X-02. Reads with no trailing block tag: use send(), not batch().
           "eth_getLogs",               # index R-LOG: role enumeration, Safe execution logs
           "eth_getTransactionByHash",  # index R-SIG-1: signatures in calldata
           "eth_getBlockByHash", "eth_getTransactionReceipt", "eth_getBlockReceipts"}  # overview 2.2
# X-02/X-03: an eth_call error is a revert ("no such function") only when it
# parses as one: code 3 and revert data that is 0x-hex ("0x" alone counts). Any other error, whatever its message,
# is no answer (the next endpoint, then RpcError): a gas, time, memory or depth limit is never read as a revert.
# ponytail: clients that report a revert without code 3 are read as no answer (over-doubt); widen only with a
# recorded sample from that client.
# Ruling A narrows "the message is never read" for the HALTS table only: an exceptional EVM halt on
# eth_call whose (code, message) is exactly a pair in HALTS is a failed call with no data, as a revert with data
# "0x". One entry per node client, each from an error text actually seen. Only two halt kinds may ever enter:
# invalid opcode and invalid jump destination. Out of gas, stack errors, timeouts and anything not here stay no answer.
# -32000 is any server error, so the exact message alone says invalid opcode: a near miss of it is no answer.
HALTS = {(-32003, "EVM error: InvalidFEOpcode"),   # the text one main-chain host gives for an invalid opcode
         (-32000, "invalid opcode: INVALID")}      # another node client's text for the same halt
halts_read = 0   # eth_call errors classed by HALTS in this process (summary.json `halts_as_reverts`)
# Caches and fixture sets written under the older rules (word lists) may hold a limit error as a revert. Such a cache
# is loaded without its revert entries; its values stay (no rule ever changed what a value is).
CACHE_VERSION = 3
# The stamp a fixture set (`<dir>/format.json`) carries when its `revert` lines were classified under this rule.
# A set without it, or with an older stamp, has every `revert` line read as no answer (scan.load_fixtures).
FIXTURE_FORMAT = {"reverts": "rpc.code-3-hex-data+halts-2", "version": CACHE_VERSION}
# Ruling A: a set stamped under an older rule (code 3 only, or one HALTS pair) is still read with its reverts (each is
# one now too; its halts were recorded as errors, which stay errors).
FIXTURE_FORMATS_READ = (FIXTURE_FORMAT, {"reverts": "rpc.code-3-hex-data+halts-1", "version": CACHE_VERSION},
                        {"reverts": "rpc.code-3-hex-data", "version": CACHE_VERSION})


HEX = frozenset("0123456789abcdef")


class RpcError(Exception):
    pass


def http_post(url, payload, timeout):
    return net.fetch(url, payload, timeout=timeout)       # probe review P1: no redirect, no proxy, bounded


def serves(url, chain_id, transport=http_post):
    """Does the endpoint say it is on this chain? Evidence read from another chain would be false evidence."""
    try:
        return int(Rpc(endpoints=[url], transport=transport)._send([("eth_chainId", [])])[0], 16) == chain_id
    except (RpcError, TypeError, ValueError):
        return False


def _quantity(r):
    return isinstance(r, str) and r[:2] == "0x" and len(r) > 2 and set(r[2:].lower()) <= HEX


def _hex(r):
    return isinstance(r, str) and r[:2] == "0x" and set(r[2:].lower()) <= HEX


def _data(r):
    return _hex(r) and len(r) % 2 == 0


# X-NULL: what a usable answer is, for every allowed method. Anything else is no answer: the next endpoint, then
# RpcError. Null is never usable, so no caller can read a failed read as "no code", "nonce 0", "balance 0" or "not
# found". (eth_getTransactionByHash, eth_getTransactionReceipt, eth_getBlockByHash and eth_getBlockReceipts answer
# null for something the node does not know; every read of ours names one a log or the pinned chain says exists,
# so that null is a failed read too.)
USABLE = {**dict.fromkeys(("eth_chainId", "eth_blockNumber", "eth_getTransactionCount", "eth_getBalance",
                           "eth_getStorageAt"), _quantity),          # 0x-hex with at least one digit
          "eth_getCode": _data,                                       # 0x-hex, whole bytes; "0x" is an answer
          "eth_call": _data,                    # 0x-hex, whole bytes ("0x" is an answer); X-NULL round 2, ruling F1
          **dict.fromkeys(("eth_getBlockByNumber", "eth_getBlockByHash", "eth_getTransactionByHash",
                           "eth_getTransactionReceipt", "eth_getProof"), lambda r: isinstance(r, dict)),
          **dict.fromkeys(("eth_getLogs", "eth_getBlockReceipts"), lambda r: isinstance(r, list))}
assert set(USABLE) == ALLOWED


def _usable(method, result):
    """An answer callers can decode (USABLE). X-02/X-03 fix round, point 2, widened by X-NULL to every method."""
    return method in USABLE and USABLE[method](result)


def _canary_ok(result, ref):
    """X-CANARY: the answer is the reference (a lower-case string); F2: or, for an int reference, a quantity at
    least that (an evidence chain's nonce floor)."""
    if type(ref) is int:
        return _quantity(result) and int(result, 16) >= ref
    return isinstance(result, str) and result.lower() == ref


def _halt(err):
    return isinstance(err, dict) and type(err.get("code")) is int and (err["code"], err.get("message")) in HALTS


def _revert_hex(err):
    """The revert data of an error that is a revert (code 3, 0x-hex data as a string or a dict's string `data`),
    lower case; "0x" for a halt in HALTS (ruling A); else None."""
    if _halt(err):
        return "0x"
    if not isinstance(err, dict) or type(err.get("code")) is not int or err["code"] != 3:
        return None
    data = err.get("data")
    data = data.get("data") if isinstance(data, dict) else data
    # whole bytes only: no true revert data has an odd number of hex digits
    ok = isinstance(data, str) and data[:2] == "0x" and len(data) % 2 == 0 and set(data[2:].lower()) <= HEX
    return data.lower() if ok else None


# X-NET-3 R3, widened in round 3: a rate limit, for a whole reply or one batch item. The host is marked limited
# (net.mark_limited) and the items go to the next host. A false positive only drops a host for the run (fewer
# requests, failed reads: more doubt); a miss only spends requests within the ceilings. A revert-shaped error (code 3,
# or a message that begins "execution reverted" or "revert") is never a limit, whatever its text says: checked first.
LIMIT_CODES = (-32005, 429)          # JSON-RPC error codes, also as a numeric string
HTTP_LIMIT = (429, 503)              # HTTP status of a transport error
_LIMIT_TEXT = re.compile(r"rate[ _-]?limit|too many requests|limit exceeded|quota|throttl", re.I)


def _rate_limited(x):
    """A reason when x (an exception, a non-list reply, or one item's error) is a rate limit; else None."""
    if isinstance(x, dict) and isinstance(x.get("error"), dict):
        x = x["error"]
    if isinstance(x, dict):
        code = x.get("code")
        if isinstance(code, str) and re.fullmatch(r"-?[0-9]+", code.strip()):
            code = int(code)
        # X-NET-3 round 4 (L-2): a revert-shaped error is never a limit, well-formed or not: the scanned contract
        # chooses its text ("limit exceeded", "quota"). It is a revert or a failed read exactly as before round 3.
        msg = x.get("message")
        if (type(code) is int and code == 3) or (
                isinstance(msg, str) and re.match(r"(execution reverted|reverted|revert)\b", msg.strip(), re.I)):
            return None
        if type(code) is int and code in LIMIT_CODES:
            return "code %d" % code
        texts = (x.get("message"), x.get("data"))
    else:
        if getattr(x, "code", None) in HTTP_LIMIT:
            return "HTTP %s" % x.code
        texts = (str(x),)
    for t in texts:
        if isinstance(t, str) and _LIMIT_TEXT.search(t):
            return "message: " + redact(t)[:80]     # written to the request log as the host's limit reason
    return None


# A host that does not serve a method (a whole HTTP 200 body `"error": "Method \"eth_call\" is
# not available for unregistered users"`, or one item's code -32000 "method not available") is not rate-limited: it is
# dropped for this reading (net.drop), so it never counts toward the run's rate-limit rule. A real limit is checked
# first and stays one; a revert-shaped error never drops a host (the contract chooses its text).
_UNSERVED = re.compile(r"\bmethod\b.*\bnot available\b", re.I | re.S)
BATCH_MAX = {}           # host -> the most calls per request it named (-32044 "... Max allowed: N"), for this process


def _unserved(x):
    """A reason when x (a non-list reply or one item's error) says a method is not served; else None."""
    if not isinstance(x, dict) or x.get("code") == 3:
        return None
    msg = next((t for t in (x.get("message"), x.get("error")) if isinstance(t, str)), "")
    if re.match(r"(execution reverted|reverted|revert)\b", msg.strip(), re.I) or not _UNSERVED.search(msg):
        return None
    return "method not served: " + redact(msg)[:80]


def _batch_max(reply):
    """N when a whole reply is -32044 "Too many requests in a batch. Max allowed: N"; else None."""
    err = reply.get("error") if isinstance(reply, dict) else None
    m = isinstance(err, dict) and err.get("code") == -32044 and re.search(r"max allowed: ([0-9]+)",
                                                                          str(err.get("message")), re.I)
    return int(m.group(1)) if m else None


def _host(url):
    """The host a limit is kept for; a bare test name (no host part) stands for itself."""
    h = net.host(url)
    return url if h == "unknown-host" else h


def operator(url):
    """X-CANARY C3: who runs an endpoint, its registrable domain (the last two labels of the host). The 17 endpoints
    in CHAINS and EVIDENCE make 9 operators. ponytail: no public-suffix list; fine while every endpoint sits under a
    two-label domain (a .co.uk host would group wrongly), add the list when one does not."""
    return ".".join(_host(url).lower().rstrip(".").split(".")[-2:])


SECRETS = set()   # each private URL's path segments and query values of 8+ characters (add_private)


def redact(text):
    """Every SECRETS part, wherever it stands in text, as "[key]": a key a node echoes in any shape is never written.
    ponytail: a common 8+ letter path word (a chain name) is redacted too; over-redaction only costs readability."""
    text = str(text)
    for s in sorted(SECRETS, key=len, reverse=True):
        text = text.replace(s, "[key]")
    return text


def add_private(path):
    """The operator's own keyed endpoints: a file of `chain url` lines, each put first in that chain's list.
    Such a URL holds a key, so only an endpoint's host ever reaches a log or an error message."""
    lists = {**{n: us for n, (_, _, us) in CHAINS.items()}, **{n: us for n, (_, us) in EVIDENCE.items()}}
    serves = {_host(u): n for n, us in lists.items() for u in us}
    with open(path) as f:
        for line in f:
            name, _, url = line.strip().partition(" ")
            if not name or name.startswith("#") or url == "PASTE-HERE":
                continue
            u = urllib.parse.urlsplit(url)
            SECRETS.update(x for x in u.path.split("/") + [v for _, v in urllib.parse.parse_qsl(u.query, True)]
                           if len(x) >= 8)
            if name not in lists or not url.startswith("https://"):
                raise ValueError("%s: the line for %r is not `chain https://...`" % (path, name))
            if serves.setdefault(_host(url), name) != name:    # limits and drops are per host: one host, one chain
                raise ValueError("%s: the host on %r's line already serves %r" % (path, name, serves[_host(url)]))
            lists[name].insert(0, url)


def chosen(urls, ops):
    """scan.py --operators: only those operators' hosts, in the order given; all of them when ops is None."""
    return list(urls) if ops is None else [u for op in ops for u in urls if operator(u) == op]


RATE_LIMITED = "rate-limited: no main-chain host left that is not limited"
CANARY_STOP = "canary: no main-chain host left that is not dropped or limited"
RELAYS = ("llamarpc.com", "1rpc.io")    # X-CANARY round 2, L-5: relays, never one of the two operators
DEPOSIT = "0x00000000219ab540356cbb839cbe05303d7705fa"   # round 2, M-1 (a): the canary, Ethereum's deposit contract
MAX_ITEMS = 40                           # round 2, L-1: items per request, canary included
OPERATORS = None                         # scan.py --operators: the only operators any Rpc asks, in that order


class Rpc:
    def __init__(self, cache_path=None, endpoints=None, pause=0.35, chunk=40, timeout=30,
                 transport=http_post, log=None, latest=False, main=False):
        self.endpoints = chosen(endpoints or ENDPOINTS, OPERATORS)
        self.main = main                   # the pinned main chain: no host left that is not limited stops the run
        self.latest = latest               # evidence chains: read at the newest block, no snapshot
        self.cache_path, self.pause, self.chunk, self.timeout = cache_path, pause, chunk, timeout
        self.transport, self.log = transport, log or (lambda msg: None)
        self.cache = {"block": None, "timestamp": None, "calls": {}}
        self.http_requests = 0
        self.canary = None                 # X-CANARY: [(method, params, reference lower case)], sent with every batch
        # F2: an evidence chain's canary has an int reference, a floor (scan.Tape._pick_floor): every answer is
        # compared to the floor only (review F5), at or above it passes; every canary failure drops the host (not a
        # limit); each answer is logged
        self.canary_drop_all, self.canary_log = False, []    # [(host, method, params, result or None, passed)]
        if cache_path and os.path.exists(cache_path):
            with open(cache_path) as f:
                self.cache = json.load(f)
            if self.cache.get("version") != CACHE_VERSION:          # older: its reverts are not trusted
                self.cache["calls"] = {k: v for k, v in self.cache.get("calls", {}).items()
                                       if not (v is None and json.loads(k)[0] == "eth_call")}
                self.cache["revert_data"] = {k: v for k, v in self.cache.get("revert_data", {}).items() if v is None}
        # X-NULL: a cached answer that is not usable (a null or "" code from an older run) is asked again
        self.cache["calls"] = {k: v for k, v in self.cache.get("calls", {}).items()
                               if (v is None and json.loads(k)[0] == "eth_call") or _usable(json.loads(k)[0], v)}
        self.cache["version"] = CACHE_VERSION

    def save(self):
        if self.cache_path:
            tmp = self.cache_path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.cache, f)
            os.replace(tmp, self.cache_path)

    def _send(self, items, _reverts=None):
        """items: [(method, params)] -> [result | None]. None means the call reverted.
        _reverts (revert_data only): a dict that receives index -> the node's revert error."""
        global halts_read
        items = list(items)  # checked and sent from the same snapshot
        first = BATCH_MAX.get(_host(self.endpoints[0]), MAX_ITEMS) if self.endpoints else MAX_ITEMS
        cap = max(1, min(MAX_ITEMS, first) - len(self.canary or ()))    # a cap below the canary's length: 1, never 0
        if len(items) > cap and _reverts is None:    # L-1: never more than MAX_ITEMS in one request
            return [r for i in range(0, len(items), cap) for r in self._send(items[i:i + cap])]
        for method, _ in items:
            if type(method) is not str or method not in ALLOWED:
                raise RpcError("refusing non-read method %r" % (method,))
        out, todo, errors = {}, list(range(len(items))), []
        for attempt in range(2 * len(self.endpoints)):
            if not todo or net.stopped():
                break
            for _ in self.endpoints:           # a limited host is never asked again: skip it, no pause, no count
                if not net.is_out(_host(self.endpoints[0])):
                    break
                self.endpoints.append(self.endpoints.pop(0))
            else:
                break
            url = self.endpoints[0]
            cid = {len(items) + k: c for k, c in enumerate(self.canary or ())}     # unused ids, first in the request
            payload = [{"jsonrpc": "2.0", "id": k, "method": m, "params": list(p)} for k, (m, p, _) in cid.items()] + \
                      [{"jsonrpc": "2.0", "id": i, "method": items[i][0], "params": items[i][1]} for i in todo]
            if self.http_requests:
                time.sleep(self.pause)
            self.http_requests += 1
            size = None
            try:
                reply = self.transport(url, payload, self.timeout)
                size = _batch_max(reply)
                if not (size and len(payload) > size > len(cid)):
                    size = None
                if not size and not isinstance(reply, list):
                    err = RpcError("no batch support: " + json.dumps(reply)[:120])
                    err.rate_limit, err.unserved = _rate_limited(reply), _unserved(reply)   # a whole-reply limit
                    raise err
            except Exception as exc:  # network error, HTTP error, bad JSON: try the next endpoint
                errors.append("%s: %s" % (_host(url), exc))
                why = None if isinstance(exc, net.Stopped) else getattr(exc, "rate_limit", None) or _rate_limited(exc)
                if why:
                    net.mark_limited(_host(url), why)
                elif getattr(exc, "unserved", None):
                    net.drop(_host(url), exc.unserved)
                if not isinstance(exc, net.Off):   # this process may send nothing: no host failed, the caller says why
                    self.log("endpoint failed, rotating: %s (%s)" % (_host(url), exc))
                self.endpoints.append(self.endpoints.pop(0))
                continue
            # The host named its batch cap: not a limit; all asked again, split to fit (url stays first). ponytail:
            # answers other hosts gave earlier in this call are asked again; a cap is learnt once per host.
            if size:
                BATCH_MAX[_host(url)] = size
                self.log("%s takes at most %d calls a request: asked again in smaller batches" % (_host(url), size))
                return self._send(items, _reverts)
            failed, why, unserved = [], None, None
            # A malformed reply is never an answer: a non-dict item or a non-int id (True, 1.0) is skipped, and an
            # id that occurs twice gets no answer from this reply (the next endpoint is asked for it).
            reply = [x for x in reply if isinstance(x, dict) and type(x.get("id")) is int]
            if cid:                        # C2: the batch counts only if every canary item is the reference
                got = {k: [x for x in reply if x["id"] == k] for k in cid}
                got = {k: v[0] if len(v) == 1 else {} for k, v in got.items()}
                wrong = [(cid[k], x["result"]) for k, x in got.items() if x.get("error") is None and "result" in x
                         and not _canary_ok(x["result"], cid[k][2])]
                bad = wrong or any(x.get("error") is not None or "result" not in x for x in got.values())
                self.canary_log += [(_host(url), cid[k][0], cid[k][1], x.get("result") if x.get("error") is None
                                     else None, not bad) for k, x in got.items()]
                if wrong:                  # present and wrong: the host may not hold the block's state
                    net.drop(_host(url), redact("canary %s %s answered %s, not the reference" % (
                        wrong[0][0][0], json.dumps(wrong[0][0][1]), json.dumps(wrong[0][1])[:60])))
                if bad:
                    lim = [_rate_limited(x["error"]) for x in got.values() if x.get("error") is not None]
                    if any(lim) and not wrong:
                        net.mark_limited(_host(url), next(w for w in lim if w))
                    elif self.canary_drop_all and not wrong:     # F2: an evidence canary not answered is a drop too
                        net.drop(_host(url), "canary not answered")
                    errors.append("%s: canary %s" % (_host(url), "not the reference" if wrong else "not answered"))
                    self.endpoints.append(self.endpoints.pop(0))     # missing or an error: no answer, the next host
                    continue
            dup = {i for i, n in collections.Counter(x["id"] for x in reply).items() if n > 1}
            if dup & set(todo):
                failed.append("duplicate reply id")
            for item in reply:
                i = item["id"]
                if i not in todo or i in dup:
                    continue
                err = item.get("error")
                if err is None and "result" in item and _usable(items[i][0], item["result"]):
                    out[i] = item["result"]  # a null eth_call result is no answer: None means "reverted" to callers
                elif items[i][0] == "eth_call" and _revert_hex(err) is not None:
                    halts_read += _halt(err)
                    out[i] = None
                    if _reverts is not None:
                        _reverts[i] = err
                else:
                    failed.append(str(err)[:120])
                    why = why or _rate_limited(err)    # one item's rate limit: the host is limited, the rest go on
                    unserved = unserved or _unserved(err)
            if why:
                net.mark_limited(_host(url), why)
            elif unserved:
                net.drop(_host(url), unserved)
            todo = [i for i in todo if i not in out]
            if todo:  # rate limit or a node missing state: ask the next endpoint for the rest
                errors.append("%s: %d unanswered %s" % (_host(url), len(todo), failed[:1]))
                self.endpoints.append(self.endpoints.pop(0))
        if todo and self.main and all(net.is_out(_host(u)) for u in self.endpoints):
            net.stop(CANARY_STOP if any(net.is_out(_host(u)) and not net.is_limited(_host(u)) for u in self.endpoints)
                     else RATE_LIMITED)
        if todo and net.stopped():
            errors.append("run stopped: " + net.stopped())
        if todo:
            raise RpcError("all endpoints failed: " + "; ".join(errors[-4:]))
        return [out[i] for i in range(len(items))]

    def pick_canary(self, block):
        """X-CANARY round 2, before the first row: block N's header and the deposit contract's code, balance and
        deposit_count (slot 0x20) at N, one batch each from the first hosts of two operators that are not relays.
        Refused (RpcError) unless both give the same hash and the same three answers, all usable and the code not
        empty. Those answers are the canary's references. Returns the hash."""
        got, tag = {}, hex(block)
        items = [("eth_getCode", [DEPOSIT, tag]), ("eth_getBalance", [DEPOSIT, tag]),
                 ("eth_getStorageAt", [DEPOSIT, "0x20", tag])]
        for url in list(self.endpoints):
            op = operator(url)
            if op in got or op in RELAYS or net.is_out(_host(url)) or net.stopped():
                continue
            try:
                a = Rpc(endpoints=[url], pause=0, timeout=self.timeout, transport=self.transport,
                        log=self.log)._send([("eth_getBlockByNumber", [tag, False])] + items)
            except RpcError:
                continue
            if isinstance(a[0], dict) and a[0].get("number") == tag and a[0].get("hash"):
                got[op] = a
            if len(got) == 2:
                break
        if len(got) < 2:
            if self.main and all(net.is_limited(_host(u)) for u in self.endpoints):
                net.stop(RATE_LIMITED)
            raise RpcError("block %d: fewer than two operators (relays not counted) answer its header and canary"
                           % block)
        a, b = got.values()
        if a[0]["hash"] != b[0]["hash"]:
            raise RpcError("block %d: two operators give different block hashes" % block)
        if [x.lower() for x in a[1:]] != [x.lower() for x in b[1:]] or a[1] == "0x":
            raise RpcError("no canary: two operators give different answers for the deposit contract at block %d, or "
                           "no code" % block)
        self.canary = [(m, p, x.lower()) for (m, p), x in zip(items, a[1:])]
        return a[0]["hash"]

    send = _send  # public name: allow-list enforced, no block tag appended, no cache

    def revert_data(self, call, block_tag):
        """One eth_call at block_tag. None when it answers; when it reverts, its 0x hex data (a string, or a dict's
        "data"), lower case. Cached under its own key, apart from batch's."""
        store = self.cache.setdefault("revert_data", {})
        key = json.dumps([call, block_tag], sort_keys=True)
        if key not in store:
            reverts = {}
            self._send([("eth_call", [call, block_tag])], reverts)
            store[key] = _revert_hex(reverts[0]) if 0 in reverts else None
            self.save()
        return store[key]

    def pin_block(self):
        """Choose the snapshot block once (kept in the cache file). Returns (number, unix time)."""
        if self.cache["block"] is None:
            number = self._send([("eth_blockNumber", [])])[0]
            block = self._send([("eth_getBlockByNumber", [number, False])])[0]
            self.cache["block"], self.cache["timestamp"] = int(number, 16), int(block["timestamp"], 16)
            self.save()
        return self.cache["block"], self.cache["timestamp"]

    def batch(self, calls):
        """calls: [(method, params)] with no block tag; answered at the pinned block, cached."""
        tag = "latest" if self.latest else hex(self.pin_block()[0])
        keys = [json.dumps([m, p], sort_keys=True) for m, p in calls]
        store = self.cache["calls"]
        missing = [i for i in dict.fromkeys(range(len(calls))) if keys[i] not in store]
        seen, unique = set(), []
        for i in missing:
            if keys[i] not in seen:
                seen.add(keys[i])
                unique.append(i)
        for start in range(0, len(unique), self.chunk):
            part = unique[start:start + self.chunk]
            results = self._send([(calls[i][0], list(calls[i][1]) + [tag]) for i in part])
            for i, result in zip(part, results):
                store[keys[i]] = result
            self.save()
        return [store[k] for k in keys]
