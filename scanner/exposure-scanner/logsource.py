# SPDX-License-Identifier: Apache-2.0
"""Event logs with coverage records (index design R-LOG-1 to R-LOG-6).

Every query returns the block ranges actually answered. A range is counted only when its whole answer is known:
an answer as long as the backend's page cap may have been cut, so its last block is asked again; an answer that
fails ends the query there. Logs only nominate; enumerate_role confirms each member with hasRole at the block.
Read-only: the rpc backend sends eth_getLogs and eth_call through chain.send() (no block tag added, no cache).
"""
import json
import re
import time
import urllib.parse

import net
import rpc

BLOCKSCOUT = "https://eth.blockscout.com/api"   # keyless, Ethereum (R-LOG-1); 300 requests a minute per IP
ROLE_GRANTED = "0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0d"  # RoleGranted(bytes32,address,address)
HAS_ROLE = "0x91d14854"          # hasRole(bytes32,address)
RPC_START, RPC_MIN = 10000, 10   # R-LOG-1: largest accepted range, found by halving from 10,000 down to 10
RPC_MAX_RANGE = 200000           # R-LOG-5: the rpc backend serves only ranges under 200,000 blocks
_WORD_ADDR = re.compile(r"0x0{24}([0-9a-f]{40})")
_ROLE = re.compile(r"0x[0-9a-f]{64}")


class LogError(Exception):
    pass


def http_get(url, timeout=30):
    try:                                                   # probe review P1: no redirect, no proxy, bounded
        return net.fetch(url, timeout=timeout, headers={"accept": "application/json"})
    except net.NetError as exc:                            # host only, never the key in the query
        raise LogError(str(exc)[:200])


_NUM = re.compile(r"0x[0-9a-fA-F]+|[0-9]+")
_HASH = re.compile(r"0x[0-9a-f]{64}")


def _int(v):
    """A block number or log index: an int, a hex or a decimal string. Empty, "0x" or anything else raises."""
    if type(v) is int and v >= 0:
        return v
    if isinstance(v, str) and _NUM.fullmatch(v):
        return int(v, 0) if v.startswith("0x") else int(v)
    raise LogError("not a number: %r" % (v,))


class LogSource:
    def __init__(self, backend, *, chain=None, http_get=None):
        if backend not in ("blockscout", "rpc", "none"):
            raise ValueError("unknown log backend %r" % (backend,))
        if backend == "rpc" and chain is None:
            raise ValueError("the rpc backend needs a chain")
        self.backend, self.chain = backend, chain
        self.http_get = http_get or globals()["http_get"]
        self.pause = 0 if http_get else 0.2
        self.page = 1000 if backend == "blockscout" else 10000   # an answer this long may have been cut
        self.width, self._good, self._bad = RPC_START, 0, None
        self._asked = 0
        self._spans = {}     # rpc: ranges answered so far per address, merged (R-LOG-5, rulings 12 and 15)

    def _bs(self, **params):
        if self._asked and self.pause:
            time.sleep(self.pause)
        self._asked += 1
        reply = self.http_get(BLOCKSCOUT + "?" + urllib.parse.urlencode(params))
        if not isinstance(reply, dict):
            raise LogError("blockscout: not an object")
        result = reply.get("result")
        if reply.get("status") == "1" and result is not None:
            return result
        if result == [] and reply.get("status") == "0" and str(reply.get("message", "")).lower().startswith("no "):
            return []
        why = rpc._rate_limited(reply)    # X-NET-3 T-2: an HTTP 200 body that says "rate limit" limits the host
        if not why and isinstance(result, str) and rpc._LIMIT_TEXT.search(result):   # round 4 N-1: Etherscan-style
            why = "result: " + result[:80]                 # a list or dict `result` is never pattern-matched
        if why:
            net.mark_limited(net.host(BLOCKSCOUT), why)
        raise LogError("blockscout: %s" % str(reply.get("message"))[:120])

    def _ask(self, address, topics, spans):
        """One request for exactly the ranges [[lo, hi], ...] (blockscout: one) -> a raw list per range. Errors
        propagate (ruling 8)."""
        if self.backend == "blockscout":
            (lo, hi), = spans
            params = {"module": "logs", "action": "getLogs", "fromBlock": lo, "toBlock": hi, "address": address}
            present = []
            for i, t in enumerate(topics):
                if t is None:
                    continue
                if not isinstance(t, str):
                    raise ValueError("the blockscout backend takes one topic per position")
                params["topic%d" % i] = t
                present.append(i)
            for a, b in zip(present, present[1:]):
                params["topic%d_%d_opr" % (a, b)] = "and"
            raws = [self._bs(**params)]
        else:
            raws = self.chain.send([("eth_getLogs", [{"address": address, "topics": list(topics), "fromBlock": hex(lo),
                                                      "toBlock": hex(hi)}]) for lo, hi in spans])
        if not all(isinstance(raw, list) for raw in raws):
            raise LogError("log reply is not a list")
        return raws

    def _trusted(self, got, address, lo, hi):
        """Ruling 7: a reply that may have been cut, is out of order, or holds a foreign entry is not trusted."""
        # ponytail: half the page cap as the cut margin; a backend cutting far below its cap is not seen here
        if len(got) >= self.page // 2:
            return False
        keys = [(e["block"], e["log_index"]) for e in got]
        return keys == sorted(keys) and all(e["address"] == address and lo <= e["block"] <= hi for e in got)

    def get(self, address, topics, from_block, to_block):
        """-> (entries sorted by block and log index, coverage ranges [[lo, hi], ...] actually answered)."""
        if not (type(from_block) is int and type(to_block) is int and 0 <= from_block <= to_block):
            raise ValueError("blocks must be integers with 0 <= from_block <= to_block")
        if self.backend == "none":
            return [], []
        address = address.lower()
        spans = None
        if self.backend == "rpc":
            spans = _merge(self._spans.get(address, []) + [[from_block, to_block]])
            if sum(hi - lo + 1 for lo, hi in spans) >= RPC_MAX_RANGE:
                raise ValueError("the rpc backend serves an address only under %d blocks (R-LOG-5)" % RPC_MAX_RANGE)
        entries, coverage, cursor, limit, alone = [], [], from_block, None, False
        while cursor <= to_block:
            left = to_block - cursor + 1
            w = min(left, self.width) if self.backend == "rpc" else left
            if limit:
                w = min(w, limit)
            # once a width is accepted, the rest of the query in one send (the method note's batched requests); from
            # a batch that fails, or a range in it that is not trusted, on: one range a request, as before
            many = self.backend == "rpc" and not limit and not alone and w == self._good and w < left
            asked = [[lo, min(lo + w, to_block + 1) - 1] for lo in range(cursor, to_block + 1, w)] if many else \
                [[cursor, cursor + w - 1]]
            try:
                raws = self._ask(address, topics, asked)
            except rpc.RpcError:
                if many:
                    alone = True
                    continue
                if self.backend != "rpc" or w <= RPC_MIN:
                    raise                    # a network error stays an RpcError (ruling 8)
                if w <= self._good:          # refused below a width once accepted: start again from here
                    self._good = 0
                self._bad = w
                self.width = max(RPC_MIN, (self._good + w) // 2 if self._good else w // 2)
                continue
            cut = None                       # the width of the first range whose reply is not trusted
            for (lo, end), raw in zip(asked, raws):
                n = end - lo + 1
                if self.backend == "rpc":
                    self._good = max(self._good, n)
                    if self._bad is not None:    # the largest accepted width lies between good and bad
                        self.width = (self._good + self._bad) // 2 if self._bad - self._good > 1 else self._good
                got = [_entry(x) for x in raw]
                if not self._trusted(got, address, lo, end):
                    cut = n
                    break
                entries += got
                if coverage and coverage[-1][1] + 1 == lo:
                    coverage[-1][1] = end
                else:
                    coverage.append([lo, end])
                cursor = end + 1
            if cut is None:                  # every range trusted
                limit = None
                continue
            alone = alone or many            # a batch with a range not trusted: one range a request from here
            if cut == 1:
                break                        # one block that cannot be read whole: coverage ends before it
            limit = cut // 2
        if spans is not None:
            self._spans[address] = spans     # charged only when the request returns (ruling 15)
        entries.sort(key=lambda e: (e["block"], e["log_index"]))
        return entries, coverage


def _merge(ranges):
    out = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return out


def _entry(x):
    """Normalise one log of either backend; a malformed log raises (ruling 8)."""
    try:
        e = {"address": x["address"].lower(), "block": _int(x["blockNumber"]), "tx": x["transactionHash"].lower(),
             "log_index": _int(x["logIndex"]), "topics": [t.lower() for t in x["topics"]],
             "data": x.get("data", "0x")}
    except (KeyError, TypeError, AttributeError):
        raise LogError("malformed log")
    if not _HASH.fullmatch(e["tx"]):
        raise LogError("malformed transaction hash")
    return e


def complete(coverage, deploy_block, snapshot_block):
    """R-LOG-2: the ranges span [deploy_block, snapshot_block] with no gap. Malformed ranges raise (ruling 11)."""
    def whole(v):
        return type(v) is int
    if not (whole(deploy_block) and whole(snapshot_block)) or not isinstance(coverage, (list, tuple)):
        raise ValueError("blocks must be integers")
    for r in coverage:
        if not isinstance(r, (list, tuple)) or len(r) != 2 or not all(whole(v) for v in r) or r[0] > r[1]:
            raise ValueError("bad coverage range %r" % (r,))
    reach = deploy_block - 1
    for lo, hi in sorted(coverage):
        if lo > reach + 1:
            break
        reach = max(reach, hi)
    return deploy_block <= snapshot_block and reach >= snapshot_block


def deployment_block(source, address):
    """-> (block, "recorded" | "assumed"). Blockscout's creation record, else its first log of the address.
    The rpc backend has neither (a first-log search would need the whole history, R-LOG-5): LookupError."""
    if source.backend != "blockscout":
        raise LookupError("no creation record on the %s backend" % source.backend)
    address = address.lower()
    rec = source._bs(module="contract", action="getcontractcreation", contractaddresses=address)
    if rec:
        try:
            named, tx = str(rec[0]["contractAddress"]).lower(), rec[0]["txHash"]
        except (KeyError, TypeError, IndexError):
            raise LogError("malformed creation record")
        if named != address:                 # ruling 10: a record of another contract says nothing of this one
            raise LookupError("creation record names %s, not %s" % (named, address))
        info = source._bs(module="transaction", action="gettxinfo", txhash=tx)
        if not isinstance(info, dict):
            raise LogError("malformed transaction record")
        return _int(info.get("blockNumber")), "recorded"
    logs = source._bs(module="logs", action="getLogs", fromBlock=0, toBlock="latest", address=address)
    if not isinstance(logs, list):
        raise LogError("log reply is not a list")
    if logs:
        got = [_entry(x) for x in logs]
        keys = [(e["block"], e["log_index"]) for e in got]
        # ruling 14: a reply that may be cut may hide earlier logs (same margin as LogSource._trusted)
        if len(got) >= source.page // 2 or keys != sorted(keys):
            raise LookupError("first-log reply may be cut; no assumed deployment block")
        first = got[0]
        if first["address"] != address:     # ruling 10: the assumed first log must be this contract's
            raise LookupError("first log is from %s, not %s" % (first["address"], address))
        return first["block"], "assumed"
    raise LookupError("no creation record and no log for %s" % address)


def enumerate_role(chain, source, at, role, block):
    """R-LOG-3, R-LOG-4 (log part): RoleGranted logs nominate; hasRole at `block` confirms.
    -> {"members", "complete", "coverage"}; complete only with a deployment block and gap-free coverage from it."""
    if not isinstance(role, str) or not _ROLE.fullmatch(role):
        raise ValueError("role must be a 32-byte lower-case hex id")
    at = at.lower()
    try:
        deploy, how = deployment_block(source, at)
    except LookupError:                      # an unreadable reply raises instead (ruling 8)
        deploy, how = None, None
    if deploy is not None:
        start = min(deploy, block)
    elif source.backend == "rpc":
        start = max(0, block - RPC_MAX_RANGE + 2)   # the widest window R-LOG-5 allows; never complete
    else:
        start = 0
    entries, ranges = source.get(at, [ROLE_GRANTED, role], start, block)
    nominees = sorted({m.group(1) for e in entries if len(e["topics"]) > 2
                       for m in [_WORD_ADDR.fullmatch(e["topics"][2])] if m})
    members = []
    for i in range(0, len(nominees), 40):
        part = nominees[i:i + 40]
        calls = [("eth_call", [{"to": at, "data": HAS_ROLE + role[2:] + "0" * 24 + a}, hex(block)]) for a in part]
        for a, res in zip(part, chain.send(calls)):
            if not (isinstance(res, str) and _HASH.fullmatch(res.lower()) and int(res, 16) in (0, 1)):
                raise LogError("role check for 0x%s gave no clear answer: %r" % (a, res))   # ruling 9
            if int(res, 16) == 1:
                members.append("0x" + a)
    return {"members": members,
            "complete": deploy is not None and complete(ranges, deploy, block),
            "coverage": {"backend": source.backend, "at": at, "topics": [ROLE_GRANTED, role],
                         "deployment": None if deploy is None else [deploy, how],
                         "snapshot": block, "ranges": ranges}}
