# SPDX-License-Identifier: Apache-2.0
"""Discovery: walks from each row's target to every contract and key that can control it, running the pattern
packs on each node (package S12a; index design R-DISC-1 to R-DISC-5, R-DISC-12).

One global graph per snapshot (R-DISC-4): every row's target is visited in one breadth-first walk, every address is
read once (the chain is wrapped by a memo), and each row's graph is the part of the global graph reachable upward
from its target. Per contract node, in this order (S03b ruling 3): every pattern of every pack, then the power test
(`powertest.test_powers`), then the sweep (`sweep.sweep`). Patterns are loaded from `patterns/*.py` by path; this
file names no pack.

What the driver itself enforces (the packs may not):
- R-DISC-1: a read that fails after every endpoint (`RpcError`) makes the node `not-resolved` with `read-failed`.
- R-DISC-2: nodes at depth `max_depth` get their code read only; a contract there is `not-resolved`, `depth-limit`.
- R-DISC-3: a candidate is never put in the graph by the driver; only an emitted node or edge puts it there.
- R-DISC-5: an emitted edge whose items are all field probes (probes.json) is dropped and logged.
- R-DISC-12: every read the chain served gets a command record with its argv, unless a pack, the power test or the
  sweep already wrote one for it.
- Pack rulings 2, 4, 18, 20, 22: stubs for every id an edge, a list field or `gated_powers` names; kind clashes;
  same-kind merges; a self edge is dropped and its node made `not-resolved` with `unknown-interface`.
- Code is chain truth: no code (or an EIP-7702 marker) makes an account, whatever a pack emitted; an edge into an
  account is dropped and logged.
"""
import copy
import hashlib
import heapq
import importlib.util
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import accounts  # noqa: E402
import graph  # noqa: E402
import overrides  # noqa: E402
import powertest  # noqa: E402
import routes  # noqa: E402
import sweep  # noqa: E402
from keyless import is_keyless  # noqa: E402
from rpc import RpcError  # noqa: E402

PACKS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "patterns")
SHARED_PATTERNS = {25}      # pack ruling 24: table 6.7's row 25 has forms in two packs
REF_FIELDS = ("members", "proposers", "executors", "admins", "cancellers", "guard", "classical")
# R2-FLOOR F3: the fields a keyless holder is taken out of. Not `guard` (Q3): a keyless guard is not cleared.
POSITION_FIELDS = ("members", "proposers", "executors", "admins", "cancellers", "classical")
# R2-FLOOR F1 rule 2: rule fields that only add doubt; they merge to the more doubtful value, never a clash
DOUBT_FIELDS = ("members_complete", "roles_complete", "guard_status", "rule_basis")
_HEX = re.compile(r"0x(?:[0-9a-fA-F]{2})*")


def _sound(method, r):
    """A state read's answer is hex; a call may also revert (None). Anything else came from a broken endpoint."""
    if method not in ("eth_call", "eth_getCode", "eth_getStorageAt", "eth_getTransactionCount"):
        return True
    form = r"0x[0-9a-fA-F]+" if method == "eth_getTransactionCount" else \
        r"0x[0-9a-fA-F]{64}" if method == "eth_getStorageAt" else _HEX.pattern     # a slot is one 32-byte word
    return (r is None and method == "eth_call") or (isinstance(r, str) and re.fullmatch(form, r))


class _RowReads:
    """ROW-INDEP: one row's view of the run's read cache. Reads go through the shared _Once (nothing is sent twice),
    and `served` lists the reads this row asked, so R-DISC-12 records exactly those, as a run of the row alone does."""

    def __init__(self, once):
        self.once, self.served, self._seen = once, [], set()

    def send(self, items):
        items = [(m, list(p)) for m, p in items]
        try:
            got = self.once.send(items)
        except RpcError:                     # the good answers were cached and served: this row asked them
            self._note([(it, self.once.cache[k]) for it, k in ((it, json.dumps(list(it), sort_keys=True))
                                                              for it in items) if k in self.once.cache])
            raise
        self._note(list(zip(items, got)))
        return got

    def _note(self, pairs):
        for (m, p), r in pairs:
            k = json.dumps([m, p], sort_keys=True)
            if k not in self._seen:
                self._seen.add(k)
                self.served.append((m, p, r))

    def batch(self, calls):
        return self.send([(m, list(p) + [hex(self.once.block)]) for m, p in calls])

    def __getattr__(self, name):             # block, prefetch, dry_runs, pin_block, revert_data: the run's own
        return getattr(self.once, name)


def _counted(e):
    """An edge the route rules enter (routes.py): established and unconditional."""
    return e["status"] == "established" and e.get("condition") is None


def _twice(read):
    """R-DISC-1 at the driver: a read that raises RpcError is asked once more; a second RpcError passes on."""
    try:
        return read()
    except RpcError:
        return read()


# ---------------------------------------------------------------- packs

def _load_file(path: str):
    name = "pqs_pack_" + hashlib.sha256(os.path.abspath(path).encode()).hexdigest()[:12]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_packs(directory: str) -> dict:
    """Every `*.py` in `directory` (not `_*`), by path: pattern number -> [function, ...] in file order. A number in
    two files raises, unless it is in SHARED_PATTERNS (pack ruling 24); then every function is kept and run."""
    out, where = {}, {}
    for f in sorted(os.listdir(directory)):
        if not f.endswith(".py") or f.startswith("_"):
            continue
        pats = getattr(_load_file(os.path.join(directory, f)), "PATTERNS", None)
        if not isinstance(pats, dict):
            raise ValueError("%s: no PATTERNS dict" % f)
        for n, fn in pats.items():
            if type(n) is not int or not callable(fn):
                raise ValueError("%s: PATTERNS[%r] is not number -> function" % (f, n))
            if n in out and n not in SHARED_PATTERNS:
                raise ValueError("pattern %d is defined in both %s and %s" % (n, where[n], f))
            out.setdefault(n, []).append(fn)
            where[n] = f
    return dict(sorted(out.items()))


# ---------------------------------------------------------------- reads and their command records

def _rid(argv):
    return "s-" + hashlib.sha256(json.dumps(argv).encode()).hexdigest()[:12]


def _tag(t):
    return t if t == "latest" else str(int(t, 16))


def _argv(method, params, rpc, field="hash"):
    """The cmd-1 argv of one JSON-RPC read (index 5.6), or None for a method we never read."""
    if method == "eth_call":
        c = params[0]
        return ["cast", "call", c["to"].lower(), c["data"].lower()] + (["--from", c["from"].lower()] if c.get("from") else []) \
            + ["-b", _tag(params[1]), "-r", rpc]
    if method in ("eth_getCode", "eth_getTransactionCount"):        # cmd-1: these subcommands take -B
        return ["cast", "code" if method == "eth_getCode" else "nonce", params[0].lower(), "-B", _tag(params[1]), "-r", rpc]
    if method == "eth_getStorageAt":
        return ["cast", "storage", params[0].lower(), params[1].lower(), "-b", _tag(params[2]), "-r", rpc]
    if method == "eth_chainId":
        return ["cast", "chain-id", "-r", rpc]
    if method == "eth_getBlockByNumber":
        return ["cast", "block", _tag(params[0]), "-f", field, "-r", rpc]
    if method == "eth_getLogs":
        f = params[0]
        topics = list(f.get("topics") or [])
        while topics and topics[-1] is None:
            topics.pop()
        # ponytail: a wildcard topic inside the list is written "null"; no pack asks for one today
        return ["cast", "logs", "--from-block", _tag(f["fromBlock"]), "--to-block", _tag(f["toBlock"]),
                "--address", f["address"].lower()] + [t or "null" for t in topics] + ["-r", rpc]
    return None


def _record(method, params, result, chain_ref, rpc, field="hash", read_utc=None):
    argv = _argv(method, params, rpc, field)
    if argv is None:
        return None
    latest = "latest" in argv
    if method == "eth_getBlockByNumber":
        output = str(result.get(field, "")) if isinstance(result, dict) else ""
        if field == "timestamp" and output.startswith("0x"):
            output = str(int(output, 16))
    elif method == "eth_getTransactionCount" and isinstance(result, str):
        output = str(int(result, 16))
    elif method == "eth_chainId" and isinstance(result, str):
        output = str(int(result, 16))
    elif isinstance(result, (list, dict)):
        output = json.dumps(result, sort_keys=True)
    else:
        output = result or ""
    outcome = "revert" if result is None and method == "eth_call" else \
        "absent" if output in ("", "0x", "[]") else "value"
    compare = "revert" if outcome == "revert" else \
        "no-code" if method == "eth_getCode" and outcome == "absent" else \
        "delegated" if method == "eth_getCode" and accounts.delegation(output) else \
        "at-least" if method == "eth_getTransactionCount" and latest else "exact"
    rec = {"id": _rid(argv), "chain": chain_ref, "argv": argv, "output": output, "outcome": outcome,
           "compare": compare, "supports": []}
    if latest and read_utc:
        rec["read_utc"] = read_utc
    return rec


# cmd-1 rule 4: a revert as the pinned cast prints it (the form index/cmd.py reads for cast 1.8.7), exit 1
REVERT_LINE = "Error: server returned an error response: error code 3: execution reverted"


def _conform(rec):
    """A record as cmd-1 wants it, whoever wrote it: `exit` on every item, a revert printed as cast prints it (with
    its revert data when the record held it), and `-B` on `cast code` and `cast nonce`. The id stays: others cite it."""
    rec = copy.deepcopy(rec)
    argv = rec["argv"]
    if len(argv) > 1 and argv[1] in ("code", "nonce"):
        rec["argv"] = ["-B" if a == "-b" else a for a in argv]
    if rec.get("outcome") == "revert":
        out = (rec.get("output") or "").strip()
        if not out.startswith(REVERT_LINE.split(": ", 1)[0]):
            rec["output"] = REVERT_LINE + (', data: "%s"' % out if _HEX.fullmatch(out) and out != "0x" else "")
        rec["exit"] = 1
    else:
        rec.setdefault("exit", 0)
    return rec


def _key(argv):
    """What read an argv reproduces: calls by (to, calldata, from, block), so a signature form and a raw form match."""
    if argv[:2] == ["cast", "call"] and len(argv) > 3:
        rest = argv[3:]
        end = rest.index("--from") if "--from" in rest else rest.index("-b") if "-b" in rest else len(rest)
        sig, args = rest[0], rest[1:end]
        try:
            data = sig if sig.startswith("0x") else powertest._encode(sig, args)
        except (ValueError, KeyError, TypeError, IndexError):
            return tuple(argv)
        frm = rest[rest.index("--from") + 1] if "--from" in rest else None
        blk = rest[rest.index("-b") + 1] if "-b" in rest else None
        return ("call", argv[2].lower(), data.lower(), frm and frm.lower(), blk)
    return tuple(a.lower() for a in argv if not a.startswith("$RPC_"))


PREFETCH = 37                              # X-BATCH: reads per prefetch request (rpc.MAX_ITEMS less the canary)


class _Need(BaseException):
    """A dry run reached a read the cache does not hold (X-BATCH). BaseException: no pack's `except` catches it."""

    def __init__(self, items):
        super().__init__()
        self.items = items


class _Peek:
    """The cache of a _Once, read only (X-BATCH dry runs): any read it lacks, or any other chain use, raises _Need."""

    def __init__(self, once):
        self.once, self.block = once, once.block

    def send(self, items):
        items = [(m, list(p)) for m, p in items]
        keys = [json.dumps([m, p], sort_keys=True) for m, p in items]
        if any(k not in self.once.cache for k in keys):
            raise _Need([it for it, k in zip(items, keys) if k not in self.once.cache])
        return [self.once.cache[k] for k in keys]

    def batch(self, calls):
        return self.send([(m, list(p) + [hex(self.block)]) for m, p in calls])

    def __getattr__(self, name):             # revert_data, pin_block, latest, ...: the dry run stops there
        raise _Need([])


class _NoLogs:
    """`ctx["logs"]` in a dry run: present (the same branch is taken), but any use stops the dry run."""

    def __getattr__(self, name):
        raise _Need([])


class _Once:
    """The chain, read once per distinct read (R-DISC-4); every read served is listed in `served`."""

    def __init__(self, chain, block):
        self.inner, self.block, self.cache, self.served = chain, block, {}, []

    def send(self, items):
        items = [(m, list(p)) for m, p in items]
        keys = [json.dumps([m, p], sort_keys=True) for m, p in items]
        todo = [i for i, k in enumerate(keys) if k not in self.cache]
        if todo:
            got = self.inner.send([items[i] for i in todo])
            bad = []
            for i, r in zip(todo, got):
                if not _sound(items[i][0], r):       # ruling 23: an endpoint fault; never cached, never a record
                    bad.append("%s %s: %r" % (items[i][0], json.dumps(items[i][1]), r))
                    continue
                if keys[i] not in self.cache:
                    self.served.append((items[i][0], items[i][1], r))
                self.cache[keys[i]] = r
            if bad:                                  # the good answers stay cached; a retry asks only for the rest
                raise RpcError("answer that is not hex (pack ruling 23): " + "; ".join(bad))
        return [self.cache[k] for k in keys]

    def batch(self, calls):
        return self.send([(m, list(p) + [hex(self.block)]) for m, p in calls])

    def prefetch(self, items):
        """X-BATCH: warm the cache with reads the code is about to make, up to PREFETCH per request. Grouping only: a
        batch that fails or is refused caches nothing (no result, no record), and the code reads them one by one as
        before. A chain without `prefetch` (a test's fake, a replay without --record) gets none."""
        pre = getattr(self.inner, "prefetch", None)
        todo, seen = [], set()
        for m, p in items:
            k = json.dumps([m, list(p)], sort_keys=True)
            if k not in self.cache and k not in seen:
                seen.add(k)
                todo.append((m, list(p)))
        for i in range(0, len(todo) if pre else 0, PREFETCH):
            try:
                got = pre(todo[i:i + PREFETCH])
            except RpcError:
                return
            for (m, p), r in got:
                k = json.dumps([m, p], sort_keys=True)
                if _sound(m, r) and k not in self.cache:
                    self.served.append((m, p, r))
                    self.cache[k] = r

    def dry_runs(self, runs):
        """X-BATCH: each run (a function of a chain) against the cache only; it stops at its first read the cache lacks
        (_Need, which no pack catches). Those reads are fetched together, and again until no run needs a read not yet
        asked for. So only reads the code itself makes next are fetched, whatever the answers are."""
        peek, asked = _Peek(self), set()
        while runs:
            need, more = [], []
            for run in runs:
                try:
                    run(peek)
                except _Need as n:
                    keys = {json.dumps([m, p], sort_keys=True) for m, p in n.items}
                    if keys - asked:                 # a read asked for in an earlier round and not got: stop
                        need += n.items
                        more.append(run)
                except Exception:                    # the real run meets it again, read by read
                    pass
            asked |= {json.dumps([m, p], sort_keys=True) for m, p in need}
            self.prefetch(need)
            runs = more

    def pin_block(self):
        return self.inner.pin_block()

    def __getattr__(self, name):          # revert_data, latest, ...
        return getattr(self.inner, name)


# ---------------------------------------------------------------- merging

def _union(a, b):
    out = list(a)
    for x in b:
        if x not in out:
            out.append(x)
    return out


def _allowed(kind, spec):
    v = spec["vocabulary"]
    return set(v["common_node_fields"]) | set(v["node_kinds"].get(kind, {}).get("fields", {}))


def _rank(n):
    return 0 if n.get("kind") == "token-vote" else 1 if n.get("kind") == "contract" else 2


def _merge_nodes(nid, emitted, spec, log):
    """Pack rulings 4, 18 and 20b over the nodes emitted for one id (in arrival order). Ruling 31 drops a contract
    node's unknown-interface and rule-not-established under a resolved other kind, except from a node marked
    `_keep_reasons` (pack F's listed clone whose logic is not the reviewed one: its doubt is about this address)."""
    best = max(_rank(n) for n in emitted)
    tops = [n for n in emitted if _rank(n) == best]
    out = copy.deepcopy(tops[0])
    kind = out["kind"]
    out.setdefault("reasons", [])
    doubt = field_doubt = False
    kinds = _union([], [n.get("kind") for n in emitted])
    if len(kinds) > 1:
        log.append("kind clash at %s: %s emitted; kept %s" % (nid, ", ".join(kinds), kind))
        doubt = best == 2 and len({n.get("kind") for n in tops}) > 1
    allowed = _allowed(kind, spec)
    answered = kind != "contract" and tops[0].get("status") == "resolved"
    for n in [x for x in emitted if x is not tops[0]]:
        same = n.get("kind") == kind
        for k, v in n.items():
            if k in ("id", "kind", "status", "_keep_reasons"):
                continue
            if k == "reasons" and answered and n.get("kind") == "contract" and not n.get("_keep_reasons"):  # ruling 31
                v = [r for r in v if r.get("code") not in ("unknown-interface", "rule-not-established")]
            if k in ("reasons", "gated_powers") or (same and isinstance(v, list) and isinstance(out.get(k), list)):
                out[k] = _union(out.get(k, []), v)
            elif k not in out:
                if same or k in allowed:
                    out[k] = copy.deepcopy(v)
            elif same and out[k] != v and k not in routes._Ctx.reads(dict(n, kind=kind)) and k not in DOUBT_FIELDS:
                log.append("field clash at %s: %s is %s and %s" % (nid, k, json.dumps(out[k]), json.dumps(v)))
                field_doubt = True
    same = [n for n in emitted if n.get("kind") == kind]
    rf = set().union(*(routes._Ctx.reads(dict(n, kind=kind)) for n in same))   # every emission's reads (review 2)
    rule = False
    for f in sorted(rf - set(DOUBT_FIELDS)):      # F1 rule 1: two values of a rule field are a clash, lists as sets
        vals = {_canon(n[f]) for n in same if f in n}
        if len(vals) > 1:
            log.append("rule field clash at %s: %s read as %s" % (nid, f, " and ".join(sorted(vals))))
            out.pop(f, None)
            rule = True
    for f in ("members_complete", "roles_complete"):      # F1 rule 2: by AND
        vals = [n[f] for n in same if f in n]
        if vals:
            out[f] = all(v is True for v in vals)
    gs = {n["guard_status"] for n in same if "guard_status" in n}
    if len(gs) > 1:                                         # not-analysed over none; any other pair is a clash
        if gs == {"not-analysed", "none"}:
            out["guard_status"] = "not-analysed"
        else:
            log.append("rule field clash at %s: guard_status read as %s" % (nid, " and ".join(sorted(gs))))
            out.pop("guard_status", None)
            rule = True
    rb = {n["rule_basis"] for n in same if "rule_basis" in n}
    if rb == {"read", "source"}:                    # read over source: no code identity, so no complete list
        out["rule_basis"] = "read"
        out.pop("rule_evidence", None)
        if "members_complete" in out:
            out["members_complete"] = False
    elif len(rb) > 1:
        log.append("rule field clash at %s: rule_basis read as %s" % (nid, " and ".join(sorted(rb))))
        out.pop("rule_basis", None)
        rule = True
    if doubt:                                       # F1 rule 3: a kind clash at rank 2 drops the kept kind's rule
        for f in routes._Ctx.reads(out):
            out.pop(f, None)
        rule = True
    if rule:
        out["reasons"] = _union(out["reasons"], [{"code": "rule-not-established"}])
    if field_doubt:                                 # F1 rule 4: a clash outside the rule fields, as before
        out["reasons"] = _union(out["reasons"], [{"code": "unknown-interface"}])
    out.pop("_keep_reasons", None)              # pack F's private marker (X-01b R3): never in a graph
    out["status"] = "not-resolved" if out["reasons"] else "resolved"
    return out


def _canon(v):
    """A field value for the F1 compare: a list as the set of its items."""
    if isinstance(v, list):
        return json.dumps(sorted({json.dumps(x, sort_keys=True) for x in v}))
    return json.dumps(v, sort_keys=True)


def _no_rule(n):
    """R2-FLOOR N1 and Q3: a node whose rule a keyless holder broke gives no rule ways (CS 4.3 first row, ruling
    25): its rule fields go and it is not-resolved with rule-not-established."""
    for f in routes._Ctx.reads(n):
        n.pop(f, None)
    n["reasons"] = _union(n.get("reasons", []), [{"code": "rule-not-established"}])
    n["status"] = "not-resolved"
    return n


def _stub(nid, kind):
    n = {"id": nid, "kind": kind, "status": "resolved", "reasons": [], "label": None}
    n.update({"class": "not-seen", "delegate": None} if kind == "account" else {"proxy": None})
    return n


class _Run:
    def __init__(self, chain, block, block_hash, spec, packs, candidates, others, logs, max_depth):
        self.chain, self.block, self.block_hash, self.spec, self.packs = chain, block, block_hash, spec, packs
        self.candidates, self.others, self.logs, self.max_depth = candidates, others, logs, max_depth
        self.depth, self.heap = {}, []
        self.emitted, self.edges, self.gated, self.reasons = {}, {}, {}, {}
        self.annotations, self.records, self.requests, self.log = {}, {}, set(), []
        self.code_kind, self.delegate, self.swept, self.used = {}, {}, {}, {}
        self.unlisted = set()     # contracts with a failed pattern: any member list they hold was never read
        self.ruleless = set()     # R2-FLOOR N1, Q3: nodes whose rule a keyless holder broke

    # -- bookkeeping
    def ensure(self, nid, d):
        if nid not in self.depth:
            self.depth[nid] = d
            heapq.heappush(self.heap, (d, nid))

    def doubt(self, nid, code):
        self.reasons[nid] = _union(self.reasons.get(nid, []), [{"code": code}])

    def add_records(self, recs):
        for r in recs or []:
            have = self.records.get(r["id"])
            if have is None:
                self.records[r["id"]] = _conform(r)
            else:
                have["supports"] = sorted(set(have.get("supports", [])) | set(r.get("supports", [])))

    def add_edge(self, e):
        if e["from"] == e["to"]:
            self.log.append("self edge dropped: %s %s (pack ruling 22)" % (e["from"], e["power"]))
            self.doubt(e["to"], "unknown-interface")
            return
        eid = graph.edge_id(e["from"], e["to"], e["power"])
        have = self.edges.get(eid)
        if have is None:
            self.edges[eid] = dict(copy.deepcopy(e), id=eid)
            return
        have["via"] = _union(have.get("via", []), e.get("via", []))
        have["evidence"] = _union(have.get("evidence", []), copy.deepcopy(e.get("evidence", [])))
        d0, d1 = have.get("delay_seconds", 0), e.get("delay_seconds", 0)
        if d0 != d1:          # R2-FLOOR F4(i): the shorter delay, as a floor ("D or longer"): no reading is shorter
            have["delay_seconds"], have["delay_is_floor"] = min(d0, d1), True
        else:                 # N3: equal delays, a floor if either reading is one
            have["delay_is_floor"] = bool(have.get("delay_is_floor") or e.get("delay_is_floor"))
        if e.get("condition") is None:
            have["condition"] = None
        if have.get("bound") != e.get("bound"):              # null or differing bounds: no bound is claimed
            self.log.append("bound clash at %s: %s and %s; bound set to null" %
                            (eid, json.dumps(have.get("bound")), json.dumps(e.get("bound"))))
            have["bound"] = None

    def keyless(self, n, at):
        """R2-FLOOR F3: a keyless holder is taken out of `n`'s position fields (the threshold stays), each case noted
        on `at`. N1: an all-of quorum that loses one, or a complete list left below its threshold, gives no rule
        ways; Q3: so does a compound timelock left with no admin, or a gate whose classical account is keyless."""
        n = copy.deepcopy(n)
        for f in POSITION_FIELDS:
            v = n.get(f)
            gone = [x for x in (v if isinstance(v, list) else [v] if isinstance(v, str) else [])
                    if is_keyless(x.rsplit(":", 1)[-1])]
            if not gone:
                continue
            for x in gone:
                powertest.keyless_note(self.annotations, at, "%s of %s" % (f, n["id"]), x)
            self.log.append("keyless holder taken out of %s of %s: %s" % (f, n["id"], ", ".join(gone)))
            if isinstance(v, list):
                n[f] = [x for x in v if x not in gone]
            else:
                n.pop(f)
            if f == "classical" or (f == "members" and n.get("kind") == "quorum" and n.get("rule") == "all-of") \
                    or (f == "admins" and n.get("flavour") == "compound" and not n[f]):
                self.ruleless.add(n["id"])
            if f == "members" and n.get("members_complete") is True and isinstance(n.get("threshold"), int) \
                    and n["threshold"] > len(n["members"]):
                self.ruleless.add(n["id"])
        return n

    def merge(self, em, d, at=None):
        for n in em.get("nodes", []):
            n = self.keyless(n, at or n["id"])
            self.emitted.setdefault(n["id"], []).append(copy.deepcopy(n))
            self.ensure(n["id"], d + 1)
            for f in REF_FIELDS:                       # ruling 20a
                v = n.get(f)
                for r in v if isinstance(v, list) else [v] if isinstance(v, str) else []:
                    self.ensure(r, d + 1)
        for e in em.get("edges", []):
            if is_keyless(e["from"].rsplit(":", 1)[-1]):           # R2-FLOOR F3: it can never sign
                powertest.keyless_note(self.annotations, at or e["to"], "%s edge to %s" % (e["power"], e["to"]),
                                       e["from"])
                self.log.append("edge from a keyless holder dropped: %s -> %s %s" % (e["from"], e["to"], e["power"]))
                continue
            self.ensure(e["from"], d + 1)
            self.ensure(e["to"], d + 1)
            self.add_edge(e)
        for nid, entries in (em.get("gated_powers") or {}).items():     # rulings 2 and 20c
            self.ensure(nid, d + 1)
            self.gated[nid] = _union(self.gated.get(nid, []), [{"power": g["power"], "code": g["code"]} for g in entries])
        for nid, ann in (em.get("annotations") or {}).items():
            a = self.annotations.setdefault(nid, {})
            for k, v in ann.items():
                if k == "keyless" and isinstance(v, list):          # every case, from every pack
                    a[k] = _union(a.get(k, []), copy.deepcopy(v))
                elif isinstance(v, dict) and isinstance(a.get(k), dict):
                    for kk, vv in v.items():
                        a[k][kk] = _union(a[k][kk], vv) if isinstance(vv, list) and isinstance(a[k].get(kk), list) \
                            else a[k].get(kk, vv)
                else:
                    a.setdefault(k, copy.deepcopy(v))
        self.add_records(em.get("evidence"))
        self.requests.update(em.get("requests") or [])

    # -- the graph so far (for patterns and the power test; not validated)
    def doc(self):
        nodes = []
        for nid in sorted(self.depth):
            kind = "account" if self.code_kind.get(nid) == "account" else "contract"
            em = [n for n in self.emitted.get(nid, []) if (n.get("kind") == "account") == (kind == "account")]
            n = _merge_nodes(nid, em, self.spec, []) if em else _stub(nid, kind)
            nodes.append(_no_rule(n) if nid in self.ruleless and n["kind"] != "account" else n)
        return {"control_spec": "control-1", "nodes": nodes,
                "edges": [copy.deepcopy(self.edges[k]) for k in sorted(self.edges)]}

    # -- visiting
    def read_hex(self, method, params):
        """One state read, retried once; `_Once` raises RpcError for an answer that is not hex (pack ruling 23)."""
        return _twice(lambda: self.chain.send([(method, params)])[0])

    def visit(self, nid, d):
        bare = nid.rsplit(":", 1)[1]
        try:
            code = self.read_hex("eth_getCode", [bare, hex(self.block)])
        except RpcError as exc:
            self.code_kind[nid] = None
            self.doubt(nid, "read-failed")
            self.log.append("read failed at %s: code (%s)" % (nid, exc))
            return
        if code == "0x" or accounts.delegation(code):
            self.code_kind[nid], self.delegate[nid] = "account", accounts.delegation(code)
            return
        self.code_kind[nid] = "contract"
        if d >= self.max_depth:
            self.doubt(nid, "depth-limit")
            return
        try:
            n = self.read_hex("eth_getTransactionCount", [bare, hex(self.block)])
            self.annotations.setdefault(nid, {})["nonce"] = {nid.rsplit(":", 1)[0]: int(n, 16)}
        except RpcError as exc:
            self.doubt(nid, "read-failed")
            self.log.append("read failed at %s: nonce (%s)" % (nid, exc))
        ctx = {"chain": self.chain, "block": self.block, "block_hash": self.block_hash, "node_id": nid,
               "address": bare, "graph": self.doc(), "spec": self.spec, "logs": self.logs,
               "candidates": list(self.candidates), "powertest": powertest}
        fns = [(n, f) for n, fns in self.packs.items() for f in fns]
        # X-BATCH: every pattern's next read, fetched together, before the patterns run as before.
        # ponytail: a deep copy of ctx per dry run and round; share it if graphs grow large
        dry = {k: v for k, v in ctx.items() if k not in ("chain", "logs", "spec", "powertest")}
        self.chain.dry_runs([lambda c, fn=fn: fn(dict(copy.deepcopy(dry), chain=c, spec=self.spec,
                                                      powertest=powertest,
                                                      logs=None if self.logs is None else _NoLogs()))
                             for _, fn in fns])
        for num, fn in fns:
            try:
                em = _twice(lambda: fn(ctx))
            except RpcError as exc:                       # pack ruling 9, R-DISC-1
                self.doubt(nid, "read-failed")
                self.unlisted.add(nid)
                self.log.append("read failed at %s: pattern %d (%s)" % (nid, num, exc))
                continue
            if em is not None:
                self.merge(em, d, nid)
        self.powers(nid)

    def powers(self, nid):
        """Power test, then the sweep (S03b ruling 3)."""
        g = self.doc()
        self.used[nid] = set(powertest.senders(g, nid))
        try:
            tp = _twice(lambda: powertest.test_powers(self.chain, g, nid, self.spec, self.block, self.block_hash))
        except RpcError as exc:
            self.doubt(nid, "read-failed")
            self.log.append("read failed at %s: power test (%s)" % (nid, exc))
            return
        for e in tp["edges"]:                       # kept even if the sweep fails
            self.ensure(e["from"], self.depth[nid] + 1)     # a candidate the power test proved (R-DISC-3)
            self.add_edge(e)
        self.add_records(tp["evidence"])
        self.reasons[nid] = _union(self.reasons.get(nid, []), tp["disputed"])

        def swept():
            a = self.annotations.get(nid, {})          # read only: nothing written unless a singleton matched
            single = a.get("version") and any(n.get("flavour") == "safe" for n in self.emitted.get(nid, [])) and \
                sweep.published_singleton(self.chain, nid, self.block, a["version"])
            if single:
                self.annotations.setdefault(nid, {})["singleton"] = single
            impl = single.rsplit(":", 1)[1] if single else \
                powertest._implementation(self.chain, nid, self.spec, self.block)
            impls = [nid.rsplit(":", 1)[0] + ":" + impl] if impl else [nid]
            return sweep.sweep(self.chain, g, nid, self.spec, self.block, impls, tp)
        try:
            sw = _twice(swept)
        except RpcError as exc:
            self.doubt(nid, "read-failed")
            self.log.append("read failed at %s: sweep (%s)" % (nid, exc))
            return
        self.swept[nid] = sw
        self.add_records(sw["evidence"])
        a = self.annotations.setdefault(nid, {})
        a["code_hash"], a["selectors"] = sw["code_hash"], sw["selectors"]

    def walk(self):
        while True:
            while self.heap:
                d, nid = heapq.heappop(self.heap)
                self.visit(nid, d)
            # R-DISC-6: senders found after a node was tested (an edge into it emitted later) are tried too; a node
            # such a rerun adds is visited in the next pass
            stale = [nid for nid in sorted(self.used) if set(powertest.senders(self.doc(), nid)) != self.used[nid]]
            if not stale:
                return
            for nid in stale:
                self.powers(nid)

    # -- the final global graph
    def final_node(self, nid):
        kind = self.code_kind.get(nid)
        em = self.emitted.get(nid, [])
        keep = [n for n in em if n.get("kind") != "account"]
        if len(keep) < len(em):
            self.log.append("kind clash at %s: account emitted, code read shows a contract; account dropped" % nid)
        n = _merge_nodes(nid, keep, self.spec, self.log) if keep else _stub(nid, "contract")
        if nid in self.ruleless:
            _no_rule(n)
        if n["kind"] == "contract":
            n.setdefault("proxy", None)
        gated = _union(self.gated.get(nid, []), (self.swept.get(nid) or {}).get("gated_powers", []))
        n["gated_powers"] = sorted(_union(n.get("gated_powers", []), gated), key=lambda g: (g["power"], g["code"]))
        sw = self.swept.get(nid)
        if sw:
            n["roles"], n["roles_swept"] = sw["roles"], sw["roles_swept"]
            if sw["unknown_interface"] or not sweep.swept(sw):    # S03b ruling 14: an unsure sweep is doubt
                self.doubt(nid, "unknown-interface")
        return n

    def absence(self, nid, node, counted):
        """S03b rulings 6 to 8: a contract with no counted edge into it (`counted`: those the route rules enter, after
        every drop) and no reason is "absent" only when `sweep.is_absent` says so; otherwise it gets
        `unknown-interface`. A gated power does not stand in for absence: it covers its own power only. The driver
        never decides absence itself."""
        sw = self.swept.get(nid)
        if node["kind"] != "contract" or node.get("reasons") or self.reasons.get(nid) or nid in counted or sw is None:
            return
        bare, b = nid.rsplit(":", 1)[1], hex(self.block)
        reads = sweep.absence_reads_template(self.spec)
        args = {g["signature"]: g.get("args") or [] for g in self.spec["probes"]["getters"]}
        try:
            reads["code"] = self.read_hex("eth_getCode", [bare, b])
            for s in reads["slots"]:
                reads["slots"][s] = self.read_hex("eth_getStorageAt", [bare, s, b])
            for k in list(reads["getters"]) + ["role:" + r for r in reads["roles"]]:
                sig, a = (("getRoleMemberCount(bytes32)", [k[5:]]) if k.startswith("role:") else (k, args.get(k, [])))
                try:
                    data = powertest._encode(sig, a)
                except (ValueError, KeyError, TypeError):    # not readable: its key goes, so is_absent refuses
                    (reads["roles"] if k.startswith("role:") else reads["getters"]).pop(k[5:] if k.startswith("role:") else k)
                    continue
                r = _twice(lambda: powertest._answer(self.chain.send([("eth_call", [{"to": bare, "data": data}, b])])[0]))
                if k.startswith("role:"):
                    reads["roles"][k[5:]] = r
                else:
                    reads["getters"][k] = r
        except RpcError as exc:
            self.doubt(nid, "read-failed")
            self.log.append("read failed at %s: absence reads (%s)" % (nid, exc))
            return
        if not sweep.is_absent(reads, sw):
            self.doubt(nid, "unknown-interface")
            self.log.append("no controller found at %s and absence not proven: unknown-interface" % nid)

    def account_node(self, nid, multisigs):
        bare, ref = nid.rsplit(":", 1)[1], nid.rsplit(":", 1)[0]
        em = self.emitted.get(nid, [])
        if any(n.get("kind") != "account" for n in em):
            self.log.append("kind clash at %s: %s emitted, no contract code; kept account" %
                            (nid, ", ".join(sorted({n.get("kind") for n in em if n.get("kind") != "account"}))))
        executed = max([self.annotations.get(m, {}).get("executed") or 0 for m in multisigs] or [0])
        try:
            ac = _twice(lambda: accounts.account_class(self.chain, bare, others=self.others,
                                                       multisig_executed=executed))
        except RpcError as exc:
            self.doubt(nid, "read-failed")
            self.log.append("read failed at %s: account reads (%s)" % (nid, exc))
            ac = None
        # X-03: null is not 0. X-NULL round 2c: nor is a missing count (BitGo, pack_e pattern 16, has no getter for
        # one): the same outcome as a failed own read.
        unread = [m for m in multisigs if self.annotations.get(m, {}).get("executed") is None]
        if ac and ac["class"] == "not-seen" and unread:
            self.doubt(nid, "read-failed")
            self.log.append("read failed at %s: executed count of %s (X-03)" % (nid, ", ".join(unread)))
        if ac and ac["class"] == "not-seen" and self.unlisted:
            # X-02/X-03 fix round, point 9: the account may be an unlisted member of a wallet whose pattern failed;
            # its executed count could make it probably-visible. The doubt sits on the account node, so every row
            # that reaches it carries it. ponytail: any failed pattern in the run, not only wallet patterns
            self.doubt(nid, "read-failed")
            self.log.append("read failed at %s: may be a member of %s (pattern failed)" % (nid, ", ".join(sorted(self.unlisted))))
        node = accounts.account_node(nid, ac["class"] if ac else "not-seen", self.delegate.get(nid))
        for n in em:
            if n.get("kind") == "account":
                node["reasons"] = _union(node["reasons"], n.get("reasons", []))
        if ac:
            utc = {c["chain"]: c.get("read_utc") for c in ac["chains_read"]}
            at = {c["chain"]: c.get("block") for c in ac["chains_read"]}    # F2 review F7: the block each chain read
            ids, nonce = {}, {}
            for r in ac["reads"]:
                main = r["chain"] == ref
                params = list(r["params"])
                if r["method"] in ("eth_getCode", "eth_getTransactionCount"):
                    params.append(hex(self.block) if main else hex(at[r["chain"]]) if at.get(r["chain"]) is not None
                                  else "latest")
                rec = _record(r["method"], params, r["result"], r["chain"], "$RPC_" + r["chain"].split(":")[1],
                              field="timestamp", read_utc=utc.get(r["chain"]))
                if rec:
                    self.add_records([rec])
                    ids[r["id"]] = rec["id"]
                if r["method"] == "eth_getTransactionCount":
                    nonce[r["chain"]] = int(r["result"], 16)
            a = self.annotations.setdefault(nid, {})
            a.update({"class": ac["class"], "chains_read": ac["chains_read"], "nonce": nonce,
                      "class_evidence": [dict(x, evidence_ids=[ids.get(i, i) for i in x["evidence_ids"]])
                                         for x in ac["class_evidence"]]})
        return node

    def finish(self):
        nodes = {nid: self.final_node(nid) for nid in sorted(self.depth) if self.code_kind.get(nid) != "account"}
        for nid in sorted(self.depth):
            if self.code_kind.get(nid) == "account":
                # ACC-FIX F-1: a quorum member too; a quorum has no executed count, so X-03 gives it read-failed
                ms = [m for m, n in nodes.items() if n["kind"] in ("multisig", "quorum")
                      and nid in (n.get("members") or [])]
                nodes[nid] = self.account_node(nid, ms)
        edges = []
        for eid in sorted(self.edges):
            e = self.edges[eid]
            to = nodes[e["to"]]
            if to["kind"] == "account":
                self.log.append("edge into an account dropped: %s (CS 1.1)" % eid)
                continue
            items = e.get("evidence", [])
            if items and all(x.get("kind") in ("getter", "role-check") and
                             any(g.get("probe") == "field" for g in graph._entries(x, to, self.spec)) for x in items):
                self.log.append("field probe edge dropped: %s (R-DISC-5)" % eid)
                continue
            edges.append(e)
        g = {"control_spec": "control-1", "nodes": [nodes[k] for k in sorted(nodes)], "edges": edges}
        for e in edges:            # status and basis from the items that fit, after every merge (CS rulings 16, 20)
            e["status"] = graph.edge_status(e, self.spec, g)
            given = set()
            module_edge = e["power"] == "acts-as" and nodes[e["to"]]["kind"] == "multisig" and \
                nodes[e["from"]]["kind"] == "module"
            for x in e.get("evidence", []):
                if graph.fits(x, e, nodes, self.spec, False):
                    given |= {b for b, kinds in graph._BASIS.items() if x["kind"] in kinds}
                    if module_edge and (x["kind"], x.get("signature")) in graph._MODULE_CHECKS:
                        given.add("standard")
            e["power_basis"] = next(b for b in ("simulated", "standard", "auditor", "default") if b in given or b == "default")
        counted = {(e["from"], e["to"], e["power"]) for e in edges if _counted(e)}
        for nid, n in nodes.items():                      # after the drops: only counted edges stand for a controller
            self.absence(nid, n, {t for _, t, _ in counted})
        for e in edges:                                   # pack ruling 28, once over the merged graph
            to = nodes[e["to"]]
            if e["status"] == "asserted" and (e["from"], e["to"], e["power"]) not in counted \
                    and not (e["power"] == "acts-as" and to["kind"] in sweep.OWN_RULE_KINDS):
                to["gated_powers"] = _union(to.get("gated_powers", []),
                                            [{"power": e["power"], "code": "power-not-established"}])
        for nid, n in nodes.items():
            n["reasons"] = sorted(_union(n.get("reasons", []), self.reasons.get(nid, [])),
                                  key=lambda r: json.dumps(r, sort_keys=True))
            n["status"] = "not-resolved" if n["reasons"] else "resolved"
            if n["kind"] == "account":
                n.pop("gated_powers", None)
            elif "gated_powers" in n:
                n["gated_powers"] = sorted(n["gated_powers"], key=lambda x: (x["power"], x["code"]))
        # R-DISC-12: a record for every read the chain served that nothing recorded yet
        ref = sorted(self.depth)[0].rsplit(":", 1)[0] if self.depth else "eip155:1"
        have = {_key(r["argv"]) for r in self.records.values()}
        for method, params, result in self.chain.served:
            rec = _record(method, params, result, ref, "$RPC_" + ref.split(":")[1])
            if rec and _key(rec["argv"]) not in have:
                have.add(_key(rec["argv"]))
                self.add_records([rec])
        for nid, a in self.annotations.items():         # F1: a field dropped on a clash takes its evidence with it
            fe = a.get("field_evidence")
            if nid in nodes and isinstance(fe, dict):
                a["field_evidence"] = {f: v for f, v in fe.items() if f in nodes[nid]}
                if not a["field_evidence"]:
                    del a["field_evidence"]
        annotations = {k: v for k, v in self.annotations.items() if k in nodes and v}
        return g, annotations


# ---------------------------------------------------------------- rows

def subgraph(global_graph: dict, target: str) -> dict:
    """The part reachable upward from `target`: controllers by edges and by list fields, and the module and wallet
    nodes a `code-hash` item on such an edge names (CS rulings 14, 16 need them to judge the item)."""
    nodes = {n["id"]: n for n in global_graph["nodes"]}
    into = {}
    for e in global_graph["edges"]:
        into.setdefault(e["to"], []).append(e)
    seen, todo = set(), [target]
    while todo:
        x = todo.pop()
        if x in seen or x not in nodes:
            continue
        seen.add(x)
        n = nodes[x]
        for f in REF_FIELDS:
            v = n.get(f)
            todo += v if isinstance(v, list) else [v] if isinstance(v, str) else []
        for e in into.get(x, []):
            todo.append(e["from"])
            todo += [i[k] for i in e.get("evidence", []) if i.get("kind") == "code-hash"
                     for k in ("at", "enabled_on") if isinstance(i.get(k), str)]
    return {"control_spec": global_graph["control_spec"], "nodes": [nodes[k] for k in sorted(seen)],
            "edges": [e for e in global_graph["edges"] if e["to"] in seen and e["from"] in seen]}


def _row_evidence(g, annotations, records):
    bare = {n["id"].rsplit(":", 1)[1] for n in g["nodes"]}
    edge_ids = {e["id"] for e in g["edges"]}
    cited = set()
    for a in annotations.values():
        for x in a.get("class_evidence", []):
            cited.update(x.get("evidence_ids", []))
        for ids in (a.get("field_evidence") or {}).values():
            cited.update(ids)
    for n in g["nodes"]:
        cited.update(r["source"][1:] for r in n["reasons"] if str(r.get("source", "")).startswith("#"))
    out = []
    for r in records:
        addrs = {a.lower() for a in r["argv"] if isinstance(a, str) and a.startswith("0x") and len(a) == 42}
        if r["id"] in cited or addrs & bare or set(r.get("supports", [])) & edge_ids or not addrs:
            out.append(r)
    return out


def discover_rows(chain, rows: list, *, block: int, block_hash, others=None, logs=None, max_depth: int = 8,
                  packs_dir: str | None = None) -> dict:
    """{"global": graph, "rows": {row_id: {"graph", "annotations", "evidence"}}, "log": [...], "requests": [...]}.
    A row is {"row_id", "target" (CAIP-10), optional "candidates", optional "override" (an S05 document)}."""
    spec = graph.load_spec()
    if hasattr(chain, "pin_block") and chain.pin_block()[0] != block:
        raise ValueError("the chain is pinned at another block than %d" % block)
    once = _Once(chain, block)
    if block_hash is None:
        block_hash = once.send([("eth_getBlockByNumber", [hex(block), False])])[0]["hash"]
    # ROW-INDEP: each row is walked alone, with its own candidates and graph, so its result is that of a run of the
    # row alone (no row's nodes are candidates for another row). Only the read cache (`once`) is shared: a read made
    # for one row is not sent again for the next. "global" is the rows' run graphs side by side, first row first;
    # only tests read it.
    # ROW-INDEP R-3: an exception in one row fails that row only ("failed": {row_id: exception}, scan.py's failed
    # row); one marked `stops_run` (scan.py's MissingRead) still stops the run. A stop of the net (a ceiling, the
    # canary) is net state, which scan.py checks after discovery whatever the rows did.
    packs = load_packs(packs_dir or PACKS_DIR)
    out, failed, log, requests, nodes, edges = {}, {}, [], set(), {}, {}
    for r in rows:
        if hasattr(logs, "_spans"):
            logs._spans = {}    # ROW-INDEP R-2: the rpc span budget is per row, as alone; the learnt width is kept
        for o in (others or {}).values():     # F2b: each evidence chain reads this row's own newest block (scan.Tape)
            if callable(getattr(o, "new_row", None)):
                o.new_row(r["row_id"])
        try:
            row = _one_row(once, block, block_hash, spec, packs, others, logs, max_depth, r)
        except Exception as exc:
            if getattr(exc, "stops_run", False):
                raise
            failed[r["row_id"]] = exc
            continue
        out[r["row_id"]], g, rlog, rreq = row
        log += rlog
        requests |= rreq
        for n in g["nodes"]:
            nodes.setdefault(n["id"], n)
        for e in g["edges"]:
            edges.setdefault(e["id"], e)
    g = {"control_spec": "control-1", "nodes": [nodes[k] for k in sorted(nodes)],
         "edges": [edges[k] for k in sorted(edges)]}
    return {"global": g, "rows": out, "failed": failed, "log": log, "requests": sorted(requests)}


def _one_row(once, block, block_hash, spec, packs, others, logs, max_depth, r):
    """One row walked alone -> ({"graph", "annotations", "evidence"}, its run graph, its log, its requests)."""
    run = _Run(_RowReads(once), block, block_hash, spec, packs, sorted({c.lower() for c in r.get("candidates") or ()}),
               others, logs, max_depth)
    run.ensure(r["target"].lower(), 0)
    run.walk()
    g, annotations = run.finish()
    graph.validate(g, spec, scanner=True)
    graph.validate_annotations(annotations, g)
    records = [run.records[k] for k in sorted(run.records)]
    sg = subgraph(g, r["target"].lower())
    if r.get("override"):
        if r["override"].get("row_id") != r["row_id"]:
            raise ValueError("override row_id %r does not match its row %r" % (r["override"].get("row_id"), r["row_id"]))
        sg = overrides.apply(sg, r["override"])
    graph.validate(sg, spec)
    ann = {k: v for k, v in annotations.items() if k in {n["id"] for n in sg["nodes"]}}
    return {"graph": sg, "annotations": ann, "evidence": _row_evidence(sg, ann, records)}, g, run.log, run.requests


def discover(chain, address: str, *, candidates=(), others=None, logs=None, max_depth: int = 8, block=None,
             packs_dir: str | None = None) -> dict:
    """One target: {"graph", "annotations", "evidence"} (index 5.2). The run log is only in `discover_rows`."""
    if block is None:
        block = chain.pin_block()[0]
    target = address.lower()
    if ":" not in target:
        target = "eip155:%d:%s" % (int(chain.send([("eth_chainId", [])])[0], 16), target)
    got = discover_rows(chain, [{"row_id": "row", "target": target, "candidates": list(candidates)}], block=block,
                        block_hash=None, others=others, logs=logs, max_depth=max_depth, packs_dir=packs_dir)
    if got["failed"]:
        raise got["failed"]["row"]
    return got["rows"]["row"]
