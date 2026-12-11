# SPDX-License-Identifier: Apache-2.0
"""Release two's offline tools: the 500-address list, the unnamed totals, and a live reading checked against its
replay (docs/release/first-live-run-plan.md).
Standard library only; no network code. Offline over files.

    python3 r2.py rows IN OUT                    plain address list (one per line, or a CSV's first column) -> rows.json
    python3 r2.py aggregate RUN_DIR ROWS --recording CALLS.jsonl --out FILE   totals of a control-1 run (FILE.json, FILE.md)
    python3 r2.py agree RUN_A RUN_B ROWS --recording A.jsonl --recording B.jsonl --out FILE
                                                 the counted set of two readings of one block (FILE.json, FILE.md)
    python3 r2.py compare RUN_A RUN_B            results/ equal, leaving out RUN_FIELDS
    python3 -E -s -X pycache_prefix=DIR r2.py sum ROWS JOURNAL --out FILE   totals of an r2run.py run (FILE.json, FILE.md)

Exit codes: 0 done (compare: equal); 1 compare: differs, or rows left out because a run stopped; 2 refused, nothing
written.

A run that stopped (X-NET-3: summary.json `stopped` names the reason) is a partial result. Its rows that were never
read (state "not-reached") are counted apart as "not read (run stopped)": never "could not be checked", never in a
table, and left out of every comparison figure. While a row is unread the totals are counts only (every share null,
no percentage), and the stop reason is shown without host names (the full reason stays in the JSON). Refused: a
summary without the stop fields whose recording ends in a stop line; `limited_hosts` without `stopped`; a stop line
without a reason; a summary and recording that disagree about a stop or its reason (equal, or "replayed: " + it);
a run where no row was read; more than one stop line, or one that is not the last line; compare on a run
folder without summary.json.

aggregate reads, per row, results/<row_id>.json (routes.results plus row_id, target, block, rules, count_default,
scan_run) and the run's summary.json. A figure is never more favourable than the result and never carries less doubt:
a row that failed, has a read-failed reason anywhere in the full powers, is missing, cannot be parsed, or holds a value
this file does not know goes to "could not be checked". A plain bucket needs status "count", no other route left
unresolved and no flag; anything else keeps its own bucket. Every dimension sums to the rows of ROWS, or nothing is
written. A row counts only if summary.json lists it as scanned. A run refused at start (summary `error` "refused:…",
no row read) is refused, never tallied.

Routes found: above those tables, every row is in one line: Table A (a found route
of keys alone that rests on no doubted node, by keys and delay read), routes that need more than keys, "a route may
exist, none could be stated", "no route found by these rules", or could not be checked. A figure is checked against
the row's graph file, which the row's evidence file must tie to the result (row, target, block, run, graph_sha256).
`agree` counts a row only when two runs at one block, with disjoint data providers, give the same result.
"""
import hashlib
import json
import os
import re
import sys
import tempfile

from keyless import is_keyless

ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
FULL = ("acts-as", "upgrade", "move-funds", "mint", "grant-roles")        # routes.FULL
STATUSES = ("count", "at-most", "token-vote", "hash-based", "not-resolved", "none-found")
MARKS = ("hb", "tv")
FLAGS = ("delay is a floor", "rule from verified source", "hatch", "rests on the auditor")
RUN_FIELDS = ("scan_run",)                    # the only run-id field of a result file (scan.py main_control1)
DAY = 86400
UNCHECKED = "could not be checked"
NONE = "no route found by these rules"
NOT_SEEN = "no key seen exposed on the chains read"
ROW_ID = re.compile(r"[A-Za-z0-9_-]+")
CAIP2 = re.compile(r"eip155:[0-9]+")
NOT_READ = "not read (run stopped)"
STOPPED = "The run stopped early (%s), so these totals cover only the rows read before the stop."
FORMAT_KEYS = ("reverts", "version")          # rpc.FIXTURE_FORMAT: the record folder's format.json names no recording
KEYS = ("1", "2", "3 or more", "at most 1", "at most 2", "at most N (N is 3 or more)", "1 with a note", "2 with a note",
        "3 or more with a note", "token vote", "hash-based signatures", "not known", NONE, UNCHECKED)
DELAY = ("none", "under 1 day", "1 day or longer", "none with a note", "under 1 day with a note",
         "1 day or longer with a note", NONE, "not known", UNCHECKED)
EXPOSED = ("a route with every key exposed", "some keys exposed", "keys probably exposed", NOT_SEEN,
           "with a note", "no keys counted", NONE, "not known", UNCHECKED)


class Refused(Exception):
    pass


def _write(files):
    """{path: text}: every temp file first, then every replace; on any failure nothing new is left."""
    tmps, done = {}, []
    try:
        for path, text in files.items():
            fd, tmps[path] = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".r2-")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
        for path in files:
            if os.path.isdir(path):
                raise IsADirectoryError(path)
        for path, tmp in tmps.items():
            os.replace(tmp, path)
            done.append(path)
    except Exception as exc:   # R2-STOP F11: any failure while writing leaves nothing new (was OSError only)
        for path in done:      # ponytail: a file replaced before a later replace failed is removed, not restored
            os.remove(path)
        for tmp in tmps.values():
            if os.path.exists(tmp):
                os.remove(tmp)
        raise Refused("cannot write the output (%s)" % type(exc).__name__)


# ---------------------------------------------------------------- rows

def rows(src, dst):
    try:
        with open(src, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise Refused("cannot read the list (%s)" % type(exc).__name__)
    out, seen = [], set()
    for n, line in enumerate(lines, 1):
        cell = line.split(",", 1)[0].strip().strip('"')
        if not cell or cell.startswith("#"):
            continue
        # ponytail: EIP-55 checksums are not checked, so a mistyped address is read as another address; the list
        # comes from a machine source. Check the mixed-case checksum here if lists ever come from people.
        if not ADDRESS.fullmatch(cell):
            raise Refused("line %d is not 0x and 40 hex characters" % n)
        a = cell.lower()
        if a in seen:
            raise Refused("line %d repeats an earlier address" % n)
        seen.add(a)
        out.append({"row_id": "r%03d" % (len(out) + 1), "target": "eip155:1:" + a})
    if not out:
        raise Refused("the list holds no address")
    _write({dst: json.dumps(out, indent=1) + "\n"})
    return len(out)


# ---------------------------------------------------------------- aggregate

def _int(x, low=0):
    return type(x) is int and x >= low


def _known(res):
    """The fields this file reads, each of a known form; else False."""
    return (isinstance(res, dict) and res.get("status") in STATUSES
            and isinstance(res.get("flags"), list) and all(f in FLAGS for f in res["flags"])
            and isinstance(res.get("reasons"), list) and isinstance(res.get("also_unresolved"), list)
            and all(isinstance(r, str) for r in res["reasons"] + res["also_unresolved"])
            and isinstance(res.get("alternatives"), list)
            and all(_int(res.get(k)) for k in ("visible", "probably_visible", "not_seen")))


def _entry(e):
    """One CS 4.6 `marked` entry, every field of a known form and exact ints, class counts summing to `keys`."""
    return (isinstance(e, dict) and isinstance(e.get("marks"), list) and e["marks"]
            and e["marks"] == sorted(set(e["marks"])) and all(m in MARKS for m in e["marks"])
            and _int(e.get("keys")) and _int(e.get("delay_seconds"))
            and isinstance(e.get("key_ids"), list) and len(e["key_ids"]) == e["keys"]
            and all(isinstance(k, str) for k in e["key_ids"])
            and isinstance(e.get("flags"), list) and all(f in FLAGS for f in e["flags"])
            and isinstance(e.get("bounds"), list)
            and all(_int(e.get(k)) for k in ("visible", "probably_visible", "not_seen"))
            and e["visible"] + e["probably_visible"] + e["not_seen"] == e["keys"])


def _size(n):
    return "1" if n == 1 else "2" if n == 2 else "3 or more"


def _span(d):
    return "none" if d == 0 else "under 1 day" if d < DAY else "1 day or longer"


def _full_powers(res_doc, rows_entry, block, run_id):
    """The five full-power results of a result document that belongs to this row, block and run, each of a known
    form; else None."""
    if not isinstance(res_doc, dict) or res_doc.get("row_id") != rows_entry["row_id"] \
            or res_doc.get("target") != rows_entry["target"] or type(res_doc.get("block")) is not int or res_doc["block"] != block \
            or res_doc.get("rules") != "control-1" or res_doc.get("count_default") is not False \
            or res_doc.get("scan_run") != run_id:
        return None
    powers = res_doc.get("powers")
    if not isinstance(powers, dict) or res_doc.get("headline_full") not in FULL or not all(_known(powers.get(p)) for p in FULL):
        return None
    return [powers[p] for p in FULL]


def classify(res_doc, rows_entry, block, run_id):
    """(keys bucket, delay bucket, exposed bucket) for one row's result document, or all three UNCHECKED.
    Every full power counts, not the headline alone: a plain bucket needs the whole row `sure`."""
    bad = (UNCHECKED,) * 3
    rs = _full_powers(res_doc, rows_entry, block, run_id)
    if rs is None:
        return bad
    powers, head = res_doc["powers"], res_doc["headline_full"]
    if any("read-failed" in r["reasons"] + r["also_unresolved"] for r in rs):
        return bad
    figs = [r for r in rs if r["status"] in ("count", "at-most")]
    for r in figs:
        alts = r["alternatives"]
        if not _int(r.get("keys"), 1) or not _int(r.get("delay_seconds")) or not all(
                isinstance(a, dict) and _int(a.get("keys"), 1) and _int(a.get("delay_seconds")) for a in alts) \
                or r["visible"] + r["probably_visible"] + r["not_seen"] != r["keys"]:
            return bad
    # `marked` (CS 4.6, after review F2): absent on results from before the change; present, every entry checked
    if any("marked" in r and not (isinstance(r["marked"], list) and all(_entry(e) for e in r["marked"])) for r in rs):
        return bad
    listed = all("marked" in r for r in rs)
    # a vote route left out (no `marked`) or listed may pass with one holder's key that was never read: keys and
    # exposure take a note (R1). An `hb` entry cannot act with elliptic-curve keys alone and does not.
    vote = not listed or any("tv" in e["marks"] for r in rs for e in r["marked"])
    cand = [r["candidate"] for r in rs if r["status"] == "not-resolved" and r.get("candidate") is not None]
    if not all(isinstance(c, dict) and isinstance(c.get("marks"), list) and all(m in MARKS for m in c["marks"])
               for c in cand):
        return bad
    # a power is clean with nothing unresolved, no flag, no reason and no candidate (T3; a real none-found has
    # none of these: routes._figure lines 514-517 and 545-546)
    clean = [not r["also_unresolved"] and not r["flags"] and not r["reasons"] and r.get("candidate") is None
             for r in rs]
    none = all(r["status"] == "none-found" and c for r, c in zip(rs, clean))
    sure = all(r["status"] in ("count", "none-found") and c for r, c in zip(rs, clean))
    cheaper_only = not any(r["flags"] or r["status"] in ("token-vote", "hash-based") for r in rs) \
        and not any(c["marks"] for c in cand)          # R2: a vote or hash-based candidate is not "at most"
    # fewest keys: the least over every full power's figure (a figure is its power's fewest-key certain route)
    if figs:
        n = min(r["keys"] for r in figs)
        size = _size(n)
        keys = size if sure else ("at most " + ("N (N is 3 or more)" if n >= 3 else size)) if cheaper_only \
            else size + " with a note"
    else:
        # a kind bucket only when every full power is that kind (nothing unresolved, no flag) or a clean none-found
        kind = powers[head]["status"]
        one_kind = all(r["status"] == kind and not r["also_unresolved"] and not r["flags"]
                       or r["status"] == "none-found" and c for r, c in zip(rs, clean))
        keys = {"token-vote": "token vote", "hash-based": "hash-based signatures", "not-resolved": "not known",
                "none-found": NONE if none else "not known"}[kind]
        if kind in ("token-vote", "hash-based") and not one_kind:
            keys = "not known"
    if vote and keys in ("2", "3 or more"):
        keys += " with a note"
    # shortest delay: every route the result states with a delay, of any status: figure, alternatives, `marked`,
    # and a not-resolved power's candidate (ruled for the delay only). Each must be an int (T4); None states none.
    # Kept (fix round 1): leaving the candidate out would print a longer delay than a route that may exist.
    # A result without `marked` may have left a shorter vote or hash-based route out: above none, a note (F2).
    if any(r.get("candidate") is not None and not isinstance(r["candidate"], dict) for r in rs):
        return bad
    delays = [d for r in rs for d in [r.get("delay_seconds"), (r.get("candidate") or {}).get("delay_seconds")
                                      if r["status"] == "not-resolved" else None]
              + [a.get("delay_seconds") for a in r["alternatives"] + r.get("marked", []) if isinstance(a, dict)]
              if d is not None]
    if not all(_int(d) for d in delays):
        return bad
    # Fix round 1: print the shorter of the candidates' and the stated routes' delays. With a
    # candidate and no stated route, the missing delay counts as no delay (0 s, the doubtful side), so a printed
    # delay is never longer than either
    stated = [d for r in rs for d in [r.get("delay_seconds")]
              + [a.get("delay_seconds") for a in r["alternatives"] + r.get("marked", []) if isinstance(a, dict)]
              if d is not None]
    if delays and not stated:
        delays = [0]
    if not delays:
        delay = NONE if none else "not known"
    else:
        span = _span(min(delays))
        delay = span if sure and (listed or span == "none") else span + " with a note"
    # exposed: worst case over the figure of every count power, plain only when the whole row is sure
    if not figs:
        exposed = "no keys counted" if keys in ("token vote", "hash-based signatures") else \
            NONE if keys == NONE else "not known"
    elif not sure:
        exposed = "with a note"
    elif any(r["visible"] == r["keys"] for r in figs):
        exposed = "a route with every key exposed"
    elif any(r["visible"] for r in figs):
        exposed = "some keys exposed"
    elif any(r["probably_visible"] for r in figs):
        exposed = "keys probably exposed"
    else:
        exposed = NOT_SEEN
    if vote and exposed in ("some keys exposed", "keys probably exposed", NOT_SEEN):
        exposed = "with a note"
    return keys, delay, exposed


def chains_read(run_dir, ids):
    """The chains every account of these rows was read on (CAIP-2 ids), or a sentence saying why not."""
    sets = set()
    try:
        for rid in ids:
            with open(os.path.join(run_dir, "annotations", rid + ".json"), encoding="utf-8") as f:
                sets |= {tuple(sorted(c["chain"] for c in a["chains_read"])) for a in json.load(f).values()
                         if isinstance(a, dict) and "chains_read" in a}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return "The chains read could not be read from the run's annotations."
    if not sets:
        return "No account annotation of the counted rows names the chains read."
    if len(sets) != 1 or not all(CAIP2.fullmatch(c) for c in next(iter(sets))):
        return "The chains read are not one set across the run's accounts, so none are named."
    return "The chains read were: %s." % ", ".join(next(iter(sets)))


def _stop_of(summary):
    """(reason or None, limited hosts) from summary.json's X-NET-3 fields; (None, []) for a summary from before them,
    which has neither. Refused when they are of the wrong form."""
    if not isinstance(summary, dict) or "stopped" not in summary and "limited_hosts" not in summary:
        return None, []
    if "stopped" not in summary:
        raise Refused("summary.json has `limited_hosts` but no `stopped`: not read as complete")
    reason, hosts = summary.get("stopped"), summary.get("limited_hosts")
    if not (reason is None or isinstance(reason, str) and reason) or not isinstance(hosts, list) \
            or not all(isinstance(h, str) for h in hosts):
        raise Refused("summary.json: `stopped` is not null or a reason, or `limited_hosts` is not a list of hosts")
    return reason, hosts


def _recording_stop(raw):
    """The reason on the recording's stop line, or None when it has none. As X-NET-3 ruling T-4: a stop line is any
    line that is a JSON object with a "stop" key; refused unless there is at most one, it is the last non-empty line,
    and it is exactly {"stop": <non-empty string>}."""
    lines = [x for x in raw.splitlines() if x.strip()]
    stops = []
    for i, x in enumerate(lines):
        try:
            d = json.loads(x)
        except ValueError:                        # a torn or non-JSON line is not a stop line
            continue
        if isinstance(d, dict) and "stop" in d:
            stops.append((i, d))
    if not stops:
        return None
    i, d = stops[-1]
    if len(stops) > 1 or i != len(lines) - 1 or sorted(d) != ["stop"] or not isinstance(d["stop"], str) \
            or not d["stop"]:
        raise Refused("the recording's stop line is malformed (more than one, not last, or not exactly "
                      "{\"stop\": reason}): not read as complete")
    return d["stop"]


# The stop reasons the scanner writes (X-NET-3, by search of the project), shown only as their kind: no host,
# number or other text of the reason reaches the rendered output. Anything else shows as REASON_NOT_SHOWN.
#   net.py:346  "request ceiling reached at H (a of T in all, b of P for this host)"  (a >= T: the total ceiling)
#   rpc.py:237  "rate-limited: no main-chain host left that is not limited"
#   rpc.CANARY_STOP (X-CANARY)  "canary: no main-chain host left that is not dropped or limited"
#   X-CANARY  "canary refused: " + a reason that may name a host (shown as its kind only)
#   scan.py:405, scan.py:740  "replayed: " + one of the above (a replayed recording that stopped)
_CEILING = re.compile(r"request ceiling reached at \S+ \(([0-9]+) of ([0-9]+) in all, ([0-9]+) of ([0-9]+) for this host\)")
_RATE_LIMITED = "rate-limited: no main-chain host left that is not limited"
_CANARY = "canary: no main-chain host left that is not dropped or limited"
_CANARY_REFUSED = "canary refused: "
REASON_NOT_SHOWN = "reason not shown"


def _shown(reason):
    """The stop reason's kind for the rendered text; the full reason stays in the JSON."""
    replayed = reason.startswith("replayed: ")
    rest = reason[len("replayed: "):] if replayed else reason
    m = _CEILING.fullmatch(rest)
    if m and int(m.group(1)) >= int(m.group(2)):
        kind = "request ceiling reached"
    elif m and int(m.group(3)) >= int(m.group(4)):
        kind = "per-host request ceiling reached"
    elif rest == _RATE_LIMITED:
        kind = "rate limited, no host left"
    elif rest == _CANARY:
        kind = _CANARY
    elif rest.startswith(_CANARY_REFUSED) and len(rest) > len(_CANARY_REFUSED):
        kind = "canary refused"
    else:
        return REASON_NOT_SHOWN
    return "replayed: " + kind if replayed else kind


def _summary_row(r):
    """(row_id, state) of a summary.json row; a missing or null field reads as None. Refused when either is present
    but not a string (R2-STOP F11)."""
    k, v = r.get("row_id"), r.get("state")
    if not (k is None or isinstance(k, str)) or not (v is None or isinstance(v, str)):
        raise Refused("summary.json: a row's `row_id` or `state` is not a string")
    return k, v


def _load_rows(rows_path):
    try:
        with open(rows_path, encoding="utf-8") as f:
            rws = json.load(f)
    except (OSError, ValueError) as exc:
        raise Refused("cannot read an input (%s)" % type(exc).__name__)
    if not isinstance(rws, list) or not rws or not all(isinstance(r, dict) and isinstance(r.get("row_id"), str)
                                                      and isinstance(r.get("target"), str) for r in rws):
        raise Refused("ROWS is not a list of rows")
    if not all(ROW_ID.fullmatch(r["row_id"]) for r in rws):
        raise Refused("a row_id in ROWS is not letters, digits, _ or -")
    if len({r["row_id"] for r in rws}) != len(rws) or len({r["target"].lower() for r in rws}) != len(rws):
        raise Refused("ROWS repeats a row_id or a target")
    return rws


def _dropped_of(summary):
    """The hosts summary.json says were dropped (X-CANARY `dropped_hosts`, host -> why); [] when absent."""
    d = summary.get("dropped_hosts", {})
    if not isinstance(d, (dict, list)) or not all(isinstance(h, str) for h in d):
        raise Refused("summary.json: `dropped_hosts` is not a list or map of hosts")
    return sorted(d)


def _run_inputs(run_dir, recording):
    """One run folder read and checked against its recording: the checks every tally rests on."""
    try:
        with open(os.path.join(run_dir, "summary.json"), encoding="utf-8") as f:
            summary = json.load(f)
        with open(recording, "rb") as f:
            raw = f.read()
        rec_hash = hashlib.sha256(raw).hexdigest()
    except (OSError, ValueError) as exc:
        raise Refused("cannot read an input (%s)" % type(exc).__name__)
    if not os.path.isdir(os.path.join(run_dir, "results")):
        raise Refused("the run has no results folder")
    block = summary.get("block") if isinstance(summary, dict) else None
    run_id = summary.get("run_id") if isinstance(summary, dict) else None
    if not _int(block) or summary.get("rules") != "control-1" or not isinstance(run_id, str) or not run_id:
        raise Refused("summary.json does not state a control-1 run at one block with a run id")
    states = {}                                   # a row counts only if summary.json lists it, and only as scanned
    for r in summary.get("rows") if isinstance(summary.get("rows"), list) else []:
        if isinstance(r, dict):
            k, v = _summary_row(r)
            states.setdefault(k, set()).add(v)
    err = summary.get("error")
    if isinstance(err, str) and err.startswith("refused:") and all(v == {"not-reached"} for v in states.values()):
        raise Refused("the run was refused at start: nothing to tally")
    scanned = {k for k, v in states.items() if v == {"scanned"}}
    reason, limited = _stop_of(summary)
    dropped = _dropped_of(summary)
    rec_stop = _recording_stop(raw)
    if rec_stop is not None and "stopped" not in summary:
        raise Refused("the recording ends in a stop line but summary.json has no stop fields: not read as complete")
    if (rec_stop is None) != (reason is None) and "stopped" in summary:
        raise Refused("summary.json and the recording disagree about a stop")
    if reason is not None and reason not in (rec_stop, "replayed: " + rec_stop):
        raise Refused("summary.json and the recording give different stop reasons")
    # a stopped run's rows never reached were not read: apart from every table, never "could not be checked"
    unread = {k for k, v in states.items() if v == {"not-reached"}} if reason else set()
    claims = [k for k in summary if "record" in k and k != "record"]
    fmt = os.path.join(os.path.dirname(os.path.abspath(recording)), "format.json")
    if os.path.exists(fmt):
        try:
            with open(fmt, encoding="utf-8") as f:
                stamp = json.load(f)
        except (OSError, ValueError) as exc:
            raise Refused("cannot read the record folder's format.json (%s)" % type(exc).__name__)
        claims += [k for k in stamp if k not in FORMAT_KEYS] if isinstance(stamp, dict) else ["format.json"]
    if claims:          # today neither file names the recording; a field this file cannot check is not passed over
        raise Refused("the run states something about its recording this file cannot check: %s" % ", ".join(claims))
    return {"summary": summary, "block": block, "run_id": run_id, "scanned": scanned, "unread": unread,
            "reason": reason, "limited": limited, "dropped": dropped, "rec_hash": rec_hash}


def _read_json(*path):
    """A run file as JSON, or None when it is missing or not JSON."""
    try:
        with open(os.path.join(*path), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------- floor
# A found route is a floor on the risk: it exists, other routes may be cheaper or faster. A figure counts only
# when its route rests on no doubted node (design section 1). Each rule is one small function, so a review
# finding changes one place.

FIELD_KINDS = ("multisig", "quorum", "timelock", "pq-gate")       # routes.reads: the kinds whose rule reads fields
DOUBT_CODES = ("rule-not-established", "disputed")
POSITIONS = ("members", "proposers", "executors", "admins")      # CS 4.3 position fields, and `classical`
FLOOR_FLAG = "delay is a floor"
AUDITOR = "rests on the auditor"                   # build review B1: not a found route
A_ROWS = ("1 key", "2 keys", "3 or more keys")
A_COLS = ("0 s", "1 s to 86 399 s", "86 400 s or more", "delay is a floor (D or longer)")
FLOOR_LINES = ("only routes that need more than keys", "a route may exist, none could be stated",
               "no route found by these rules", UNCHECKED)


def _doubts(reasons):
    """Fix round 1, ruling 1: a reason reads as its code: {"code": c}, or a bare string c. Any other form, or a
    `reasons` that is not a non-empty list, is doubt: never "no doubt" by default."""
    if not isinstance(reasons, list) or not reasons:
        return True
    for r in reasons:
        c = r if isinstance(r, str) else r.get("code") if isinstance(r, dict) else None
        if not isinstance(c, str) or c in DOUBT_CODES:
            return True
    return False


def doubted(graph):
    """Design 1: ids of not-resolved nodes whose kind's rule reads fields and whose reasons put those fields in
    doubt (_doubts)."""
    return {n["id"] for n in graph["nodes"] if n.get("status") == "not-resolved" and n.get("kind") in FIELD_KINDS
            and _doubts(n.get("reasons"))}


def rests_on(res, graph, target):
    """Design 1, F6: a superset of the nodes the chosen way passed through: the ends of its `route_edges`, its keys
    and the target, closed over the position fields. None when a route edge, or any node reached, is not in the
    graph (fix round 1, ruling 2: line E)."""
    edges = {e.get("id"): e for e in graph["edges"] if isinstance(e, dict)}
    nodes = {n["id"]: n for n in graph["nodes"]}
    if not all(i in edges for i in res["route_edges"]):
        return None
    todo = {target} | set(res["key_ids"]) | {x for i in res["route_edges"]
                                             for x in (edges[i].get("from"), edges[i].get("to"))}
    seen = set()
    while todo:
        x = todo.pop()
        if x in seen:
            continue
        seen.add(x)
        if x not in nodes:
            return None
        n = nodes[x]
        for f in POSITIONS:
            todo.update(y for y in n.get(f) or [] if isinstance(y, str))
        if isinstance(n.get("classical"), str):
            todo.add(n["classical"])
    return seen


def _row_graph(run_dir, rows_entry, block, run_id):
    """Review 2, Q2: the row's graph file, only when the row's evidence file ties it to this result: same row,
    target, block and run, and `graph_sha256` the SHA-256 of the graph file's bytes. Else None (line E)."""
    rid = rows_entry["row_id"]
    ev = _read_json(run_dir, "evidence", rid + ".json")
    try:
        with open(os.path.join(run_dir, "graphs", rid + ".json"), "rb") as f:
            raw = f.read()
        g = json.loads(raw)
    except (OSError, ValueError):
        return None
    if not isinstance(ev, dict) or ev.get("row_id") != rid or ev.get("target") != rows_entry["target"] \
            or type(ev.get("block")) is not int or ev["block"] != block or ev.get("scan_run") != run_id \
            or ev.get("graph_sha256") != hashlib.sha256(raw).hexdigest():
        return None
    if not (isinstance(g, dict) and isinstance(g.get("nodes"), list) and isinstance(g.get("edges"), list)
            and all(isinstance(n, dict) and isinstance(n.get("id"), str) for n in g["nodes"])):
        return None
    return g


def route_stands(res, graph, target):
    """The chosen way of one power result rests on no doubted node. A result without `route_edges` (from before
    them), or a row without a graph file that matches it (_row_graph), cannot show that: False (line E)."""
    if graph is None or not isinstance(res.get("route_edges"), list) \
            or not all(isinstance(i, str) for i in res["route_edges"]) \
            or not all(isinstance(k, str) for k in res.get("key_ids") or []):
        return False
    on = rests_on(res, graph, target)
    return on is not None and not on & doubted(graph)


def _a_order(res):
    """CS 4.5 for certain key ways, across powers: keys, delay, more visible, more probably visible, ids, floor."""
    return (res["keys"], res["delay_seconds"], -res["visible"], -res["probably_visible"],
            ",".join(sorted(res["key_ids"])), FLOOR_FLAG in res["flags"])


def _a_col(res):
    if FLOOR_FLAG in res["flags"]:
        return A_COLS[3]
    d = res["delay_seconds"]
    return A_COLS[0] if d == 0 else A_COLS[1] if d < DAY else A_COLS[2]


def floor_row(res_doc, rows_entry, block, run_id, graph, annotations):
    """Design 4, one row: {"line": an A_ROWS bucket or a FLOOR_LINES entry, ...}. A row in Table A also carries
    `col`, `exposed` and `no_delay`; every row read also `tv`, `hb`, `read_failed`, `keyless` and `clone` (the row's
    own node is a minimal proxy: annotation `clone_of`). `graph` is the row's graph from _row_graph, or None."""
    rs = _full_powers(res_doc, rows_entry, block, run_id)
    if rs is None:
        return {"line": UNCHECKED}
    figs = [r for r in rs if r["status"] in ("count", "at-most")]
    if not all(_int(r.get("keys"), 1) and _int(r.get("delay_seconds")) and isinstance(r.get("key_ids"), list)
               and len(r["key_ids"]) == r["keys"] and r["visible"] + r["probably_visible"] + r["not_seen"] == r["keys"]
               for r in figs) \
            or any("marked" in r and not (isinstance(r["marked"], list) and all(_entry(e) for e in r["marked"]))
                   for r in rs):
        return {"line": UNCHECKED}
    target = rows_entry["target"]
    # line D: a found route that needs a vote or hash-based signatures. A status figure is checked like a key
    # figure; a `marked` entry has no route record (F2), so it counts only when the graph has no doubted node
    def burnt_ids(r):                             # F3: a figure with a keyless key id is no route
        return isinstance(r.get("key_ids"), list) and any(
            is_keyless(k.rsplit(":", 1)[-1]) for k in r["key_ids"] if isinstance(k, str))

    def found(r):                                 # B1, F3: no auditor flag, no keyless key id, route stands
        return AUDITOR not in r["flags"] and not burnt_ids(r) and route_stands(r, graph, target)
    votes = [r for r in rs if r["status"] in ("token-vote", "hash-based") and found(r)]
    marks = {"tv" if r["status"] == "token-vote" else "hb" for r in votes}
    if graph is not None and not doubted(graph):  # D6: only a `marked` entry of a figure that is a route
        marks |= {m for r in rs if AUDITOR not in r["flags"] and not burnt_ids(r)
                  for e in r.get("marked", []) if AUDITOR not in e["flags"] and not burnt_ids(e)
                  for m in e["marks"]}
    out = {"tv": "tv" in marks, "hb": "hb" in marks,
           "read_failed": any("read-failed" in r["reasons"] + r["also_unresolved"] for r in rs),
           "keyless": isinstance(annotations, dict) and any(
               isinstance(a, dict) and isinstance(a.get("keyless"), list) and bool(a["keyless"])
               for a in annotations.values()),
           "clone": isinstance(annotations, dict) and isinstance(annotations.get(rows_entry["target"]), dict)
           and "clone_of" in annotations[rows_entry["target"]]}
    # a figure of any status with a keyless key id is no route (design 2, F3): line E and the keyless count
    out["keyless"] = out["keyless"] or any(
        r["status"] in ("count", "at-most", "token-vote", "hash-based") and burnt_ids(r) for r in rs)
    facts = [r for r in figs if found(r)]
    if facts:
        f = min(facts, key=_a_order)
        out.update(line=A_ROWS[min(f["keys"], 3) - 1], col=_a_col(f), exposed=f["visible"] == f["keys"],
                   no_delay=f["delay_seconds"] == 0 and FLOOR_FLAG not in f["flags"])
        return out
    clean = [r["status"] == "none-found" and not r["also_unresolved"] and not r["flags"] and not r["reasons"]
             and r.get("candidate") is None for r in rs]
    # B5: D-only only when no power leaves a route of keys alone open: each is a clean none-found or a found vote
    # or hash-based route with nothing unresolved beside it; else line E (a route may exist)
    if marks and all(c or r in votes and not r["also_unresolved"] for r, c in zip(rs, clean)):
        out["line"] = FLOOR_LINES[0]
    elif all(clean):
        out["line"] = FLOOR_LINES[2]
    else:
        out["line"] = FLOOR_LINES[1]
    return out


# the floor's counters (r2 JSON `floor`), summed over groups by sum_groups. Line B: exposed_all_read (X) of
# table_a_all_read (Y). Their consumers: floor_markdown (line B), sum_groups, tests (test_F2HEADROW, test_GROUPS test 6,
# test_live_run_plan, test_r2_floor, test_r2_floor_tester)
# F2b review F8 (rule 23): `floor` lost every_key_exposed and gained exposed_all_read and table_a_all_read, so the
# aggregate (agree, aggregate, sum) is version 3. Readers of the string: test_r2_stop_tester.py:84 only (no stored
# consumer reads it; r2run, index/, statement/ and demo-site do not)
AGGREGATE_SCHEMA = "pqs-r2-aggregate/3"
# F2-c (H3): exposed_all_read counts a route only when every key of it was seen exposed by both readings (agree's low
# merge, sum); exposed_one_reading counts the routes of Y where every key was seen exposed by one reading or the other,
# not by both (0 in aggregate). Consumers of
# exposed_one_reading: floor_markdown (the sentence after line B), sum_groups, tests (test_F2C, test_GROUPS test 6)
# clone: rows in "none could be stated" whose own node is a minimal proxy; consumers: floor_markdown (line E),
# sum_groups, tests (test_r2_floor)
COUNTERS = ("exposed_all_read", "table_a_all_read", "no_delay", "token_vote", "hash_based", "keyless", "failed_read",
            "exposed_one_reading", "clone")


def floor_tally(rows_out, n, not_read, differed=0):
    """Design 4: the counts of Table A and lines B to E and R over the rows read; refused unless every row read is
    in exactly one line."""
    a = {r: dict.fromkeys(A_COLS, 0) for r in A_ROWS}
    lines = dict.fromkeys(FLOOR_LINES, 0)
    c = dict.fromkeys(COUNTERS, 0)
    for r in rows_out:
        if r["line"] in A_ROWS:
            a[r["line"]][r["col"]] += 1
            # F2b (CTO review 09, finding 2): line B is X of the Y Table A routes whose reads all succeeded; a row with a
            # failed read is in neither, so a failed read can never lower the share a reader computes
            c["table_a_all_read"] += not r["read_failed"]
            c["exposed_all_read"] += r["exposed"] and not r["read_failed"]
            c["exposed_one_reading"] += r.get("exposed_one", False) and not r["read_failed"]
            c["no_delay"] += r["no_delay"]
        else:
            lines[r["line"]] += 1
        if r["line"] != UNCHECKED:
            c["token_vote"] += r["tv"]
            c["hash_based"] += r["hb"]
        if r["line"] in A_ROWS + FLOOR_LINES[1:3]:
            c["failed_read"] += r["read_failed"]
        if r["line"] in FLOOR_LINES[1:3]:
            c["keyless"] += r["keyless"]
        if r["line"] == FLOOR_LINES[1]:
            c["clone"] += r.get("clone", False)
    if sum(sum(v.values()) for v in a.values()) + sum(lines.values()) != n - not_read:
        raise Refused("the routes-found lines do not sum to the %d rows read" % (n - not_read))
    return dict(c, table_a=a, lines=lines, two_readings_differed=differed,
                unchecked_share=None if not_read else lines[UNCHECKED] / n)


FLOOR_NOTES = ("Vetoes are not counted: a route that a canceller or a veto holder could stop is counted as a route.",
               "An address with no code is counted as one key; an address where a contract is yet to be deployed "
               "would be counted so too.",
               "A delay read assumes the function acts in the transaction that calls it; a function whose effect is "
               "deferred inside the contract can make the real delay longer.")
TWO_READINGS_NOTES = ("Every contract was read twice at block %d, in two full runs that asked disjoint sets of data "
                      "providers. A contract is counted only when both readings gave the same result; results that "
                      "differ only in which keys were seen count, and a route counts as every key exposed, and a "
                      "contract as no key seen, only when both readings say so. Contracts whose readings differed are "
                      "shown as could not be checked.",
                      "A provider that passes requests on to another provider's nodes without saying so cannot be "
                      "detected; the endpoint list is what makes the two readings independent.")


def _tables(rws, read_row):
    """Both tallies over ROWS. read_row(row) gives None (not read), or (classify buckets, floor row)."""
    tally = {name: dict.fromkeys(order, 0) for name, order in (("keys", KEYS), ("delay", DELAY), ("exposed", EXPOSED))}
    floor_rows, not_read = [], 0
    for r in rws:
        got = read_row(r)
        if got is None:
            not_read += 1
            continue
        for name, bucket in zip(("keys", "delay", "exposed"), got[0]):
            if bucket in tally[name]:                 # an unknown bucket is not counted, so the sum check refuses
                tally[name][bucket] += 1
        floor_rows.append(got[1])
    n = len(rws)
    if not_read == n:
        raise Refused("no row was read: the run stopped before its first row")
    for name, t in tally.items():
        if sum(t.values()) != n - not_read:
            raise Refused("%s does not sum to the %d rows read" % (name, n - not_read))
    return tally, floor_rows, not_read


def _doc(block, n, not_read, tally, floor, reason, limited, dropped, rec_hash, chains, extra=None):
    doc = {"schema": AGGREGATE_SCHEMA, "rules": "control-1", "block": block, "rows": n,
           "stopped": reason is not None, "stop_reason": reason, "limited_hosts": sorted(limited),
           "dropped_hosts": sorted(dropped), "stop_shown": None if reason is None else _shown(reason),
           "not_read": not_read, "rows_read": n - not_read,
           "recording_sha256": rec_hash, "recording_checked": False, "notes": notes(block, chains),
           # a row left unread: counts only, every share null (a share of all rows would rest on rows never read)
           "unchecked_share": {k: None if not_read else t[UNCHECKED] / n for k, t in tally.items()},
           "dimensions": {k: [{"bucket": b, "rows": c, "share_of_all_rows": None if not_read else c / n}
                              for b, c in t.items()]
                          for k, t in tally.items()},
           "floor": floor}
    doc.update(extra or {})
    return doc


def aggregate(run_dir, rows_path, recording):
    rws = _load_rows(rows_path)
    run = _run_inputs(run_dir, recording)
    block, run_id = run["block"], run["run_id"]

    def read_row(r):
        rid = r["row_id"]
        if rid in run["unread"]:
            return None
        if rid not in run["scanned"]:
            return (UNCHECKED,) * 3, {"line": UNCHECKED}
        doc = _read_json(run_dir, "results", rid + ".json")
        try:
            return classify(doc, r, block, run_id), floor_row(
                doc, r, block, run_id, _row_graph(run_dir, r, block, run_id),
                _read_json(run_dir, "annotations", rid + ".json"))
        except (ValueError, TypeError, AttributeError, KeyError):
            return (UNCHECKED,) * 3, {"line": UNCHECKED}
    tally, floor_rows, not_read = _tables(rws, read_row)
    floor = floor_tally(floor_rows, len(rws), not_read)
    floor["notes"] = list(FLOOR_NOTES)
    return _doc(block, len(rws), not_read, tally, floor, run["reason"], run["limited"], run["dropped"],
                run["rec_hash"], chains_read(run_dir, sorted(run["scanned"] & {r["row_id"] for r in rws})))


# ---------------------------------------------------------------- two readings (design section 5)

COUNTS = ("visible", "probably_visible", "not_seen")


class _Differ(Exception):
    pass


def _merge(x, y, low=False):
    """Two readings of one result as one, or _Differ. Equal but for the key-class counts of an object with the same
    key ids and the same number of keys: that object takes the reading with more visible, then more probably visible
    keys (a key seen once stays exposed), never more favourable than either reading. low: the reading with fewer
    (a key seen by both readings), the only merge "every key exposed" is judged on (F2-c, review finding 1)."""
    if isinstance(x, dict) and isinstance(y, dict):
        if set(x) != set(y):
            raise _Differ
        cls = all(c in x for c in COUNTS)
        out = {k: _merge(x[k], y[k], low) for k in x if not (cls and k in COUNTS)}
        if cls:
            if not all(_int(x[c]) and _int(y[c]) for c in COUNTS) or sum(x[c] for c in COUNTS) != sum(
                    y[c] for c in COUNTS):      # F2-c: one reading's malformed triple is never hidden by the other's
                raise _Differ
            pick = (min if low else max)((x, y), key=lambda t: (t["visible"], t["probably_visible"]))
            out.update({c: pick[c] for c in COUNTS})
        return out
    if isinstance(x, list) and isinstance(y, list):
        if len(x) != len(y):
            raise _Differ
        return [_merge(a, b, low) for a, b in zip(x, y)]
    if type(x) is not type(y) or x != y:
        raise _Differ
    return x


def readings_agree(doc_a, doc_b, run_a, run_b):
    """One result from two runs' documents, or None when they differ. Each document must name its own run; the
    run ids (RUN_FIELDS) take no part in the comparison."""
    if not isinstance(doc_a, dict) or not isinstance(doc_b, dict) or doc_a.get("scan_run") != run_a \
            or doc_b.get("scan_run") != run_b:
        return None
    try:
        return _merge({k: v for k, v in doc_a.items() if k not in RUN_FIELDS},
                      {k: v for k, v in doc_b.items() if k not in RUN_FIELDS})
    except _Differ:
        return None


def host_operator(host):
    """The operator of a host: its last two labels (fix round 1, ruling 3)."""
    return ".".join(host.lower().rstrip(".").split(".")[-2:])


def _operators(summary):
    """The hosts a run sent requests to (net.counts `http_requests`). Refused when it or the run's host map
    (`host_operators`) is missing, or a host with requests is unmapped. The map is not trusted (ruling 3):
    _same_setup computes each operator from the host name and refuses a map that says otherwise."""
    hosts, ops = summary.get("http_requests"), summary.get("host_operators")
    if not isinstance(hosts, dict) or not all(isinstance(h, str) and _int(c) for h, c in hosts.items()):
        raise Refused("summary.json has no per-host request counts (`http_requests`)")
    if not isinstance(ops, dict) or not all(isinstance(h, str) and isinstance(o, str) and o for h, o in ops.items()):
        raise Refused("summary.json has no host-to-operator map (`host_operators`)")
    used = {h for h, c in hosts.items() if c}
    if any(h not in ops for h in used):
        raise Refused("a host with requests maps to no known operator")
    return used


def _same_setup(sa, sb):
    """Review 2, N4: two control-1 readings of one chain at one block (number and hash), both with logs from the
    chain's own nodes, run with one endpoint list, and no operator asked by both on any chain."""
    for s in (sa, sb):
        if not all(isinstance(s.get(k), str) and s[k] for k in ("chain", "block_hash", "rules")) \
                or not _int(s.get("block")) or not isinstance(s.get("rows"), list) or s["chain"] != "eip155:1":
            raise Refused("a summary lacks chain, block, block_hash, rules or rows, or its chain is not eip155:1: "
                          "not shown at one block of one chain")
        if s.get("replay") is not False:                       # B2
            raise Refused("a run is a replay or does not say it is not: not an independent reading")
        if s.get("logs") != "rpc":
            raise Refused("a run's log source is not rpc")
        if not isinstance(s.get("endpoints_sha256"), str) or not s["endpoints_sha256"]:
            raise Refused("summary.json has no `endpoints_sha256`")
    if sa.get("block") != sb.get("block") or sa.get("chain") != sb.get("chain") \
            or not isinstance(sa.get("block_hash"), str) or sa.get("block_hash") != sb.get("block_hash"):
        raise Refused("the two runs are not at one block of one chain")
    if sa["endpoints_sha256"] != sb["endpoints_sha256"]:
        raise Refused("the two runs ran with different endpoint lists")
    ha, hb = _operators(sa), _operators(sb)
    if not ha or not hb:                                        # B2
        raise Refused("a run made no request: not an independent reading")
    if ha & hb:
        raise Refused("a host shows requests in both runs: the readings are not independent")
    if any(o.lower() != host_operator(h) for s in (sa, sb) for h, o in s["host_operators"].items()):
        raise Refused("summary.json maps a host to an operator other than its name gives")
    if {host_operator(h) for h in ha} & {host_operator(h) for h in hb}:
        raise Refused("a host or data provider shows requests in both runs: the readings are not independent")
    ids = [sorted(r.get("row_id") for r in s.get("rows") if isinstance(r, dict))
           if isinstance(s.get("rows"), list) else [] for s in (sa, sb)]
    if ids[0] != ids[1]:
        raise Refused("the two runs do not list the same rows")


def agree(run_a, run_b, rows_path, rec_a, rec_b):
    """Design 5: a row counts only when both readings agree; one whose readings differ is could not be checked."""
    rws = _load_rows(rows_path)
    A, B = _run_inputs(run_a, rec_a), _run_inputs(run_b, rec_b)
    # B2 as ruled after the first scanner end-to-end: equal bytes are the honest case (a recording holds no host
    # and no run id); one FILE given twice is refused. That the runs differ rests on _same_setup.
    if os.path.samefile(rec_a, rec_b):
        raise Refused("the same recording was given for both runs")
    _same_setup(A["summary"], B["summary"])
    if A["run_id"] == B["run_id"]:                              # a copied run folder (scan.py: run id = folder name)
        raise Refused("both readings carry the same run id (the output folder's name): give the two runs "
                      "differently named output folders")
    block, differed = A["block"], []

    def floor_of(run_dir, run, doc, r):
        return floor_row(dict(doc, scan_run=run["run_id"]), r, block, run["run_id"],
                         _row_graph(run_dir, r, block, run["run_id"]),
                         _read_json(run_dir, "annotations", r["row_id"] + ".json"))

    def read_row(r):
        rid = r["row_id"]
        if rid in A["unread"] or rid in B["unread"]:
            return None
        if rid not in A["scanned"] or rid not in B["scanned"]:
            return (UNCHECKED,) * 3, {"line": UNCHECKED}
        da, db = _read_json(run_a, "results", rid + ".json"), _read_json(run_b, "results", rid + ".json")
        try:
            if _full_powers(da, r, block, A["run_id"]) is None or _full_powers(db, r, block, B["run_id"]) is None:
                return (UNCHECKED,) * 3, {"line": UNCHECKED}      # a reading that cannot be read: not "differed"
            m = readings_agree(da, db, A["run_id"], B["run_id"])
            if m is not None:
                fa, fb = floor_of(run_a, A, m, r), floor_of(run_b, B, m, r)
                if fa == fb:
                    # F2-c (H3, M7, review findings 1 and 2): "every key exposed" only on a key seen by both readings
                    # (the low merge, so one route for both); seen so by one reading only: "with a note". The merge
                    # (a key seen once stays seen) still makes the other buckets.
                    lo = dict(_merge(*({k: v for k, v in d.items() if k not in RUN_FIELDS} for d in (da, db)),
                                     low=True), scan_run=A["run_id"])
                    keys, delay, ex = classify(dict(m, scan_run=A["run_id"]), r, block, A["run_id"])
                    if ex == EXPOSED[0] and classify(lo, r, block, A["run_id"])[2] != EXPOSED[0]:
                        ex = "with a note"
                    if fa["line"] in A_ROWS:
                        both = all(floor_of(d, R, lo, r).get("exposed") is True for d, R in ((run_a, A), (run_b, B)))
                        fa = dict(fa, exposed=both, exposed_one=fa.get("exposed") is True and not both)
                    return (keys, delay, ex), fa
        except (ValueError, TypeError, AttributeError, KeyError):
            return (UNCHECKED,) * 3, {"line": UNCHECKED}
        differed.append(rid)
        return (UNCHECKED,) * 3, {"line": UNCHECKED}
    tally, floor_rows, not_read = _tables(rws, read_row)
    floor = floor_tally(floor_rows, len(rws), not_read, len(differed))
    floor["notes"] = list(FLOOR_NOTES) + [TWO_READINGS_NOTES[0] % block, TWO_READINGS_NOTES[1]]
    reasons = [x for x in (A["reason"], B["reason"]) if x is not None]
    return _doc(block, len(rws), not_read, tally, floor, reasons[0] if reasons else None,
                set(A["limited"]) | set(B["limited"]), set(A["dropped"]) | set(B["dropped"]),
                "%s and %s" % (A["rec_hash"], B["rec_hash"]),
                chains_read(run_a, sorted(A["scanned"] & B["scanned"] & {r["row_id"] for r in rws})),
                {"readings": {"stop_reasons": [A["reason"], B["reason"]], "differed": sorted(differed)}})


def notes(block, chains):
    return ["Counts are from chain state at block %d and say nothing about any later block." % block,
            '"At most" means a cheaper route may exist.',
            "A result from before `marked` does not list the token-vote or hash-based routes it leaves out beside a "
            "certain one; there, a delay above none carries a note, as one of them may be shorter.",
            "Keys and exposure carry a note when a token-vote route exists or may have been left out: a vote may pass "
            "with one holder's key, which nobody read.",
            "Routes that need hash-based signatures are not counted in the fewest elliptic-curve keys column (a row "
            'whose only route needs them shows "hash-based signatures" there); the shortest-delay column does count '
            "them.",
            '"Exposed" means a public key was seen on the chains read. ' + chains,
            '"%s" ends the moment a key signs.' % NOT_SEEN,
            "Exposure is shown for the fewest-key route of each kind of full control, worst case.",
            "Recording file as given by the operator, not checked against the run.",
            "Nothing here says elliptic-curve cryptography is broken."]


def floor_markdown(doc):
    """Design 4: the routes-found section, fixed sentences. Counts only when a row was not read; no host named."""
    f, n, two = doc["floor"], doc["rows"], "readings" in doc
    a, lines = f["table_a"], f["lines"]
    out = ["**Routes found**", "",
           "Routes found on Ethereum at block %d for the %d contracts of the list%s. Each figure is a route that "
           "exists; other routes may be cheaper or faster, so every figure is a floor on the risk."
           % (doc["block"], n, ", each read twice" if two else ""), "",
           "Table A. Fewest keys for a full power, by delay read", "",
           "| | " + " | ".join(A_COLS) + " |", "|---" * (len(A_COLS) + 1) + "|"]
    out += ["| %s | %s |" % (r, " | ".join(str(a[r][c]) for c in A_COLS)) for r in A_ROWS]
    q, none, k = lines[FLOOR_LINES[1]], lines[FLOOR_LINES[2]], f["clone"]
    if not q:
        clones = ""
    elif not k:
        clones = "; none of them is a minimal proxy (EIP-1167) of another contract's code"
    elif k == 1:
        clones = "; 1 of them is a minimal proxy (EIP-1167) of another contract's code"
    else:
        clones = "; %d of them are minimal proxies (EIP-1167) of other contracts' code" % k
    out += ["",
            "For at least %d of the %d contracts we found a route by which the row's number of keys can use a full "
            "power after a delay read in the column's range; in the last column the delay read is a lower bound, not "
            "a limit." % (sum(sum(v.values()) for v in a.values()), n),
            "On at least %d of the %d routes in Table A whose reads all succeeded, every key is exposed (seen on a "
            "chain read). A key not seen may still be exposed on a chain not read."
            % (f["exposed_all_read"], f["table_a_all_read"])]
    if two:
        out.append("On %d further routes every key was seen exposed, but not by both readings; they are not "
                   "counted." % f["exposed_one_reading"])
    out += [
            "For at least %d contracts the route in Table A needs no delay." % f["no_delay"],
            "A route needing a token vote was found for %d contracts; one needing hash-based signatures for %d. These "
            "may also be in Table A." % (f["token_vote"], f["hash_based"]),
            "For %d contracts only routes that need more than keys were found." % lines[FLOOR_LINES[0]],
            "For %d contracts a route may exist but none could be stated%s. For %d contracts no route was found by "
            "these rules. Of these %d contracts, %d name a burn or zero address as a holder."
            % (q, clones, none, q + none, f["keyless"]),
            "%d of the contracts in Table A and in the line above had a failed read: for those in Table A a cheaper "
            "route may be hidden, and for the others a route may exist that was not found." % f["failed_read"]]
    u, why = lines[UNCHECKED], (", %d because the two readings differed" % f["two_readings_differed"]) if two else ""
    if doc["not_read"]:
        out.append("Could not be checked: %d of the %d contracts read%s." % (u, doc["rows_read"], why))
        out.append("Not read because a run stopped: %d contracts." % doc["not_read"])
    else:
        out.append("Could not be checked: %d contracts (%.1f%% of all rows)%s." % (u, 100 * f["unchecked_share"], why))
    if doc["limited_hosts"] or doc["dropped_hosts"]:
        out.append("During the run %d hosts were dropped and %d were limited; they are not named."
                   % (len(doc["dropped_hosts"]), len(doc["limited_hosts"])))
    return out + [""] + ["- " + x for x in f["notes"]] + ["", "**Complete answers (every route resolved)**", ""]


def markdown(doc):
    titles = {"keys": "Fewest elliptic-curve keys that can act", "delay": "Shortest delay", "exposed": "Keys exposed (fewest-key route)"}
    out = [STOPPED % doc["stop_shown"], ""] if doc["stopped"] else []        # before any figure; no host named
    if doc["not_read"]:                                                       # counts only, no percentage
        out += ["Control-1 rules, block %d, %d contracts: %d read, %d %s. Recording SHA-256 %s." % (
            doc["block"], doc["rows"], doc["rows_read"], doc["not_read"], NOT_READ, doc["recording_sha256"]), ""]
        out += floor_markdown(doc)
        for k, rowsd in doc["dimensions"].items():
            c = next(x["rows"] for x in rowsd if x["bucket"] == UNCHECKED)
            out += ["**%s** (could not be checked: %d of the %d contracts read)" % (titles[k], c, doc["rows_read"]),
                    "", "| | contracts read |", "|---|---|"]
            out += ["| %s | %d |" % (x["bucket"], x["rows"]) for x in rowsd]
            out.append("")
        return "\n".join(out + ["- " + x for x in doc["notes"]])
    out += ["Control-1 rules, block %d, %d contracts. Recording SHA-256 %s." % (doc["block"], doc["rows"],
                                                                                 doc["recording_sha256"]), ""]
    out += floor_markdown(doc)
    for k, rowsd in doc["dimensions"].items():
        out += ["**%s** (could not be checked: %.1f%% of all rows)" % (titles[k], 100 * doc["unchecked_share"][k]), "",
                "| | contracts | share of all |", "|---|---|---|"]
        out += ["| %s | %d | %.1f%% |" % (x["bucket"], x["rows"], 100 * x["share_of_all_rows"]) for x in rowsd]
        out.append("")
    out += ["- " + x for x in doc["notes"]]
    return "\n".join(out)


# ---------------------------------------------------------------- compare

def _results(run):
    d = os.path.join(run, "results")
    if not os.path.isdir(d):
        raise Refused("%s has no results folder" % os.path.basename(os.path.normpath(run)))
    out = {}
    for name in sorted(os.listdir(d)):
        if name.endswith(".json"):
            with open(os.path.join(d, name), encoding="utf-8") as f:
                doc = json.load(f)
            if isinstance(doc, dict):
                doc = {k: v for k, v in doc.items() if k not in RUN_FIELDS}
            out[name[:-5]] = json.dumps(doc, sort_keys=True)
    return out


def _unread(run):
    """(stop reason as shown, or None; rows never read) from the run's summary.json, which is required: the scanner
    writes it whenever it writes results, and a missing one must never read as a complete run."""
    path = os.path.join(run, "summary.json")
    if not os.path.exists(path):
        raise Refused("%s has no summary.json" % os.path.basename(os.path.normpath(run)))
    with open(path, encoding="utf-8") as f:
        summary = json.load(f)
    if not isinstance(summary, dict):
        raise Refused("%s: summary.json is not an object" % os.path.basename(os.path.normpath(run)))
    reason, _ = _stop_of(summary)
    rows_ = [r for r in summary.get("rows") if isinstance(r, dict)] if isinstance(summary.get("rows"), list) else []
    states = {}
    for r in rows_:
        k, v = _summary_row(r)
        states.setdefault(k, set()).add(v)
    unread = {r.get("row_id") for r in rows_ if r.get("state") == "not-reached"} if reason else set()
    return None if reason is None else _shown(reason), unread, states


def compare(a, b, show=5):
    """(first differing rows, number differing, number compared, [(run, stop reason)], number left out,
    number not compared for want of a result in either run, how many of those the two summaries disagree on)."""
    try:
        ra, rb = _results(a), _results(b)
        (sa, ua, ta), (sb, ub, tb) = _unread(a), _unread(b)
    except (OSError, ValueError) as exc:
        raise Refused("cannot read results (%s)" % type(exc).__name__)
    if not ra or not rb:
        raise Refused("a run has no result files")
    left = (ua | ub) & (set(ra) | set(rb) | ua | ub)     # not read in either run: in no comparison figure
    keys = (set(ra) | set(rb)) - left
    if not keys:
        raise Refused("no row was read in both runs")
    diff = sorted(k for k in keys if ra.get(k) != rb.get(k))
    stops = [(os.path.basename(os.path.normpath(r)), s) for r, s in ((a, sa), (b, sb)) if s]
    # a row a summary lists with no result in either run is never skipped silently; when the summaries give it
    # different states, or one gives none, that is a difference
    none = (set(ta) | set(tb)) - set(ra) - set(rb) - left
    apart = sum(1 for k in none if k not in ta or k not in tb or ta[k] != tb[k])
    return diff[:show], len(diff), len(keys), stops, len(left), len(none), apart


# ---------------------------------------------------------------- short readings
# The pre-run file check (design 6 as fixed by 13 F5/F8/F21 and 14.2), what "wrote rows" means (13 F13),
# a reading's doubt (13 F2), and `sum` (design 5 as fixed by 13 and 14). r2run.py, the driver, uses the first three.

# The four control-0 caches, the only unlisted files the pre-run check lets stand, at the top of exposure-scanner/
# only. tests/test_GROUPS.py `Caches` shows that a release-two reading (control-1, --logs rpc, no --values, no
# --bundles, --record) reads none of them: each holds a poisoned answer, and opening any of them raises.
CACHES = ("cache.json",           # scan.py --rules control-0 --cache (default cache.json): see test_GROUPS.Caches
          "cache.bnb.json",       # scan.py --rules control-0, the bnb chain's cache beside --cache: see test_GROUPS.Caches
          "btc_cache.json",       # btc.py --cache (default btc_cache.json): see test_GROUPS.Caches
          "value_cache.json")     # scan.py --rules control-0 --values --value-cache: see test_GROUPS.Caches
_SHA_LINE = re.compile(r"([0-9a-f]{64}) [ *](\S.*)")       # one `shasum -a 256` line (text or binary mode)
WROTE = ("results", "graphs", "annotations", "evidence", "bundles")
JOURNAL_SCHEMA = "pqs-r2run-journal/1"
SUM_TREE = None       # (root, scanner folder) the sum checks before it tallies; None: this file's own tree (tests set it)
_READING = re.compile(r"(?:records-)?(g[0-9]{3,}-[0-9]+-[ab])(?:-fx|-replay)?(?:\.log|\.out)?")
BLOCKS_NOTE = "Counts are from chain state at each group's own block, blocks %d to %d, and say nothing about any " \
              "later block."
NO_GROUP_NOTE = "No group was read, so no count rests on chain state."
GROUP_NOTE = ("Every contract counted was read twice, in groups of %d contracts, each group at its own block, in two "
              "readings that asked disjoint sets of data providers. A contract is counted only when both readings "
              "gave the same result; results that differ only in which keys were seen count, and a route counts as every "
              "key exposed, and a contract as no key seen, only when both readings say so. Contracts whose readings "
              "differed, and the "
              "contracts of groups that failed, were voided or were not reached, are shown as could not be checked.")
UNCHECKED_WHY = ("two readings differed", "other, in a read group", "group failed", "group void", "not reached")


def flags_ok():
    """F8/F20: started with -E -s -X pycache_prefix=DIR (no environment, no user site, no tree pycache)."""
    return bool(sys.flags.ignore_environment and sys.flags.no_user_site and sys.pycache_prefix)


def file_check(listed, root, scanner="exposure-scanner"):
    """The problems (an empty list: passed) of the tree at `root` against `listed`, the accepted list's bytes as read
    once. Every listed file must hash as listed. Under `scanner`, at any depth with `__pycache__` left out, every
    regular file must be listed whatever its suffix, except the four CACHES at its top; no `out` folder and no linked
    folder may be there."""
    try:
        text = listed.decode("utf-8")
    except UnicodeDecodeError:
        return ["the accepted list is not UTF-8"]
    names, out = {}, []
    for n, line in enumerate(text.splitlines(), 1):
        m = _SHA_LINE.fullmatch(line)
        if m is None:
            out.append("accepted list line %d is not `sha256  path`" % n)
        elif m.group(2) in names:            # tester T1: as `shasum -c`, every line counts; a path twice refuses
            out.append("accepted list line %d names a path already listed: %s" % (n, m.group(2)))
        else:
            names[m.group(2)] = m.group(1)
    if not names:
        out.append("the accepted list names no file")
    for rel in sorted(names):
        try:
            with open(os.path.join(root, rel), "rb") as f:
                got = hashlib.sha256(f.read()).hexdigest()
        except OSError:
            out.append("listed file missing: %s" % rel)
            continue
        if got != names[rel]:
            out.append("listed file changed: %s" % rel)
    exempt = {scanner + "/" + c for c in CACHES}
    top = os.path.join(root, scanner)
    if not os.path.isdir(top) or os.path.islink(top):
        out.append("no scanner folder: %s" % scanner)
    errors = []
    for d, dirs, files in os.walk(top, onerror=errors.append):
        for x in sorted(dirs):
            rel = os.path.relpath(os.path.join(d, x), root)
            if x == "__pycache__":           # never loaded: every child runs with -X pycache_prefix
                dirs.remove(x)
            elif x == "out":
                out.append("an out folder: %s" % rel)
            elif os.path.islink(os.path.join(d, x)):
                out.append("a linked folder: %s" % rel)
        for x in sorted(files):
            rel = os.path.relpath(os.path.join(d, x), root)
            if rel not in names and rel not in exempt:
                out.append("unlisted file: %s" % rel)
    out += ["a folder could not be read (%s)" % type(e).__name__ for e in errors]
    return out


def _any_file(d):
    """Any file at any depth under d; something there that is not a plain folder, or a folder that cannot be read,
    counts as a file (the side that forbids a retry)."""
    if not os.path.lexists(d):
        return False
    if os.path.islink(d) or not os.path.isdir(d):
        return True
    errors = []
    for _, _, files in os.walk(d, onerror=errors.append):
        if files:
            return True
    return bool(errors)


def wrote_rows(out_dir, records_dir):
    """13 F13: a file under results/, graphs/, annotations/, evidence/ or bundles/, a file in the reading's records
    folder, or a row summary.json lists as scanned. A missing or unreadable summary decides nothing alone."""
    if any(_any_file(os.path.join(out_dir, s)) for s in WROTE) or _any_file(records_dir):
        return True
    s = _read_json(out_dir, "summary.json")
    rs = s.get("rows") if isinstance(s, dict) else None
    return isinstance(rs, list) and any(isinstance(r, dict) and r.get("state") == "scanned" for r in rs)


def reading_doubt(out_dir):
    """13 F2: why a reading cannot be counted, from its own folder, before agree is called; None when it can be."""
    s = _read_json(out_dir, "summary.json")
    if not isinstance(s, dict):
        return "no summary"
    stop = s.get("stopped", "no stop fields")
    if stop is not None:
        return "stopped (%s)" % (_shown(stop) if isinstance(stop, str) and stop else REASON_NOT_SHOWN)
    if s.get("error") is not None:
        return "error"
    rs = s.get("rows")
    if not (isinstance(rs, list) and any(isinstance(r, dict) and r.get("state") == "scanned" for r in rs)):
        return "no row scanned"
    return None


def log_lines(path):
    """A request log's lines, split; [] when it does not exist."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return [ln.split() for ln in f]
    except FileNotFoundError:
        return []


def request_log_check(path, summary):
    """13 F10 (stop rule 8): the log's `send` lines equal the reading's http_total and every send has an outcome."""
    if not isinstance(summary, dict):
        return "not checked: no summary"
    lines = log_lines(path)
    sends = [f[1] for f in lines if f[2:3] == ["send"]]
    done = {f[1] for f in lines if len(f) > 2 and f[2] != "send"}
    if len(sends) != summary.get("http_total") or len(set(sends)) != len(sends):
        return "mismatch: %d send lines, http_total %r" % (len(sends), summary.get("http_total"))
    if set(sends) - done:
        return "mismatch: %d sends with no outcome line" % len(set(sends) - done)
    return "ok"


def _journal(path):
    """(the journal's lines, whether a torn last line was dropped). A malformed line that is not the last refuses."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as exc:
        raise Refused("cannot read the journal (%s)" % type(exc).__name__)
    texts = raw.decode("utf-8", "replace").split("\n")
    while texts and not texts[-1].strip():
        texts.pop()
    lines, dropped = [], False
    for i, t in enumerate(texts):
        try:
            x = json.loads(t)
            if not isinstance(x, dict) or not isinstance(x.get("kind"), str):
                raise ValueError
        except ValueError:
            if i != len(texts) - 1:
                raise Refused("journal line %d is malformed and is not the last line" % (i + 1))
            dropped = True               # design 5.2: a crash in mid-write; its group then has no line of its own
            continue
        lines.append(x)
    return lines, dropped


def _plan(lines, rws, rows_raw, run_dir):
    """The plan line, checked: its groups cover ROWS exactly, in rank order, every row once, each slice file as
    planned."""
    plan = lines[0] if lines else None
    if not isinstance(plan, dict) or plan.get("kind") != "plan" or plan.get("schema") != JOURNAL_SCHEMA:
        raise Refused("the journal does not begin with a plan line of %s" % JOURNAL_SCHEMA)
    groups = plan.get("groups")
    if not isinstance(groups, list) or not groups or not all(
            isinstance(g, dict) and g.get("group") == i and isinstance(g.get("rows"), list) and g["rows"]
            and isinstance(g.get("file"), str) and os.path.basename(g["file"]) == g["file"]
            and isinstance(g.get("sha256"), str) for i, g in enumerate(groups, 1)):
        raise Refused("the plan's groups are not numbered 1 to n, each with rows, a slice file and its sha256")
    for k in ("ops_a", "ops_b"):
        if not isinstance(plan.get(k), list) or not plan[k] or not all(isinstance(o, str) and o for o in plan[k]):
            raise Refused("the plan does not name operator set %s" % k[-1])
    if set(plan["ops_a"]) & set(plan["ops_b"]):
        raise Refused("the plan's two operator sets share an operator")
    if not _int(plan.get("group_size"), 1) or not isinstance(plan.get("scanner_version"), str):
        raise Refused("the plan has no group size or no scanner version")
    if plan.get("rows_sha256") != hashlib.sha256(rows_raw).hexdigest():
        raise Refused("ROWS is not the file the run was planned on")
    if [rid for g in groups for rid in g["rows"]] != [r["row_id"] for r in rws]:
        raise Refused("the plan's groups do not cover ROWS in rank order, every row once (a row in two groups or "
                      "none, or a missing group)")
    i = 0
    for g in groups:
        try:
            with open(os.path.join(run_dir, g["file"]), "rb") as f:
                raw = f.read()
            ok = hashlib.sha256(raw).hexdigest() == g["sha256"] and json.loads(raw) == rws[i:i + len(g["rows"])]
        except (OSError, ValueError):
            ok = False
        if not ok:
            raise Refused("group %d's rows are not its planned slice" % g["group"])
        i += len(g["rows"])
    sizes = [len(g["rows"]) for g in groups]
    if any(z != plan["group_size"] for z in sizes[:-1]) or sizes[-1] > plan["group_size"]:
        raise Refused("the plan's groups are not of its group size (all but the last)")
    return plan


def _index(lines, plan):
    """{(group, attempt): before line}, {(group, attempt): after line}, the end line or None. An end line without its
    end check (finality null) takes the finality of the one `end_check` line r2run.py end may write after it."""
    nums, bef, aft, end = {g["group"] for g in plan["groups"]}, {}, {}, None
    for x in lines[1:]:
        kind = x["kind"]
        if kind == "end_check" and end is not None and end.get("finality") is None:
            if not isinstance(x.get("finality"), list):
                raise Refused("an end_check line without its finality")
            end = dict(end, finality=x["finality"])
            continue
        if end is not None:
            raise Refused("a journal line after the end line")
        if kind == "end":
            end = x
            continue
        if kind in ("pause", "pause_end"):        # when the run waited (r2run.py D): _pauses reads them
            continue
        if kind not in ("before", "after"):
            raise Refused("a journal line of unknown kind %r" % kind[:20])
        key = (x.get("group"), x.get("attempt"))
        if key[0] not in nums or type(key[0]) is not int or type(key[1]) is not int or key[1] < 1:
            raise Refused("a journal line for no planned group or attempt")
        if key[1] > 2:
            raise Refused("group %d has a third attempt" % key[0])
        if x.get("scanner_version", None if kind == "before" else plan["scanner_version"]) != plan["scanner_version"]:
            raise Refused("group %d was read with another scanner version than the plan's" % key[0])
        d = bef if kind == "before" else aft
        if key in d:
            raise Refused("two %s lines for group %d attempt %d" % (kind, key[0], key[1]))
        if kind == "after" and key not in bef:
            raise Refused("an after line with no before line (group %d attempt %d)" % key)
        if kind == "before" and key[1] == 2 and (key[0], 1) not in aft:
            raise Refused("group %d has an attempt 2 whose attempt 1 is not in the journal" % key[0])
        if kind == "before" and key[1] == 2 and (bef[(key[0], 1)].get("block") is None
                                                  or aft[(key[0], 1)].get("verdict") == "read"):
            # the driver never retries a read group, nor one with no newest block (r2run.py attempt(): it fails at once)
            raise Refused("group %d has an attempt 2 the driver never makes (attempt 1 read, or no newest block)" % key[0])
        d[key] = x
    return bef, aft, end


def _names(g, k, x):
    i = "g%03d-%d-%s" % (g, k, x)
    return {"out": i, "fx": i + "-fx", "records": "records-" + i, "replay": i + "-replay",
            "replay_records": "records-" + i + "-replay"}


def _host_ops(s):
    """The operators of the hosts a reading sent requests to (from host names, never from its map)."""
    hosts = s.get("http_requests")
    if not isinstance(hosts, dict):
        raise Refused("a summary has no per-host request counts")
    return {host_operator(h) for h, c in hosts.items() if c}


def _setup(s, side, plan, before, rids, seen):
    """Contradictions refuse the whole sum (design 5.2, 13, 14.1): a reading not at its group's block, not of its
    group's rows, asking outside its planned operator set, or with rules, chain or endpoint list other than the run's."""
    if type(s.get("block")) is int and s["block"] != before["block"]:
        raise Refused("group %d: a reading is not at its group's block" % before["group"])
    if isinstance(s.get("rows"), list) and sorted(r.get("row_id") for r in s["rows"] if isinstance(r, dict)) \
            != sorted(rids):
        raise Refused("group %d: a reading's rows are not its group's slice" % before["group"])
    if not _host_ops(s) <= set(plan["ops_" + side]):
        raise Refused("group %d: reading %s asked an operator outside its planned set" % (before["group"], side))
    for k in ("rules", "chain", "endpoints_sha256"):
        if k in s and seen.setdefault(k, s[k]) != s[k]:
            raise Refused("groups differ in %s" % k)


def _final(after, end, g, k, block, h):
    """13 F1: positive evidence only. The after line's verdict `read` and two finality hashes, a well-formed end line
    with both end-of-run hashes for this attempt, and all four equal to both readings' block hash."""
    fin = after.get("finality")
    if after.get("verdict") != "read" or not isinstance(fin, dict) or end is None:
        return False
    late = [e for e in end.get("finality") or [] if isinstance(e, dict) and e.get("group") == g]
    if len(late) != 1 or late[0].get("attempt") != k or late[0].get("block") != block:
        return False
    return all(isinstance(x, str) and x == h for x in (fin.get("a"), fin.get("b"), late[0].get("a"), late[0].get("b")))


def _replay_equal(run_dir, nm):
    """The reading against its own offline replay: the replay says it is one and sent nothing, and compare's exit
    would be 0."""
    rs = _read_json(run_dir, nm["replay"], "summary.json")
    if not isinstance(rs, dict) or rs.get("replay") is not True or rs.get("http_total") != 0:
        return False
    try:
        _, n, _, _, left, _, apart = compare(os.path.join(run_dir, nm["out"]), os.path.join(run_dir, nm["replay"]))
    except Refused:
        return False
    return not (n or apart or left)


def sum_groups(rows_path, journal_path):
    """Design 5 as fixed by 13 and 14: the totals of an r2run.py run, from its folders. A missing or failed piece
    makes its group could not be checked; a contradiction refuses the whole sum. Every share is over all rows."""
    rws = _load_rows(rows_path)
    with open(rows_path, "rb") as f:
        rows_raw = f.read()
    run_dir = os.path.dirname(os.path.abspath(journal_path))
    lines, dropped = _journal(journal_path)
    plan = _plan(lines, rws, rows_raw, run_dir)
    try:                                          # F5, F20: the tree this sum runs from, against the run's own list
        with open(os.path.join(run_dir, "accepted.sha256"), "rb") as f:
            listed = f.read()
    except OSError:
        raise Refused("the run folder has no copy of the accepted list")
    if hashlib.sha256(listed).hexdigest() != plan["scanner_version"]:
        raise Refused("the run folder's accepted list is not the plan's scanner version")
    root, scanner = SUM_TREE or (os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                 os.path.basename(os.path.dirname(os.path.abspath(__file__))))
    problems = file_check(listed, root, scanner)
    if problems:
        raise Refused("the scanner files are not the accepted list's: %s%s" % (
            problems[0], " (and %d more)" % (len(problems) - 1) if len(problems) > 1 else ""))
    bef, aft, end = _index(lines, plan)
    pauses = _pauses(lines)
    dropped = dropped or any("journal_cut" in x for x in lines)    # r2run.py end cut a torn last line off
    named = {"g%03d-%d-%s" % (g, k, x) for (g, k), b in bef.items() if b.get("block") is not None for x in "ab"}
    for name in sorted(os.listdir(run_dir)):     # 13 F19: no reading folder the journal does not name
        m = _READING.fullmatch(name)
        if m and m.group(1) not in named:
            raise Refused("a reading folder or file no before line names: %s" % name)
    n, size = len(rws), plan["group_size"]
    tally = {name: dict.fromkeys(order, 0) for name, order in (("keys", KEYS), ("delay", DELAY), ("exposed", EXPOSED))}
    a_tab, flines = {r: dict.fromkeys(A_COLS, 0) for r in A_ROWS}, dict.fromkeys(FLOOR_LINES, 0)
    counters = dict.fromkeys(COUNTERS, 0)
    why, differed, out_groups, recs, blocks, chains = dict.fromkeys(UNCHECKED_WHY, 0), [], [], [], [], set()
    limited, dropped_hosts, seen = set(), set(), {}
    for g in plan["groups"]:
        gi, rids = g["group"], g["rows"]
        entry = {"group": gi, "rows": list(rids), "attempt": None, "block": None, "verdict": "not reached",
                 "reason": None, "recordings": None}
        out_groups.append(entry)
        atts = sorted(k for gg, k in bef if gg == gi)
        if 2 in atts:                             # design 5.3: never a choice between attempts that wrote rows
            b1, a1 = bef[(gi, 1)], aft[(gi, 1)]
            if b1.get("block") is not None and (a1.get("wrote_rows") != {"a": False, "b": False} or any(
                    wrote_rows(os.path.join(run_dir, _names(gi, 1, x)["out"]),
                               os.path.join(run_dir, _names(gi, 1, x)["records"])) for x in "ab")):
                raise Refused("group %d has an attempt 2 whose attempt 1 wrote rows" % gi)
        reason = "not reached"
        if atts:
            k = atts[-1]
            b, a = bef[(gi, k)], aft.get((gi, k))
            entry.update(attempt=k, block=b.get("block"))
            reason = _group(run_dir, plan, gi, k, b, a, end, rids, seen, limited, dropped_hosts)
        if reason is None:                        # read: agree on the two readings, unchanged; any refusal refuses
            nm = {x: _names(gi, entry["attempt"], x) for x in "ab"}
            ra, rb = (os.path.join(run_dir, nm[x]["out"]) for x in "ab")
            fa, fb = (os.path.join(run_dir, nm[x]["fx"], "calls.jsonl") for x in "ab")
            doc = agree(ra, rb, os.path.join(run_dir, g["file"]), fa, fb)
            if doc["not_read"]:
                raise Refused("group %d: agree left rows unread on two finished readings" % gi)
            for k2, rowsd in doc["dimensions"].items():
                for x in rowsd:
                    tally[k2][x["bucket"]] += x["rows"]
            f = doc["floor"]
            for r in A_ROWS:
                for c in A_COLS:
                    a_tab[r][c] += f["table_a"][r][c]
            for ln in FLOOR_LINES:
                flines[ln] += f["lines"][ln]
            for c in counters:
                counters[c] += f[c]
            differed += doc["readings"]["differed"]
            why["two readings differed"] += f["two_readings_differed"]
            why["other, in a read group"] += f["lines"][UNCHECKED] - f["two_readings_differed"]
            entry.update(verdict="read", recordings=doc["recording_sha256"])
            recs.append(doc["recording_sha256"])
            blocks.append(entry["block"])
            A, B = _run_inputs(ra, fa), _run_inputs(rb, fb)
            chains.add(chains_read(ra, sorted(A["scanned"] & B["scanned"] & set(rids))))
            continue
        entry.update(verdict=reason.split(":")[0], reason=reason)
        why[{"not reached": "not reached", "failed": "group failed", "void": "group void"}[entry["verdict"]]] += len(rids)
        for t in tally.values():                  # 5.3: a group not read adds to could not be checked only
            t[UNCHECKED] += len(rids)
        flines[UNCHECKED] += len(rids)
    for name, t in tally.items():
        if sum(t.values()) != n:
            raise Refused("%s does not sum to the %d rows of ROWS" % (name, n))
    if sum(sum(v.values()) for v in a_tab.values()) + sum(flines.values()) != n or sum(why.values()) != flines[UNCHECKED]:
        raise Refused("the routes-found lines do not sum to the %d rows of ROWS" % n)
    chain_text = chains.pop() if len(chains) == 1 else (
        "No account annotation of the counted rows names the chains read." if not chains else
        "The chains read are not one set across the run's accounts, so none are named.")   # 13 F11
    first, last = (min(blocks), max(blocks)) if blocks else (None, None)
    nts = notes(0, chain_text)
    nts[0] = BLOCKS_NOTE % (first, last) if blocks else NO_GROUP_NOTE
    floor = dict(counters, table_a=a_tab, lines=flines, two_readings_differed=why["two readings differed"],
                 unchecked_share=flines[UNCHECKED] / n,
                 notes=list(FLOOR_NOTES) + [GROUP_NOTE % size, TWO_READINGS_NOTES[1]])
    with open(journal_path, "rb") as f:
        journal_sha = hashlib.sha256(f.read()).hexdigest()
    return {"schema": AGGREGATE_SCHEMA, "rules": "control-1", "block": first, "rows": n,
            "stopped": False, "stop_reason": None, "limited_hosts": sorted(limited), "dropped_hosts": sorted(dropped_hosts),
            "stop_shown": None, "not_read": 0, "rows_read": n,
            "recording_sha256": hashlib.sha256("\n".join(recs).encode()).hexdigest(), "recording_checked": False,
            "notes": nts, "unchecked_share": {k: t[UNCHECKED] / n for k, t in tally.items()},
            "dimensions": {k: [{"bucket": b, "rows": c, "share_of_all_rows": c / n} for b, c in t.items()]
                           for k, t in tally.items()},
            "floor": floor, "readings": {"stop_reasons": [], "differed": sorted(differed)},
            "groups": out_groups, "blocks": {"first": first, "last": last}, "unchecked_reasons": why, "pauses": pauses,
            "journal_sha256": journal_sha, "journal_last_line_dropped": dropped}


def _pauses(lines):
    """r2run.py D: [{group, attempt, start, end, asks, ended}] of the run's pauses. A pause line comes before its
    attempt's before line and is followed by its pause_end line, or by the end line or nothing when the driver ended
    during it (then end, asks and ended are null)."""
    out = []
    for i, x in enumerate(lines):
        nxt = lines[i + 1] if i + 1 < len(lines) else None
        key = (x.get("group"), x.get("attempt"))
        if x["kind"] == "pause_end" and lines[i - 1]["kind"] != "pause":
            raise Refused("a pause_end line without its pause line")
        if x["kind"] != "pause":
            continue
        if any(y["kind"] == "before" and (y.get("group"), y.get("attempt")) == key for y in lines[:i]):
            raise Refused("a pause line after its attempt's before line")
        if nxt is None or nxt["kind"] == "end":
            out.append({"group": key[0], "attempt": key[1], "start": x.get("time"), "end": None, "asks": None,
                        "ended": None})
            continue
        if nxt["kind"] != "pause_end" or (nxt.get("group"), nxt.get("attempt")) != key \
                or type(nxt.get("asks")) is not int or nxt["asks"] < 0 or not isinstance(nxt.get("ended"), str):
            raise Refused("a pause line not followed by its pause_end line")
        out.append({"group": key[0], "attempt": key[1], "start": x.get("time"), "end": nxt.get("time"),
                    "asks": nxt["asks"], "ended": nxt["ended"]})
    return out


def sum_markdown(doc):
    """Today's markdown and order (13 F16), its two one-block sentences naming the groups' blocks, and one line at
    the end splitting could not be checked by why."""
    b = doc["blocks"]
    span = "no group read" if b["first"] is None else "blocks %d to %d" % (b["first"], b["last"])
    text = markdown(dict(doc, block=-1))          # ponytail: two sentences rewritten in place; a wording change in
    for old, new in (("Control-1 rules, block -1, ", "Control-1 rules, %s, " % span),    # markdown() refuses here
                     ("Routes found on Ethereum at block -1 for", "Routes found on Ethereum at %s for" % span),
                     ("of the list, each read twice.", "of the list, each contract counted read twice.")):
        if text.count(old) != 1:
            raise Refused("the totals text has changed shape: %r" % old)
        text = text.replace(old, new)
    w, p = doc["unchecked_reasons"], doc["pauses"]
    if p:                                         # r2run.py D: when the run waited, never what counts
        text += "\n\nThe run paused %s while no host of either operator set answered, before group%s %s: it waited " \
                "and asked again. A pause changes when a group is read, not what counts." % (
                    "once" if len(p) == 1 else "%d times" % len(p), "" if len(p) == 1 else "s",
                    ", ".join("%d" % x["group"] for x in p))
    return text + "\n\nOf the %d contracts that could not be checked: %s." % (
        sum(w.values()), ", ".join("%d %s" % (w[k], {"two readings differed": "because the two readings differed",
                                                     "other, in a read group": "for another reason in a group read",
                                                     "group failed": "in groups that failed",
                                                     "group void": "in groups voided",
                                                     "not reached": "in groups not reached"}[k])
                                   for k in UNCHECKED_WHY))


def _group(run_dir, plan, gi, k, b, a, end, rids, seen, limited, dropped_hosts):
    """None when the group's last attempt counts; else why its rows could not be checked. Refused on a
    contradiction."""
    if b.get("block") is None:
        return "failed: no newest block"
    nm = {x: _names(gi, k, x) for x in "ab"}
    s = {x: _read_json(run_dir, nm[x]["out"], "summary.json") for x in "ab"}
    s = {x: v if isinstance(v, dict) else None for x, v in s.items()}
    if s["a"] and s["b"] and type(s["a"].get("block")) is int and type(s["b"].get("block")) is int \
            and s["a"]["block"] != s["b"]["block"]:
        raise Refused("group %d: the two readings are at different block numbers (a driver contradiction)" % gi)
    for x in "ab":
        argv = ((b.get("readings") or {}).get(x) or {}).get("argv")
        if not isinstance(argv, list) or "--operators" not in argv[:-1] \
                or argv[argv.index("--operators") + 1] != ",".join(plan["ops_" + x]):
            raise Refused("group %d: reading %s was not started with its planned operator set" % (gi, x))
        if s[x] is not None:
            _setup(s[x], x, plan, b, rids, seen)
            limited.update(h for h in s[x].get("limited_hosts") or [] if isinstance(h, str))
            dropped_hosts.update(h for h in s[x].get("dropped_hosts") or {} if isinstance(h, str))
    if a is None:
        return "failed: no after line"
    if a.get("verdict") != "read":
        v = a.get("verdict")
        return v if isinstance(v, str) and v.split(":")[0] in ("failed", "void") and ":" in v else "failed: no verdict"
    doubt = ["reading %s: %s" % (x, reading_doubt(os.path.join(run_dir, nm[x]["out"]))) for x in "ab"
             if reading_doubt(os.path.join(run_dir, nm[x]["out"]))]
    if doubt:
        return "failed: " + "; ".join(doubt)
    if any(request_log_check(os.path.join(run_dir, nm[x]["out"] + ".log"), s[x]) != "ok" for x in "ab"):
        return "void: a request log does not match its request count"
    h = s["a"].get("block_hash")
    if not isinstance(h, str) or h != s["b"].get("block_hash"):      # 14.1: same number, different hash
        return "void: block changed (the two readings' block hashes differ)"
    if end is None:
        return "void: no end-of-run finality (no end line)"
    if not _final(a, end, gi, k, b["block"], h):
        return "void: block changed, or not confirmed after the group and at the end"
    if not all(_replay_equal(run_dir, nm[x]) for x in "ab"):
        return "void: a replay differed or is missing"
    return None


# ---------------------------------------------------------------- command line

def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    try:
        if len(argv) == 3 and argv[0] == "rows":
            print("wrote %d rows" % rows(argv[1], argv[2]))
            return 0
        if len(argv) == 7 and argv[0] == "aggregate" and argv[3] == "--recording" and argv[5] == "--out":
            doc = aggregate(argv[1], argv[2], argv[4])
            _write({argv[6] + ".json": json.dumps(doc, indent=1) + "\n", argv[6] + ".md": markdown(doc) + "\n"})
            print("wrote %s.json and %s.md: %d rows" % (argv[6], argv[6], doc["rows"]))
            return 0
        if len(argv) == 10 and argv[0] == "agree" and argv[4] == argv[6] == "--recording" and argv[8] == "--out":
            doc = agree(argv[1], argv[2], argv[3], argv[5], argv[7])
            _write({argv[9] + ".json": json.dumps(doc, indent=1) + "\n", argv[9] + ".md": markdown(doc) + "\n"})
            print("wrote %s.json and %s.md: %d rows, %d whose two readings differed" % (
                argv[9], argv[9], doc["rows"], doc["floor"]["two_readings_differed"]))
            return 0
        if len(argv) == 5 and argv[0] == "sum" and argv[3] == "--out":
            doc = sum_groups(argv[1], argv[2])
            _write({argv[4] + ".json": json.dumps(doc, indent=1) + "\n", argv[4] + ".md": sum_markdown(doc) + "\n"})
            print("wrote %s.json and %s.md: %d rows in %d groups, %d read, %d could not be checked" % (
                argv[4], argv[4], doc["rows"], len(doc["groups"]), sum(g["verdict"] == "read" for g in doc["groups"]),
                doc["floor"]["lines"][UNCHECKED]))
            return 0
        if len(argv) == 3 and argv[0] == "compare":
            first, n, total, stops, left, none, apart = compare(argv[1], argv[2])
            for run, why in stops:                     # first: a stopped run is a partial result
                print("run %s stopped early (%s)" % (run, why))
            if stops:
                print("left out, %s in a run: %d rows" % (NOT_READ, left))
            if n:
                print("differ: %d of %d rows; first: %s" % (n, total, ", ".join(first)))
            elif apart:
                print("differ: the summaries give different or no states for %d rows with no result" % apart)
            else:
                print("equal: %d rows compared (left out: %s)" % (total, ", ".join(RUN_FIELDS)))
            if none:                                   # right after: "equal" never covers these rows
                print("not compared, no result in either run: %d rows" % none)
            return 1 if n or apart or left else 0      # no "equal" for the whole while a row was not read
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    except Refused as exc:
        print("refused: %s" % exc, file=sys.stderr)
        return 2
    except Exception as exc:       # R2-STOP F11: anything else malformed is a refusal, never a traceback or exit 1
        print("refused: unreadable input (%s)" % type(exc).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    if sys.argv[1:2] == ["sum"] and not flags_ok():     # F20: the sum's own code makes the figure
        print("refused: run the sum as python3 -E -s -X pycache_prefix=DIR r2.py sum ...", file=sys.stderr)
        sys.exit(2)
    sys.exit(main())
