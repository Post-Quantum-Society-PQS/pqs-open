# SPDX-License-Identifier: Apache-2.0
"""Graph documents (CS 1, 2), canonical JSON, index annotations and evidence records (index design 5.1),
row-record helpers (5.7). Standard library and classify.keccak256 only. Reads the lists of spec/control through
load_spec; never edits them.

Which evidence item supports which edge follows CS rulings 9 to 15 as spec/control/check.py applies them.
`case_file=True` is for X-01 case files only: there a `test-` module id and a signature, slot or registry getter
that is in no list are accepted (rulings 9, 10, 14, 15), and a `pq-gate` node is taken as given (CS 8).
Every other graph is checked with it false.
"""
import contextlib
import hashlib
import json
import os
import re
import tempfile

from classify import keccak256

SPEC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "spec", "control")
_FILES = {"vocabulary": "vocabulary.json", "slots": "slots.json", "probes": "probes.json",
          "registry_links": "registry-links.json", "modules": "modules.json", "gates": "gates.json"}


def load_spec(spec_dir: str = SPEC_DIR) -> dict:
    out = {}
    for key, name in _FILES.items():
        with open(os.path.join(spec_dir, name), encoding="utf-8") as fh:
            out[key] = json.load(fh)
    return out


_DEFAULT_SPEC = None


def _default_spec():
    global _DEFAULT_SPEC
    if _DEFAULT_SPEC is None:
        _DEFAULT_SPEC = load_spec()
    return _DEFAULT_SPEC


def edge_id(frm: str, to: str, power: str) -> str:
    """CS 2.1: e- + first 12 hex of SHA-256 of from|to|power."""
    return "e-" + hashlib.sha256(("%s|%s|%s" % (frm, to, power)).encode()).hexdigest()[:12]


def _fail(path, why):
    raise ValueError("%s: %s" % (path, why))


_MAX_INT = 2 ** 53 - 1


def _str_ok(x):
    return not any("\ud800" <= c <= "\udfff" for c in x)


def _well_formed(x, path):
    """Ruling 21: no float, integers within +-(2^53 - 1), no lone surrogate in any string or key."""
    if isinstance(x, float):
        _fail(path, "floats are refused")
    if _int(x) and abs(x) > _MAX_INT:
        _fail(path, "integer outside +-(2^53 - 1)")
    if isinstance(x, str) and not _str_ok(x):
        _fail(path, "lone surrogate")
    for k, y in x.items() if isinstance(x, dict) else enumerate(x) if isinstance(x, list) else ():
        if isinstance(k, str) and not _str_ok(k):
            _fail(path, "lone surrogate in a key")
        _well_formed(y, "%s.%s" % (path, k))


# ---------------------------------------------------------------- field types (vocabulary.json)

_CAIP10 = re.compile(r"(eip155:(?:0|[1-9][0-9]*):0x[0-9a-f]{40}|(?!eip155:)[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}:[-.%a-zA-Z0-9]{1,128})")
_DEC = re.compile(r"(0|[1-9][0-9]*)(\.[0-9]+)?")
_URL = re.compile(r"https?://\S+|#[A-Za-z0-9._-]+")   # ruling 18


def _int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def _enum(v, name):
    x = v[name]
    return list(x) if isinstance(x, dict) else [i if isinstance(i, str) else i.get("id", i.get("code")) for i in x]


def _addr(x):
    return isinstance(x, str) and bool(_CAIP10.fullmatch(x))


def _type_ok(t, x, v):
    if t.startswith("enum:"):
        return isinstance(x, str) and x in _enum(v, t[5:])
    dicts = isinstance(x, list) and all(isinstance(i, dict) for i in x)
    return {
        "string": lambda: isinstance(x, str),
        "string-or-null": lambda: x is None or isinstance(x, str),
        "bool": lambda: isinstance(x, bool),
        "int-ge-0": lambda: _int(x) and x >= 0,
        "int-ge-1": lambda: _int(x) and x >= 1,
        "int-or-null": lambda: x is None or _int(x),
        "decimal-string-or-null": lambda: x is None or (isinstance(x, str) and bool(_DEC.fullmatch(x))),
        "address": lambda: _addr(x),
        "address-or-null": lambda: x is None or _addr(x),
        "node-id": lambda: _addr(x),
        "node-id-or-null": lambda: x is None or _addr(x),
        "node-id-list": lambda: isinstance(x, list) and all(_addr(i) for i in x),
        "object-or-null": lambda: x is None or isinstance(x, dict),
        "evidence-list": lambda: dicts, "reason-list": lambda: dicts, "gated-power-list": lambda: dicts,
        "role-list": lambda: dicts, "object-list": lambda: dicts,
        "string-list": lambda: isinstance(x, list) and all(isinstance(i, str) for i in x),
        "raw-address": lambda: isinstance(x, str) and bool(re.fullmatch(r"0x[0-9a-fA-F]{40}", x)),
        "reason-code-list": lambda: isinstance(x, list) and all(i in _enum(v, "reason_codes") for i in x),
        "flag-list": lambda: isinstance(x, list) and all(i in v["flags"] for i in x),
    }.get(t, lambda: False)()


def _table(obj, table, path, v):
    for name, spec in table.items():
        if name not in obj:
            if spec["required"]:
                _fail(path + "." + name, "missing")
        elif not _type_ok(spec["type"], obj[name], v):
            _fail(path + "." + name, "is not " + spec["type"])
    for name in obj:
        if name not in table:
            _fail(path + "." + name, "unknown field")


def _evidence(items, path, v, extra=None):
    for i, x in enumerate(items):
        p = "%s[%d]" % (path, i)
        if not isinstance(x, dict) or not isinstance(x.get("kind"), str) or x["kind"] not in v["evidence_kinds"]:
            _fail(p + ".kind", "unknown evidence kind")
        table = dict(v["evidence_kinds"][x["kind"]]["fields"], kind={"type": "enum:evidence_kinds", "required": True})
        table.update(extra or {})
        _table(x, table, p, v)


# ---------------------------------------------------------------- does an item fit its edge (rulings 10 to 15)

CONTRAST_FROM = ("0x000000000000000000000000000000000000dead", "0x00000000000000000000000000000000deadbeef")
_BASIS = {"simulated": {"simulated-call"}, "standard": {"slot", "code-hash", "registry-link"},
          "default": {"getter", "role-check"}, "auditor": {"auditor"}}
POSITIVE_KINDS = frozenset().union(*_BASIS.values())   # event-log alone establishes nothing (ruling 12)
_POSITIVE = POSITIVE_KINDS
_AT_IS_TO = ("slot", "getter", "role-check", "simulated-call", "registry-link")
_LISTED = ("simulated-call", "slot", "getter", "role-check")
_MODULE_CHECKS = {("role-check", "isModuleEnabled(address)"), ("getter", "getModules()"),
                  ("getter", "getModulesPaginated(address,uint256)")}   # ruling 11


def _entries(x, to_node, spec):
    """The probe entries that apply to a getter or role-check item on `to_node` (ruling 7): an entry with a flavour
    applies only to a timelock of that flavour and is then the only one; else the plain entries for the node's kind.
    With none of those, every entry for the item (the lists' power then still binds it)."""
    probes, kind = spec["probes"], x.get("kind")
    if kind == "getter":
        entries = [g for g in probes["getters"] if g["signature"] == x.get("signature")]
    elif kind == "role-check":
        entries = [r for r in probes["roles"] if x.get("role") in (r["signature"], r.get("role"))] or \
                  [m for m in probes["memberships"] if m["signature"] == x.get("signature")]
    else:
        return []
    to_kind = to_node.get("kind")
    flavoured = [g for g in entries if g.get("flavour") and to_kind == "timelock" and g["flavour"] == to_node.get("flavour")
                 and to_kind in g["node_kinds"]]
    return flavoured or [g for g in entries if not g.get("flavour") and to_kind in g["node_kinds"]] or entries


def _listed_powers(x, to_node, spec):
    """The powers the lists give for an item; None when its signature, role or slot is in no list."""
    probes, kind = spec["probes"], x.get("kind")
    if kind == "simulated-call":
        found = {f["power"] for f in probes["functions"]
                 if x.get("signature") in [f["signature"]] + [a["signature"] for a in f["alternates"]]}
        return found or None
    if kind == "slot":
        found = [s.get("power") for s in spec["slots"]["items"] + probes["slot_reads"]
                 if x.get("slot") in (s.get("name"), s.get("signature"), s.get("slot"))]
        return {p for p in found if p} if found else None    # a slot read names no controller: no power
    if kind not in ("getter", "role-check"):
        return None
    entries = _entries(x, to_node, spec)
    if not entries:
        return None
    return {g["default_power"] for g in entries if g.get("default_power")}


def _registry_agrees(x, e, spec):
    """Ruling 15: None when the getter is in no entry; else whether an entry (getter, edge power) has its registry_power."""
    entries = [r for r in spec["registry_links"]["items"] if r["getter"] == x.get("getter")]
    if not entries:
        return None
    return any(r["power"] == e.get("power") and r["registry_power"] == x.get("registry_power") for r in entries)


_GATE_ITEM = {"chain": re.compile(r"eip155:(0|[1-9][0-9]*)"), "logic": re.compile(r"0x[0-9a-f]{40}"),
              "code_hash": re.compile(r"0x[0-9a-f]{64}"), "logic_code_hash": re.compile(r"0x[0-9a-f]{64}")}
_EMPTY_CODE_HASH = "0x" + keccak256(b"").hex()


def gate_entry_ok(g):
    """CS 3 item 5: exactly {chain, logic, code_hash, logic_code_hash} in lower-case hex, `code_hash` the EIP-1167
    clone of `logic`, and `logic_code_hash` not the hash of empty code (empty logic is no code)."""
    return isinstance(g, dict) and sorted(g) == sorted(_GATE_ITEM) and \
        all(isinstance(g[k], str) and r.fullmatch(g[k]) for k, r in _GATE_ITEM.items()) and \
        g["logic_code_hash"] != _EMPTY_CODE_HASH and \
        g["code_hash"] == "0x" + keccak256(bytes.fromhex("363d3d373d3d3d363d73" + g["logic"][2:] +
                                                         "5af43d82803e903d91602b57fd5bf3")).hex()


def _gate_entries(spec, nid):
    """The well-formed gate-list entries for the chain of node id `nid`."""
    chain = nid.rsplit(":", 1)[0] if isinstance(nid, str) else None
    return [g for g in spec["gates"]["items"] if gate_entry_ok(g) and g["chain"] == chain]


def _code_hash_fits(x, nodes, spec, case_file):
    """Ruling 14. A gate entry counts only when well-formed (gate_entry_ok) and for the chain of `at`; matching is on
    code_hash."""
    cid, at = x.get("catalogue_id"), nodes.get(x.get("at"), {})
    if cid in [g["code_hash"] for g in _gate_entries(spec, x.get("at"))]:
        return at.get("kind") == "pq-gate"
    known = cid in [m["module_type"] for m in spec["modules"]["items"]] or \
        (case_file and isinstance(cid, str) and cid.startswith("test-"))
    return known and at.get("kind") == "module" and at.get("module_type") == cid and \
        nodes.get(x.get("enabled_on"), {}).get("kind") == "multisig"


def _names(value, frm):
    """CS 1.3: a getter's or slot's `value` is the controller's address: `frm` itself, or its 20-byte hex in any case,
    with or without 0x. Missing, not an address, or another address: False, case file or not."""
    if not isinstance(value, str) or not isinstance(frm, str):
        return False
    if ":" in value:
        return value.lower() == frm.lower()
    m = re.fullmatch(r"eip155:\d+:0x([0-9a-f]{40})", frm.lower())
    v = value.lower()[2:] if value.lower().startswith("0x") else value.lower()
    return bool(m) and v == m.group(1)


def fits(x, e, nodes, spec, case_file):
    """Whether evidence item x fits edge e (rulings 10, 14, 15, 19; a getter or slot `value` names `from`, CS 1.3)."""
    kind = x.get("kind")
    to_node = nodes.get(e.get("to"), {})
    if any(g["probe"] == "field" for g in _entries(x, to_node, spec)):
        return False                                        # ruling 19: a field probe never supports an edge
    powers = _listed_powers(x, to_node, spec)
    if kind == "registry-link":
        agrees = _registry_agrees(x, e, spec)
        ok = (case_file if agrees is None else agrees) and x.get("registry") == e.get("from")
    elif kind == "code-hash":
        ok = _code_hash_fits(x, nodes, spec, case_file)
    else:
        ok = True
    return bool(ok and (kind not in _AT_IS_TO or x.get("at") == e.get("to"))
                and (kind != "simulated-call" or x.get("from") == e.get("from"))
                and (kind not in ("getter", "slot") or _names(x.get("value"), e.get("from")))
                and (kind not in _LISTED or (e.get("power") in powers if powers is not None else case_file)))


_fits = fits


def _items(e):
    return [x for x in e.get("evidence", []) if isinstance(x, dict)] if isinstance(e.get("evidence"), list) else []


def _status(e, nodes, spec, case_file):
    ok = any(x.get("kind") in POSITIVE_KINDS and fits(x, e, nodes, spec, case_file) for x in _items(e))
    return "established" if ok else "asserted"


def edge_status(edge: dict, spec: dict, graph: dict | None = None, *, case_file: bool = False) -> str:
    """CS 1.3 structural part: `established` when some item can be positive and fits the edge (rulings 10-15).
    Chain truth is not checked. Pass the graph: a getter's power depends on the `to` node's kind and a code-hash
    item on the module and wallet nodes."""
    nodes = {n.get("id"): n for n in (graph or {}).get("nodes", [])}
    return _status(edge, nodes, spec, case_file)


# ---------------------------------------------------------------- graphs

def validate(graph: dict, spec: dict | None = None, *, case_file: bool = False, scanner: bool = False) -> None:
    """`scanner=True` is for the scanner's own read graph (discover.discover_rows): there a multisig or quorum may
    say its member list is complete only on code identity (rule_basis "source", node-reads.json A6/A8). Case files,
    reconcile's cite coverage and overrides set completeness on other evidence and are not held to it."""
    spec = spec or _default_spec()
    if not isinstance(graph, dict) or sorted(graph) != ["control_spec", "edges", "nodes"]:
        _fail("graph", "keys must be exactly control_spec, nodes, edges")
    if graph["control_spec"] != "control-1":
        _fail("control_spec", "must be control-1")
    for k in ("nodes", "edges"):
        if not isinstance(graph[k], list) or not all(isinstance(x, dict) for x in graph[k]):
            _fail(k, "must be a list of objects")
    _well_formed(graph, "graph")
    nodes = {}
    for i, n in enumerate(graph["nodes"]):
        if not isinstance(n.get("id"), str):
            _fail("nodes[%d].id" % i, "not a string")
        if n["id"] in nodes:
            _fail("nodes[%d].id" % i, "appears twice")
        nodes[n.get("id")] = n
    for i, n in enumerate(graph["nodes"]):
        _node(n, "nodes[%d]" % i, nodes, spec, case_file)
        if scanner and n.get("kind") in ("multisig", "quorum") and n.get("members_complete") is True \
                and n.get("rule_basis") != "source":     # X-02/X-03 fix round, point 5
            _fail("nodes[%d].members_complete" % i, "true only with rule_basis source (code identity)")
    triples = set()
    for i, e in enumerate(graph["edges"]):
        _edge(e, "edges[%d]" % i, nodes, spec, case_file, triples)


def _node(n, p, nodes, spec, case_file):
    v = spec["vocabulary"]
    kind = n.get("kind")
    if not isinstance(kind, str) or kind not in v["node_kinds"]:
        _fail(p + ".kind", "unknown kind")
    own = v["node_kinds"][kind]["fields"]
    if n.get("status") == "not-resolved":     # CS 4.3 first row: a not-resolved node may lack its kind's fields
        own = {f: dict(s, required=False) for f, s in own.items()}
    _table(n, dict(v["common_node_fields"], **own), p, v)
    node_codes = {r["code"] for r in v["reason_codes"] if r["on_node"]}
    for j, r in enumerate(n["reasons"]):
        rp = "%s.reasons[%d]" % (p, j)
        if not isinstance(r.get("code"), str) or r["code"] not in node_codes:
            _fail(rp + ".code", "not one of the seven node reasons (CS 1.4)")
        if set(r) - {"code", "at", "source"}:
            _fail(rp, "unknown field")
        if "at" in r and not _addr(r["at"]):
            _fail(rp + ".at", "not a node id or address")
        if "source" in r and not (isinstance(r["source"], str) and _URL.fullmatch(r["source"])):
            _fail(rp + ".source", "not a URL")
        if r["code"] == "disputed" and "source" not in r:
            _fail(rp + ".source", "disputed carries a source (CS 1.1)")
    if (n["status"] == "resolved") == bool(n["reasons"]):
        _fail(p + ".reasons", "empty exactly when resolved")
    gated = {r["code"] for r in v["reason_codes"] if r["from_gated_powers"]}
    for j, g in enumerate(n.get("gated_powers", [])):
        if sorted(g) != ["code", "power"] or not all(isinstance(g[k], str) for k in g) \
                or g["power"] not in _enum(v, "powers") or g["code"] not in gated:
            _fail("%s.gated_powers[%d]" % (p, j), "bad entry")
    for j, r in enumerate(n.get("roles", [])):
        rp = "%s.roles[%d]" % (p, j)
        if sorted(r) != ["evidence", "power", "power_basis", "role"] or r["power"] not in _enum(v, "powers") \
                or r["power_basis"] not in v["role_bases"] or not isinstance(r["evidence"], list):
            _fail(rp, "bad entry")
        _evidence(r["evidence"], rp + ".evidence", v)
        _contrast(r["evidence"], rp + ".evidence")
    if isinstance(n.get("rule_evidence"), list):
        _evidence(n["rule_evidence"], p + ".rule_evidence", v)
        _contrast(n["rule_evidence"], p + ".rule_evidence")
    for k in ("members", "proposers", "executors", "admins", "cancellers"):
        if isinstance(n.get(k), list) and len(set(n[k])) != len(n[k]):
            _fail(p + "." + k, "an id appears twice (ruling 29)")
    if kind in ("multisig", "quorum") and n.get("members_complete") is True and isinstance(n.get("members"), list) \
            and _int(n.get("threshold")) and n["threshold"] > len(n["members"]):
        _fail(p + ".threshold", "above the number of members of a complete list (ruling 29)")
    for k in ("members", "proposers", "executors", "admins", "cancellers", "guard", "classical"):
        refs = n.get(k) if isinstance(n.get(k), list) else [n[k]] if isinstance(n.get(k), str) else []
        if any(r not in nodes for r in refs):
            _fail(p + "." + k, "names a node not in the graph")
    if kind in ("account", "program") and n.get("gated_powers"):
        _fail(p + ".gated_powers", "an %s carries none" % kind)
    if kind == "account" and n.get("delegate") is not None and not (n["status"] == "not-resolved" and any(
            r["code"] == "unknown-interface" and r.get("at") == n["delegate"] for r in n["reasons"])):
        _fail(p + ".reasons", "a delegating account is not-resolved with unknown-interface at the delegate (CS 1.1)")
    if kind == "multisig" and "guard" in n and "guard_status" in n and \
            (n["guard"] is None) != (n["guard_status"] == "none"):
        _fail(p + ".guard", "null exactly when guard_status is none (CS 1.1)")
    if kind == "quorum" and n.get("rule") == "all-of" and "threshold" in n and "members" in n and \
            n["threshold"] != len(n["members"]):
        _fail(p + ".threshold", "an all-of quorum's threshold equals its members")
    if kind in ("multisig", "quorum") and n.get("rule_basis") == "read" and n.get("rule_evidence"):
        _fail(p + ".rule_evidence", "absent or empty when rule_basis is read (CS 1.1)")
    if kind in ("multisig", "quorum") and n.get("rule_basis") == "source" and not any(
            x.get("kind") == "source-code" and x.get("bytecode_match") is True for x in n.get("rule_evidence", [])):
        _fail(p + ".rule_evidence", "rule_basis source needs a source-code item with bytecode_match true")
    if kind == "module" and "module_type" in n:
        mt = n["module_type"]
        if not isinstance(mt, str) or not (mt == "unknown" or mt in [m["module_type"] for m in spec["modules"]["items"]]
                or (case_file and mt.startswith("test-"))):
            _fail(p + ".module_type", "not in the module catalogue")
        if mt == "unknown" and not (n["status"] == "not-resolved"
                                    and any(r["code"] == "module-not-analysed" for r in n["reasons"])):
            _fail(p + ".reasons", "an unknown module is not-resolved with module-not-analysed")
    if kind == "pq-gate" and not case_file and \
            n.get("logic") not in [g["chain"] + ":" + g["logic"] for g in _gate_entries(spec, n["id"])]:
        # CS 3 item 5, 4.3: a gate only by the gate list. The graph holds no code-hash read of the node or its logic
        # (those are in the evidence records), so this checks the list entry for the node's chain and `logic`.
        _fail(p, "a pq-gate outside case files needs a well-formed gate list entry for its chain and logic")
    if kind == "pq-gate" and _int(n.get("threshold")) and _int(n.get("signers")) and n["threshold"] > n["signers"]:
        _fail(p + ".threshold", "above signers")
    if kind == "timelock" and n.get("flavour") == "compound" and not (
            len(n.get("admins", [])) == 1 and n.get("proposers") == [] and n.get("executors") == []
            and n.get("open_execution") is False and n.get("roles_complete") is True):
        _fail(p, "a compound timelock has one admin, no proposers or executors, open_execution false and "
                 "roles_complete true (CS 4.3)")


def _contrast(items, path):
    for i, x in enumerate(items):
        if x.get("kind") == "simulated-call" and x.get("contrast_from") not in CONTRAST_FROM:
            _fail("%s[%d].contrast_from" % (path, i), "not a CS 2.2 contrast sender (lower-case)")


def _edge(e, p, nodes, spec, case_file, triples):
    v = spec["vocabulary"]
    _table(e, v["edge_fields"], p, v)
    _evidence(e["evidence"], p + ".evidence", v)
    _contrast(e["evidence"], p + ".evidence")
    t = (e["from"], e["to"], e["power"])
    if t in triples:
        _fail(p, "a second edge with the same (from, to, power)")
    triples.add(t)
    if e["id"] != edge_id(*t):
        _fail(p + ".id", "not the CS 2.1 id of (from, to, power)")
    for k in ("from", "to"):
        if e[k] not in nodes:
            _fail(p + "." + k, "not a node of the graph")
    if nodes[e["to"]]["kind"] == "account":
        _fail(p + ".to", "an account is never the to of an edge (CS 1.1)")
    if e["power"] == "other-limited" and not e["via"]:
        _fail(p + ".via", "empty for other-limited")
    to_kind = nodes[e["to"]]["kind"]
    for i, x in enumerate(e["evidence"]):
        powers = _listed_powers(x, nodes[e["to"]], spec)
        if x["kind"] in _LISTED and powers is not None and e["power"] not in powers:
            _fail("%s.evidence[%d]" % (p, i), "the lists give it %s (ruling 10)" % (",".join(sorted(powers)) or "no power"))
        if x["kind"] == "registry-link" and _registry_agrees(x, e, spec) is False:
            _fail("%s.evidence[%d]" % (p, i), "disagrees with registry-links.json (ruling 15)")
    c, b = e["condition"], e["bound"]
    if c is not None and not (sorted(c) == ["kind", "seconds"] and c["kind"] in v["condition_kinds"]
                              and (c["seconds"] is None or _int(c["seconds"]))):
        _fail(p + ".condition", "bad shape")
    if b is not None and not (sorted(b) == ["kind", "unit", "value"] and b["kind"] in v["bound_kinds"]
                              and (b["value"] is None or (isinstance(b["value"], str) and _DEC.fullmatch(b["value"])))
                              and (b["unit"] is None or isinstance(b["unit"], str))):
        _fail(p + ".bound", "bad shape")
    if e["status"] != _status(e, nodes, spec, case_file):
        _fail(p + ".status", "differs from the status its evidence gives (CS 1.3)")
    # ruling 28: the basis check holds for every edge; an edge with no fitting positive item stores default
    module_edge = e["power"] == "acts-as" and to_kind == "multisig" and nodes[e["from"]]["kind"] == "module"
    given = set()
    for x in e["evidence"]:
        if fits(x, e, nodes, spec, case_file):
            given |= {b for b, kinds in _BASIS.items() if x["kind"] in kinds}
            if module_edge and (x["kind"], x.get("signature")) in _MODULE_CHECKS:
                given.add("standard")                   # ruling 11
    strongest = next(b for b in ("simulated", "standard", "auditor", "default") if b in given or b == "default")
    if e["power_basis"] != strongest:
        _fail(p + ".power_basis", "the fitting items give %s (CS 2.3, ruling 20)" % strongest)


# ---------------------------------------------------------------- canonical JSON

def dumps(graph: dict) -> str:
    _well_formed(graph, "graph")
    g = dict(graph, nodes=sorted(graph["nodes"], key=lambda n: n["id"]),
             edges=sorted(graph["edges"], key=lambda e: e["id"]))
    return json.dumps(g, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _pairs(pairs):
    out = {}
    for k, val in pairs:
        if k in out:
            _fail(k, "duplicate key")
        out[k] = val
    return out


def _no_number(text):
    _fail("graph", "not an integer: %s" % text)


def loads(text: str, spec: dict | None = None, *, case_file: bool = False) -> dict:
    g = json.loads(text, object_pairs_hook=_pairs, parse_float=_no_number, parse_constant=_no_number)
    validate(g, spec, case_file=case_file)
    return g


# ---------------------------------------------------------------- index annotations and evidence records (5.1)

CLASS_EVIDENCE_KINDS = ("nonce", "delegation", "safe-signature", "bitgo-signature", "published-signature")
_AS_READ = ("modules", "module_guard", "fallback_handler", "version", "code_hash", "selectors",
            "singleton")   # a Safe singleton matched to the published deployments (patterns/safe.py)


def _ids(x):
    return isinstance(x, list) and all(isinstance(i, str) for i in x)


def validate_annotations(doc: dict, graph: dict) -> None:
    classes = _default_spec()["vocabulary"]["account_classes"]
    nodes = {n.get("id"): n for n in graph["nodes"]}
    if not isinstance(doc, dict):
        _fail("annotations", "must be an object keyed by node id")
    for nid, a in doc.items():
        p = "annotations[%s]" % nid
        if nid not in nodes or not isinstance(a, dict):
            _fail(p, "not an object for a node of the graph")
        for k, x in a.items():
            q = p + "." + k
            if k == "nonce":
                ok = isinstance(x, dict) and all(isinstance(c, str) and _int(n) and n >= 0 for c, n in x.items())
            elif k == "class":
                ok = x in classes and nodes[nid].get("class", x) == x
            elif k == "class_evidence":
                ok = isinstance(x, list) and all(isinstance(i, dict) and i.get("kind") in CLASS_EVIDENCE_KINDS
                                                 and _ids(i.get("evidence_ids")) and i["evidence_ids"] for i in x)
            elif k == "chains_read":
                ok = isinstance(x, list) and all(isinstance(i, dict) and isinstance(i.get("chain"), str) and
                                                 (_int(i.get("block")) or isinstance(i.get("read_utc"), str)) for i in x)
            elif k == "executed":
                ok = x is None or (_int(x) and x >= 0)
            elif k == "field_evidence":
                ok = isinstance(x, dict) and all(f in nodes[nid] and _ids(ids) for f, ids in x.items())
            elif k == "keyless":      # R2-FLOOR F3: [{read, address}], a holder read that can never sign
                ok = isinstance(x, list) and bool(x) and all(
                    isinstance(i, dict) and sorted(i) == ["address", "read"] and isinstance(i["read"], str)
                    and isinstance(i["address"], str) and re.fullmatch(r"0x[0-9a-f]{40}", i["address"]) for i in x)
            elif k in ("pending_owner", "pending_admin", "clone_of"):   # ruling 5 for the pattern packs
                ok = _addr(x)                                    # an id; no node needed (a pending owner gets none)
            else:
                ok = k in _AS_READ
            if not ok:
                _fail(q, "does not fit index design 5.1")


# ---------------------------------------------------------------- row records (5.7)

STATES = ("scanned", "in-review", "rerun-done", "reconciled", "in-adjudication", "passed", "reply-sent",
          "publishable", "published", "changed-since-snapshot", "corrected", "held", "withdrawn")
STATE_TRANSITIONS = {
    (None, "scanned"): "scan.py",
    ("scanned", "in-review"): "pack",
    ("in-review", "rerun-done"): "rerun",
    ("rerun-done", "reconciled"): "reconcile",
    ("rerun-done", "in-adjudication"): "reconcile",
    ("in-adjudication", "reconciled"): "adjudicate --close",
    ("reconciled", "passed"): "sign",
    ("passed", "reply-sent"): "mark reply-sent",
    ("reply-sent", "publishable"): "mark window-closed",
    ("publishable", "published"): "release",
    ("published", "changed-since-snapshot"): "mark changed",
    ("published", "corrected"): "release",
}
# "any": every state a version can be in (not None: a row is held or withdrawn once it has a record).
STATE_TRANSITIONS.update({(s, t): "mark " + t for s in STATES for t in ("held", "withdrawn") if s != t})


def set_state(record: dict, version: str, new_state: str, command: str) -> None:
    found = [x for x in record.setdefault("versions", []) if x.get("version") == version]
    current = found[-1].get("state") if found else None
    if STATE_TRANSITIONS.get((current, new_state)) != command:
        _fail("state", "%s cannot move %r to %r (5.7)" % (command, current, new_state))
    if found:
        found[-1]["state"] = new_state
    else:
        record["versions"].append({"version": version, "state": new_state})


class LockedError(Exception):
    pass


@contextlib.contextmanager
def record_lock(records_dir: str, row_id: str):
    if not isinstance(row_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", row_id):
        _fail("row_id", "not a plain slug: %r" % (row_id,))
    path = os.path.join(records_dir, row_id + ".lock")
    try:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
    except FileExistsError:
        raise LockedError(path) from None
    try:
        yield path
    finally:
        os.remove(path)


def write_atomic(path: str, text: str) -> None:
    # ponytail: the directory itself is not fsynced; add it if records must survive a power cut, not just a crash.
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix="." + os.path.basename(path) + ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.remove(tmp)
        raise
