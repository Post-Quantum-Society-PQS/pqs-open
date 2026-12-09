# SPDX-License-Identifier: Apache-2.0
"""Shape checker for the control-1 lists and cases. Never computes a route result.

Usage: python3 check.py lists | cases | strip OUT_DIR | compare WORKED_DIR
"""
import hashlib, json, os, re, sys

CONTROL = "control-1"

# ---------------------------------------------------------------- Keccak-256
# Written from the Keccak team's pseudo-code (Keccak specifications summary, keccak.team), with Ethereum's padding byte 0x01.
# Keccak-f[1600] sponge, rate 136, padding byte 0x01 (not hashlib.sha3_256, which pads with 0x06).

_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
       0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
       0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
       0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _M if n else x


def _f(a):  # a[x][y]
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    msg = bytearray(data) + b"\x01"
    msg += b"\x00" * (-len(msg) % rate)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            a[x][y] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        a = _f(a)
    out = b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return out


def selector(signature: str) -> str:
    return "0x" + keccak256(signature.encode())[:4].hex()


def edge_id(frm: str, to: str, power: str) -> str:
    """CS 2.1: e- + first 12 hex of SHA-256 of from|to|power."""
    return "e-" + hashlib.sha256(("%s|%s|%s" % (frm, to, power)).encode()).hexdigest()[:12]


# ---------------------------------------------------------------- loading

def _load(spec_dir, name):
    with open(os.path.join(spec_dir, name), encoding="utf-8") as fh:
        return json.load(fh)


def load_vocabulary(spec_dir: str) -> dict:
    """vocabulary.json, plus `module_types`: the module catalogue's ids (modules.json), for check_graph (CS 1.1, 3.4)."""
    vocab = _load(spec_dir, "vocabulary.json")
    if os.path.exists(os.path.join(spec_dir, "modules.json")):
        vocab["module_types"] = sorted({it["module_type"] for it in _load(spec_dir, "modules.json")["items"]})
    # The lists an evidence item is checked against (ruling 10), carried so check_graph keeps its signature.
    vocab["lists"] = {n: _load(spec_dir, n + ".json") for n in ("probes", "slots", "registry-links", "gates")
                      if os.path.exists(os.path.join(spec_dir, n + ".json"))}
    return vocab


def enum_values(vocabulary, name):
    """An enum is a vocabulary key holding a list of ids: strings, objects with `id` or `code`, or a dict's keys."""
    v = vocabulary[name]
    if isinstance(v, dict):
        return list(v)
    return [x if isinstance(x, str) else x.get("id", x.get("code")) for x in v]


# ---------------------------------------------------------------- lists

PROBE_GROUPS = ("getters", "roles", "memberships", "slot_reads", "functions")
SOURCES = ("statement-A", "index-5.4", "index-5.5", "gate-and-vault-5.1")
GATE_NUMERIC = ("threshold", "signers", "hatch_delay_seconds")      # pq-gate reads that name no controller
SLOT_READ_FIELDS = ("proxy", "guard", "module_guard_status", "annotations")
FIELDS = ("members", "proposers", "executors", "cancellers", "classical", "admins") + GATE_NUMERIC
NEVER_POSITIVE = {"source-code", "documentation"}   # CS 1.3: never positive for an edge
# Rules of vocabulary.json that say how the route rules read a graph, not when it is invalid: never refused here.
READING_RULES = ("condition-from-catalogue-or-auditor",)
# CS 2.3 "an enabled module of unknown type on a multisig (acts-as)" is standard too: CS 1.3 counts the listed
# membership isModuleEnabled(address) under role-check. Only that item, and only on such an edge.
MODULE_CHECK = "isModuleEnabled(address)"
MODULES_GETTERS = ("getModules()", "getModulesPaginated(address,uint256)")     # ruling 11, as probes.json gives them
FIT_KINDS = ("slot", "getter", "role-check", "simulated-call", "registry-link")  # items whose `at` is the edge's `to`


_GATE_ITEM = {"chain": re.compile(r"eip155:(0|[1-9][0-9]*)"), "logic": re.compile(r"0x[0-9a-f]{40}"),
              "code_hash": re.compile(r"0x[0-9a-f]{64}"), "logic_code_hash": re.compile(r"0x[0-9a-f]{64}")}


def _gate_item_ok(g):
    """CS 3 item 5: {chain, logic, code_hash, logic_code_hash}, lower-case hex; code_hash the clone of logic;
    logic_code_hash not the hash of empty code (empty logic is no code)."""
    return isinstance(g, dict) and sorted(g) == sorted(_GATE_ITEM) and \
        all(isinstance(g[k], str) and r.fullmatch(g[k]) for k, r in _GATE_ITEM.items()) and \
        g["logic_code_hash"] != "0x" + keccak256(b"").hex() and \
        g["code_hash"] == "0x" + keccak256(bytes.fromhex("363d3d373d3d3d363d73" + g["logic"][2:] +
                                                         "5af43d82803e903d91602b57fd5bf3")).hex()


def _gate_entries(v, nid):
    """The well-formed gate-list entries for the chain of node id `nid`."""
    chain = nid.rsplit(":", 1)[0] if isinstance(nid, str) else None
    return [g for g in v.get("lists", {}).get("gates", {}).get("items", []) if _gate_item_ok(g) and g["chain"] == chain]


def _code_hash_fits(x, nodes, v, test_ids):
    """Ruling 14. A module entry: catalogue_id a module_type of modules.json (or test- in a case file), at a module
    node of that type, enabled_on a multisig node. A gate entry (only a well-formed one, logic_code_hash included,
    for the chain of `at`): catalogue_id its code_hash, at a pq-gate."""
    cid, at = x.get("catalogue_id"), nodes.get(x.get("at"), {})
    if cid in [g["code_hash"] for g in _gate_entries(v, x.get("at"))]:
        return at.get("kind") == "pq-gate"
    module_id = cid in v.get("module_types", []) or (test_ids and isinstance(cid, str) and cid.startswith("test-"))
    return module_id and at.get("kind") == "module" and at.get("module_type") == cid and \
        nodes.get(x.get("enabled_on"), {}).get("kind") == "multisig"


def _registry_link_agrees(x, e, v, test_ids):
    """Ruling 15: None when the getter is in no entry; else whether an entry (getter, edge power) has its registry_power."""
    entries = [r for r in v.get("lists", {}).get("registry-links", {}).get("items", []) if r["getter"] == x.get("getter")]
    if not entries:
        return None
    return any(r["power"] == e.get("power") and r["registry_power"] == x.get("registry_power") for r in entries)
# CS 2.2: the contrast sender is one of its two addresses, held lower-case like every address; the second only
# when the first controls `at`.
CONTRAST_FROM = ("0x000000000000000000000000000000000000dead", "0x00000000000000000000000000000000deadbeef")
PLACEHOLDERS = ("$dead", "$zero", "$implementation", "$proxy", "$role", "$self")


def _slot_of(name):
    h = int.from_bytes(keccak256(name.encode()), "big")
    if name.startswith("eip1967."):
        h -= 1
    return "0x%064x" % h


def _source_ok(s):
    return s in SOURCES or (isinstance(s, str) and s.startswith("https://"))


def check_lists(spec_dir: str) -> list:
    problems = []
    vocab = load_vocabulary(spec_dir)
    powers = enum_values(vocab, "powers")
    kinds = list(vocab["node_kinds"])
    docs = {}
    for name in ("vocabulary", "slots", "probes", "registry-links", "modules", "gates"):
        fn = name + ".json"
        doc = _load(spec_dir, fn)
        docs[name] = doc
        if list(doc)[:1] != ["control"] or doc["control"] != CONTROL:
            problems.append("%s: first key must be control = %s" % (fn, CONTROL))
        if name not in ("vocabulary", "probes") and doc.get("count") != len(doc.get("items", [])):
            problems.append("%s: count %s but %d items" % (fn, doc.get("count"), len(doc.get("items", []))))

    for it in docs["slots"]["items"]:
        if it["slot"] != _slot_of(it["name"]):
            problems.append("slots.json %s: slot does not match its name" % it["name"])
        if it["power"] not in powers:
            problems.append("slots.json %s: power %r is not a power id (a slot with no power is a probes.json slot read)"
                            % (it["name"], it["power"]))
    if len({it["name"] for it in docs["slots"]["items"]}) != len(docs["slots"]["items"]):
        problems.append("slots.json: a name appears twice")

    probes = docs["probes"]
    total = sum(len(probes.get(g, [])) for g in PROBE_GROUPS)
    if probes.get("count") != total:
        problems.append("probes.json: count %s but %d items" % (probes.get("count"), total))
    for g in PROBE_GROUPS:
        seen = []
        for it in probes[g]:
            sig = it["signature"]
            where = "probes.json %s %s" % (g, sig)
            if not _source_ok(it.get("source")):
                problems.append("%s: source %r" % (where, it.get("source")))
            if g == "functions":
                if it.get("selector") != selector(sig):
                    problems.append("%s: selector does not match its signature" % where)
                if it["power"] not in powers:
                    problems.append("%s: unknown power %r" % (where, it["power"]))
                for alt in it["alternates"]:
                    if alt.get("selector") != selector(alt["signature"]):
                        problems.append("%s: alternate %s selector does not match" % (where, alt["signature"]))
                for a in (it["args"] or []) + [x for alt in it["alternates"] for x in (alt["args"] or [])]:
                    if a.startswith("$") and a not in PLACEHOLDERS:
                        problems.append("%s: unknown placeholder %s" % (where, a))
                if sig in seen:
                    problems.append("%s: signature appears twice" % where)
                seen.append(sig)
                continue
            if g == "roles":
                want = "0x" + "00" * 32 if sig == "DEFAULT_ADMIN_ROLE" else "0x" + keccak256(sig.encode()).hex()
                if it.get("selector") is not None or it.get("role") != want:
                    problems.append("%s: role id does not match its name" % where)
            elif g == "slot_reads":
                if it.get("selector") is not None or it.get("slot") != _slot_of(sig):
                    problems.append("%s: slot does not match its name" % where)
            elif it.get("selector") != selector(sig):
                problems.append("%s: selector does not match its signature" % where)
            if "returns" in it and it["returns"] not in vocab["probe_returns"]:
                problems.append("%s: returns %r" % (where, it["returns"]))
            if g == "getters" and ("args" in it) != (not sig.endswith("()")):
                problems.append("%s: a getter has args exactly when it takes arguments" % where)
            if it.get("args") is not None and (not isinstance(it["args"], list) or
                                               len(it["args"]) != sig.count(",") + 1):
                problems.append("%s: args do not fit the signature" % where)
            fields = it.get("field")
            fields = [] if fields is None else [fields] if isinstance(fields, str) else fields
            allowed = SLOT_READ_FIELDS if g == "slot_reads" else FIELDS
            if it["probe"] not in ("field", "edge"):
                problems.append("%s: probe must be field or edge" % where)
            elif any(f not in allowed for f in fields) or (it["probe"] == "field") != bool(fields) and \
                    not (it["probe"] == "edge" and fields == ["admins"]):
                problems.append("%s: field %r does not fit probe %r" % (where, it.get("field"), it["probe"]))
            dp = it["default_power"]
            if g == "slot_reads":
                ok = dp is None
            else:
                ok = dp in powers or (dp is None and len(fields) == 1 and fields[0] in GATE_NUMERIC)
            if not ok:
                problems.append("%s: unknown default_power %r" % (where, dp))
            if not it.get("node_kinds") or any(k not in kinds for k in it["node_kinds"]):
                problems.append("%s: node_kinds %r" % (where, it.get("node_kinds")))
            for other_kinds, other_flavour in [(k, f) for s, k, f in seen if s == sig]:
                if set(other_kinds) & set(it["node_kinds"]) and other_flavour == it.get("flavour"):
                    problems.append("%s: signature appears twice for one node kind" % where)
            seen.append((sig, it["node_kinds"], it.get("flavour")))

    for it in docs["registry-links"]["items"]:
        where = "registry-links.json %s" % it["getter"]
        if it["selector"] != selector(it["getter"]):
            problems.append("%s: selector does not match" % where)
        for k in ("power", "registry_power"):
            if it[k] not in powers:
                problems.append("%s: unknown %s %r" % (where, k, it[k]))
        if not _source_ok(it["source"]):
            problems.append("%s: source %r" % (where, it["source"]))

    hashes = {}
    for it in docs["modules"]["items"]:
        where = "modules.json %s" % it["code_hash"]
        if str(it["module_type"]).startswith("test-"):
            problems.append("%s: module_type %s: test- ids are for case files only" % (where, it["module_type"]))
        if it["code_hash"] in hashes and hashes[it["code_hash"]] != it["module_type"]:
            problems.append("%s: two module types for one code hash" % where)
        hashes[it["code_hash"]] = it["module_type"]
        for e in it["edges"]:
            if e["power"] not in powers:
                problems.append("%s: unknown power %r" % (where, e["power"]))
    if docs["gates"]["items"]:
        problems.append("gates.json: must be empty until the project adds a reviewed gate")
    seen = set()
    for i, g in enumerate(docs["gates"]["items"]):
        if not _gate_item_ok(g):
            problems.append("gates.json item %d: not {chain, logic, code_hash, logic_code_hash} in lower-case hex "
                            "with code_hash the EIP-1167 clone of logic and non-empty logic code" % i)
        elif (g["chain"], g["logic"]) in seen:
            problems.append("gates.json item %d: a second entry for chain %s and logic %s (one appears twice)"
                            % (i, g["chain"], g["logic"]))
        else:
            seen.add((g["chain"], g["logic"]))
    return problems + _check_node_reads(_load(spec_dir, "node-reads.json"), kinds)


NODE_READS_KEYS = ["control", "proposal", "count", "conventions", "absent_probe", "trigger_reads", "kind_procedure",
                   "code_lists", "flavours"]


def node_reads_count(nr):
    """The `count` block of node-reads.json as its content gives it (README counts)."""
    fl = nr["flavours"]
    fields = [f for x in fl for f in x["fields"].values()]
    calls = {r["signature"] for x in fl for r in x["reads"] if r.get("op") == "call"}
    return {"kinds": len({x["kind"] for x in fl}), "flavours": len(fl),
            "recognisers": sum(1 for x in fl if x["recogniser"]["reads"]) + 1,      # plus the absent probe
            "field_reads": sum(1 for f in fields if f.get("read")),
            "fields_without_read": sum(1 for f in fields if not f.get("read")),
            "distinct_call_signatures": len(calls | {t["signature"] for t in nr["trigger_reads"]}),
            "trigger_reads": len(nr["trigger_reads"]), "code_lists": len(nr["code_lists"])}


def _check_node_reads(nr, kinds):
    """Ruling 33: shape, the count block, call selectors, and C3 (array_form only with a non-empty url)."""
    if not isinstance(nr, dict) or list(nr) != NODE_READS_KEYS or nr["control"] != CONTROL:
        return ["node-reads.json: keys must be exactly %s, control = %s" % (", ".join(NODE_READS_KEYS), CONTROL)]
    out = []
    got = node_reads_count(nr)
    for k in sorted(set(got) | set(nr["count"])):
        if type(nr["count"].get(k)) is not int or nr["count"].get(k) != got.get(k):     # never a float or bool
            out.append("node-reads.json: count %s is %s but the content gives %s" % (k, nr["count"].get(k), got.get(k)))
    for x in nr["flavours"]:
        if x["kind"] not in kinds:
            out.append("node-reads.json %s/%s: kind is not a node kind" % (x["kind"], x["flavour"]))
    calls = [r for x in nr["flavours"] for r in x["reads"] if r.get("op") == "call"] + nr["trigger_reads"]
    for r in calls:
        if r.get("selector") != selector(r["signature"]):
            out.append("node-reads.json %s: selector does not match its signature" % r["signature"])
    for name, cl in nr["code_lists"].items():
        if not isinstance(cl, dict) or not isinstance(cl.get("hashes"), list):
            out.append("node-reads.json code list %s: hashes is missing or not a list" % name)
            continue
        for e in cl["hashes"]:
            if isinstance(e, dict) and "array_form" in e and not (isinstance(e.get("url"), str) and e["url"].strip()):
                out.append("node-reads.json code list %s: an entry with array_form has no url (C3)" % name)
    return out


# ---------------------------------------------------------------- graphs

_CAIP10 = re.compile(r"^(eip155:(0|[1-9][0-9]*):0x[0-9a-f]{40}|(?!eip155:)[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}:[-.%a-zA-Z0-9]{1,128})$")
_DEC = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]+)?$")


MAX_INT = 2 ** 53 - 1      # ruling 21


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool) and -MAX_INT <= x <= MAX_INT


def _malformed(x, path="graph"):
    """Ruling 21: integers within +-(2^53-1), strings valid Unicode, anywhere in a document."""
    if isinstance(x, dict):
        for k, y in x.items():
            yield from _malformed(k, path)
            yield from _malformed(y, "%s.%s" % (path, k))
    elif isinstance(x, list):
        for i, y in enumerate(x):
            yield from _malformed(y, "%s[%d]" % (path, i))
    elif isinstance(x, int) and not isinstance(x, bool) and not _is_int(x):
        yield "%s: integer outside +-(2^53-1)" % path
    elif isinstance(x, str):
        try:
            x.encode("utf-8")
        except UnicodeEncodeError:
            yield "%s: string is not valid Unicode" % path


def _type_ok(t, x, vocab):
    if t.startswith("enum:"):
        return isinstance(x, str) and x in enum_values(vocab, t[5:])
    ok = {
        "string": lambda: isinstance(x, str),
        "string-or-null": lambda: x is None or isinstance(x, str),
        "bool": lambda: isinstance(x, bool),
        "int-ge-0": lambda: _is_int(x) and x >= 0,
        "int-ge-1": lambda: _is_int(x) and x >= 1,
        "int-or-null": lambda: x is None or _is_int(x),
        "decimal-string-or-null": lambda: x is None or (isinstance(x, str) and bool(_DEC.fullmatch(x))),
        "address": lambda: isinstance(x, str) and bool(_CAIP10.fullmatch(x)),
        "address-or-null": lambda: x is None or (isinstance(x, str) and bool(_CAIP10.fullmatch(x))),
        "node-id": lambda: isinstance(x, str) and bool(_CAIP10.fullmatch(x)),
        "node-id-or-null": lambda: x is None or (isinstance(x, str) and bool(_CAIP10.fullmatch(x))),
        "node-id-list": lambda: isinstance(x, list) and all(isinstance(i, str) and _CAIP10.fullmatch(i) for i in x),
        "object-or-null": lambda: x is None or isinstance(x, dict),
        "evidence-list": lambda: isinstance(x, list) and all(isinstance(i, dict) for i in x),
        "reason-list": lambda: isinstance(x, list) and all(isinstance(i, dict) for i in x),
        "gated-power-list": lambda: isinstance(x, list) and all(isinstance(i, dict) for i in x),
        "role-list": lambda: isinstance(x, list) and all(isinstance(i, dict) for i in x),
        "string-list": lambda: isinstance(x, list) and all(isinstance(i, str) for i in x),
        "raw-address": lambda: isinstance(x, str) and bool(re.fullmatch(r"0x[0-9a-fA-F]{40}", x)),
        "reason-code-list": lambda: isinstance(x, list) and all(i in enum_values(vocab, "reason_codes") for i in x),
        "flag-list": lambda: isinstance(x, list) and all(i in vocab["flags"] for i in x),
        "object-list": lambda: isinstance(x, list) and all(isinstance(i, dict) for i in x),
    }.get(t)
    return ok is not None and ok()


def _check_table(obj, table, where, vocab, out, closed=True):
    for name, spec in table.items():
        if name not in obj:
            if spec["required"]:
                out.append("%s: missing %s" % (where, name))
        elif not _type_ok(spec["type"], obj[name], vocab):
            out.append("%s: %s is not %s" % (where, name, spec["type"]))
    if closed:
        for name in obj:
            if name not in table:
                out.append("%s: unknown field %s" % (where, name))


def _check_evidence(items, where, vocab, out):
    for i, ev in enumerate(items):
        if not isinstance(ev, dict):
            out.append("%s evidence %d: must be an object" % (where, i))
            continue
        kind = ev.get("kind")
        if not isinstance(kind, str) or kind not in vocab["evidence_kinds"]:
            out.append("%s evidence %d: unknown kind %r" % (where, i, kind))
            continue
        table = dict(vocab["evidence_kinds"][kind]["fields"])
        table["kind"] = {"type": "enum:evidence_kinds", "required": True}
        _check_table(ev, table, "%s evidence %d" % (where, i), vocab, out)


def _applying_entries(item, to_node, probes):
    """The probe entries that apply to `to_node` for a getter or role-check item (its kind; its flavour, ruling 7)."""
    if item.get("kind") == "getter":
        entries = [x for x in probes.get("getters", []) if x["signature"] == item.get("signature")]
    else:
        entries = [x for x in probes.get("roles", []) if item.get("role") in (x["signature"], x.get("role"))] or \
                  [x for x in probes.get("memberships", []) if x["signature"] == item.get("signature")]
    if not entries:
        return None
    kind = to_node.get("kind")
    for_kind = [x for x in entries if kind in x.get("node_kinds", [])]
    if not for_kind:
        return entries
    flavoured = [x for x in for_kind if x.get("flavour") is not None and x.get("flavour") == to_node.get("flavour")]
    return flavoured or [x for x in for_kind if x.get("flavour") is None] or for_kind


def _listed(item, to_node, lists):
    """Ruling 10: (powers the lists give, field probe?) for an item; powers None when it is in no list."""
    probes, slots = lists.get("probes", {}), lists.get("slots", {})
    kind = item.get("kind")
    if kind == "simulated-call":
        found = [f["power"] for f in probes.get("functions", [])
                 if item.get("signature") in [f["signature"]] + [a["signature"] for a in f.get("alternates", [])]]
        return (set(found) if found else None), False
    if kind == "slot":
        found = [x.get("power") for x in slots.get("items", []) + probes.get("slot_reads", [])
                 if item.get("slot") in (x.get("name"), x.get("signature"), x.get("slot"))]
        return ({p for p in found if p} if found else None), False   # a slot read names no controller: no power
    if kind in ("getter", "role-check"):
        entries = _applying_entries(item, to_node, probes)
        if entries is None:
            return None, False
        return {x["default_power"] for x in entries if x.get("default_power")}, any(x["probe"] == "field" for x in entries)
    return None, False


BASIS_ORDER = ("simulated", "standard", "auditor", "default")    # CS 2.3 closing sentence, ruling 20
ITEM_BASIS = {"simulated-call": "simulated", "slot": "standard", "code-hash": "standard", "registry-link": "standard",
              "auditor": "auditor", "getter": "default", "role-check": "default"}


def _check_edge_evidence(e, nodes, v, test_ids, rule, where):
    """Rulings 10-22: each item agrees with the lists; the stored status is established exactly when an item fits
    the edge; the stored basis is the strongest a fitting item gives."""
    items = [x for x in e.get("evidence", []) if isinstance(x, dict)] if isinstance(e.get("evidence"), list) else []
    to_node = nodes.get(e.get("to"), {})
    unknown_module = (e.get("power") == "acts-as" and to_node.get("kind") == "multisig"
                      and nodes.get(e.get("from"), {}).get("kind") == "module")
    given = set()        # the bases the fitting items give
    for i, x in enumerate(items):
        kind = x.get("kind")
        if kind == "simulated-call":
            rule("contrast-from-literal", "%s evidence %d" % (where, i), x.get("contrast_from") in CONTRAST_FROM)
        powers, field_probe = _listed(x, to_node, v.get("lists", {}))
        if powers is not None and kind in ("simulated-call", "slot", "getter", "role-check"):
            rule("basis-has-evidence", "%s evidence %d (the lists give %s)" % (where, i, ",".join(sorted(powers)) or "no power"),
                 e.get("power") in powers)
        if kind == "registry-link":
            agrees = _registry_link_agrees(x, e, v, test_ids)
            if agrees is not None:
                rule("basis-has-evidence", "%s evidence %d (registry-links.json)" % (where, i), agrees)
            fits = (agrees if agrees is not None else test_ids) and x.get("registry") == e.get("from")
        elif kind == "code-hash":
            fits = _code_hash_fits(x, nodes, v, test_ids)
        else:
            fits = True
        fits = fits and (kind not in FIT_KINDS or x.get("at") == e.get("to")) and \
            (kind != "simulated-call" or x.get("from") == e.get("from")) and \
            (kind not in ("simulated-call", "slot", "getter", "role-check") or
             (e.get("power") in powers if powers is not None else test_ids)) and \
            not field_probe                                     # ruling 19
        if fits and kind in ITEM_BASIS:
            module_check = unknown_module and ((kind == "role-check" and x.get("signature") == MODULE_CHECK) or
                                               (kind == "getter" and x.get("signature") in MODULES_GETTERS))
            given.add("standard" if module_check else ITEM_BASIS[kind])     # ruling 11
    status = e.get("status")
    if status in ("established", "asserted"):                    # ruling 16, ruling 22
        rule("basis-has-evidence", where + " (stored status)", bool(given) == (status == "established"))
    if not given:                                                # ruling 28: ruling 20 on every edge
        rule("basis-has-evidence", where + " (stored basis, no fitting item)", e.get("power_basis") == "default")
    if status == "established" and given and e.get("power_basis") in BASIS_ORDER:   # ruling 20
        rule("basis-has-evidence", where + " (stored basis)",
             e["power_basis"] == next(b for b in BASIS_ORDER if b in given))


def check_graph(graph: dict, vocabulary: dict, *, test_ids: bool = False) -> list:
    """test_ids (case files only, ruling 9): a module_type starting with `test-` stands for a catalogued module."""
    v, out = vocabulary, []
    if not isinstance(graph, dict) or sorted(graph) != ["control_spec", "edges", "nodes"]:
        return ["graph: keys must be exactly control_spec, nodes, edges"]
    if graph["control_spec"] != CONTROL:
        out.append("graph: control_spec must be %s" % CONTROL)
    out += list(_malformed(graph))
    if not isinstance(graph["nodes"], list) or not isinstance(graph["edges"], list):
        return out + ["graph: nodes and edges must be lists"]
    nodes = {}
    for i, n in enumerate(graph["nodes"]):
        if not isinstance(n, dict) or not isinstance(n.get("id"), str):
            out.append("node %d: must be an object with a string id" % i)
            continue
        nid = n["id"]
        if nid in nodes:
            out.append("node %s: id appears twice" % nid)
        nodes[nid] = n
    node_codes = {r["code"] for r in v["reason_codes"] if r["on_node"]}
    gated_codes = {r["code"] for r in v["reason_codes"] if r["from_gated_powers"]}
    all_codes = {r["code"] for r in v["reason_codes"]}

    def rule(rid, where, ok):
        if not ok:
            out.append("%s: rule %s" % (where, rid))

    for nid, n in nodes.items():
        where = "node %s" % nid
        kind = n.get("kind")
        if not isinstance(kind, str) or kind not in v["node_kinds"]:
            out.append("%s: unknown kind %r" % (where, kind))
            continue
        table = dict(v["common_node_fields"])
        if n.get("status") == "not-resolved":   # CS 4.3 first row: a not-resolved node may lack its kind's fields
            table.update({f: dict(spec, required=False) for f, spec in v["node_kinds"][kind]["fields"].items()})
        else:
            table.update(v["node_kinds"][kind]["fields"])
        before = len(out)
        _check_table(n, table, where, v, out)
        if len(out) > before:         # a field of the wrong type: reported; the rules below would read nonsense
            continue
        for r in n.get("reasons", []) if isinstance(n.get("reasons"), list) else []:
            if not isinstance(r.get("code"), str) or r["code"] not in all_codes or set(r) - {"code", "at", "source"} \
                    or ("at" in r and not _type_ok("address", r["at"], v)) \
                    or ("source" in r and not (isinstance(r["source"], str) and
                                              re.fullmatch(r"(https?://\S+|#[A-Za-z0-9._-]+)", r["source"]))):
                out.append("%s: bad reason %r" % (where, r))   # CS 1.1: at a node id or address; ruling 18: source
        for g in n.get("gated_powers", []) if isinstance(n.get("gated_powers"), list) else []:
            if sorted(g) != ["code", "power"] or g["power"] not in enum_values(v, "powers") \
                    or not isinstance(g["code"], str) or g["code"] not in gated_codes:
                out.append("%s: bad gated_powers entry %r" % (where, g))
        for r in n.get("roles", []) if isinstance(n.get("roles"), list) else []:
            if sorted(r) != ["evidence", "power", "power_basis", "role"] or r["power"] not in enum_values(v, "powers") \
                    or r["power_basis"] not in v["role_bases"] or not isinstance(r["evidence"], list):
                out.append("%s: bad roles entry %r" % (where, r))
            else:
                _check_evidence(r["evidence"], where + " role " + str(r["role"]), v, out)
                for x in r["evidence"]:
                    if isinstance(x, dict) and x.get("kind") == "simulated-call":
                        rule("contrast-from-literal", where + " role " + str(r["role"]), x.get("contrast_from") in CONTRAST_FROM)
        if isinstance(n.get("rule_evidence"), list):
            _check_evidence(n["rule_evidence"], where + " rule_evidence", v, out)
            for x in n["rule_evidence"]:
                if isinstance(x, dict) and x.get("kind") == "simulated-call":
                    rule("contrast-from-literal", where + " rule_evidence", x.get("contrast_from") in CONTRAST_FROM)
        codes = [r.get("code") for r in n.get("reasons", []) if isinstance(r.get("code"), str)]
        # rules
        rule("node-reasons-only", where, all(c in node_codes for c in codes))
        rule("resolved-has-no-reasons", where, n.get("status") != "resolved" or not codes)
        rule("not-resolved-has-a-reason", where, n.get("status") != "not-resolved" or bool(codes))
        rule("disputed-has-source", where, all("source" in r for r in n.get("reasons", [])
                                               if isinstance(r, dict) and r.get("code") == "disputed"))
        refs = []
        for k in ("members", "proposers", "executors", "admins", "cancellers"):
            if isinstance(n.get(k), list):
                refs += n[k]
        for k in ("guard", "classical"):
            if isinstance(n.get(k), str):
                refs.append(n[k])
        rule("node-references-resolve", where, all(r in nodes for r in refs))
        for k in ("members", "proposers", "executors", "admins", "cancellers"):          # ruling 29
            if isinstance(n.get(k), list):
                rule("no-repeated-list-entry", "%s %s" % (where, k), len(set(n[k])) == len(n[k]))
        if kind in ("multisig", "quorum") and n.get("members_complete") is True and _is_int(n.get("threshold")) \
                and isinstance(n.get("members"), list):
            rule("threshold-within-members", where, n["threshold"] <= len(n["members"]))
        if kind == "account":
            rule("account-has-no-gated-powers", where, not n.get("gated_powers"))
            if n.get("delegate") is not None:
                rule("delegate-not-catalogued", where, n.get("status") == "not-resolved" and any(
                    r.get("code") == "unknown-interface" and r.get("at") == n["delegate"] for r in n.get("reasons", [])))
        if kind == "program":
            rule("program-has-no-gated-powers", where, not n.get("gated_powers"))
        if kind == "multisig" and "guard" in n and "guard_status" in n:
            rule("guard-null-iff-none", where, (n.get("guard") is None) == (n.get("guard_status") == "none"))
        if kind == "quorum" and n.get("rule") == "all-of" and "threshold" in n and "members" in n:
            rule("all-of-threshold-equals-members", where, n.get("threshold") == len(n.get("members", [])))
        if kind in ("multisig", "quorum") and n.get("rule_basis") == "read":     # ruling 21
            rule("rule-evidence-with-source-basis", where, not n.get("rule_evidence"))
        if kind in ("multisig", "quorum") and n.get("rule_basis") == "source":
            rule("rule-evidence-with-source-basis", where, any(
                e.get("kind") == "source-code" and e.get("bytecode_match") is True for e in n.get("rule_evidence", [])))
        if kind == "module" and "module_type" in n:
            mt = n["module_type"]
            rule("module-type-catalogued", where, mt == "unknown" or mt in v.get("module_types", [])
                 or (test_ids and isinstance(mt, str) and mt.startswith("test-")))
        if kind == "module" and n.get("module_type") == "unknown":
            rule("unknown-module-not-resolved", where, n.get("status") == "not-resolved" and "module-not-analysed" in codes)
        if kind == "pq-gate" and not test_ids and \
                n.get("logic") not in [g["chain"] + ":" + g["logic"] for g in _gate_entries(v, nid)]:
            # CS 3 item 5, 4.3: a gate only by the gate list. The graph holds no code-hash read of the node or its
            # logic (those are in the evidence records), so this checks the entry for the node's chain and `logic`.
            out.append("%s: a pq-gate outside case files needs a well-formed gate list entry for its chain and logic"
                       % where)
        if kind == "pq-gate" and _is_int(n.get("threshold")) and _is_int(n.get("signers")):
            rule("gate-threshold-le-signers", where, n["threshold"] <= n["signers"])
        if kind == "timelock" and n.get("flavour") == "compound":
            rule("compound-timelock-shape", where, len(n.get("admins", [])) == 1 and n.get("proposers") == []
                 and n.get("executors") == [] and n.get("open_execution") is False and n.get("roles_complete") is True)

    can_be_positive = set(v["evidence_kinds"]) - NEVER_POSITIVE
    triples = set()
    for i, e in enumerate(graph["edges"]):
        if not isinstance(e, dict):
            out.append("edge %d: must be an object" % i)
            continue
        where = "edge %s" % e.get("id", i)
        before = len(out)
        _check_table(e, v["edge_fields"], where, v, out)
        if isinstance(e.get("evidence"), list):
            _check_evidence(e["evidence"], where, v, out)
        if len(out) > before:         # wrong types: reported; the rules below would read nonsense
            continue
        t = (e.get("from"), e.get("to"), e.get("power"))
        rule("edge-identity-unique", where, t not in triples)
        triples.add(t)
        rule("edge-id-from-triple", where, e.get("id") == edge_id(*[str(x) for x in t]))
        rule("edge-ends-are-nodes", where, e.get("from") in nodes and e.get("to") in nodes)
        rule("account-takes-no-edge", where, nodes.get(e.get("to"), {}).get("kind") != "account")
        if e.get("power") == "other-limited":
            rule("other-limited-via-nonempty", where, bool(e.get("via")))
        kinds_held = {x.get("kind") for x in e.get("evidence", []) if isinstance(x, dict)}
        rule("unprovable-edge-is-asserted", where, e.get("status") == "asserted" or bool(kinds_held & can_be_positive))
        _check_edge_evidence(e, nodes, v, test_ids, rule, where)
        if isinstance(e.get("condition"), dict):
            c = e["condition"]
            rule("condition-shape", where, sorted(c) == ["kind", "seconds"] and c["kind"] in v["condition_kinds"]
                 and (c["seconds"] is None or _is_int(c["seconds"])))
        if isinstance(e.get("bound"), dict):
            b = e["bound"]
            rule("bound-shape", where, sorted(b) == ["kind", "unit", "value"] and b["kind"] in v["bound_kinds"]
                 and (b["value"] is None or (isinstance(b["value"], str) and bool(_DEC.fullmatch(b["value"]))))
                 and (b["unit"] is None or isinstance(b["unit"], str)))
    return out


# ---------------------------------------------------------------- cases

CASE_KEYS = ["control", "case", "title", "notes", "graph", "runs"]
RUN_KEYS = ["count_default", "target", "power", "expect"]
SHAPES = {"alternatives": ["delay_seconds", "key_ids", "keys"], "candidate": ["delay_seconds", "key_ids", "keys", "marks"],
          "gate": ["signers", "threshold"], "bounds": ["bound", "edge"]}


def _byte_sorted(xs):
    return isinstance(xs, list) and [x.encode() for x in xs] == sorted(x.encode() for x in xs)


def check_case(case: dict, vocabulary: dict) -> list:
    v, out = vocabulary, []
    if not isinstance(case, dict) or sorted(case) != sorted(CASE_KEYS):
        return ["case: keys must be exactly %s" % ", ".join(CASE_KEYS)]
    if case["control"] != CONTROL:
        out.append("case: control must be %s" % CONTROL)
    if not _is_int(case["case"]) or case["case"] < 1:
        out.append("case: case must be an int >= 1")
    for k in ("title", "notes"):
        if not isinstance(case[k], str):
            out.append("case: %s must be a string" % k)
    out += check_graph(case["graph"], v, test_ids=True)
    if not isinstance(case["graph"], dict):
        return out
    listed = lambda k: [x for x in case["graph"].get(k, []) if isinstance(x, dict) and isinstance(x.get("id"), str)] \
        if isinstance(case["graph"].get(k), list) else []
    nodes = {n["id"]: n for n in listed("nodes")}
    edges = {e["id"] for e in listed("edges")}
    accounts = {i for i, n in nodes.items() if n.get("kind") == "account"}
    if not isinstance(case["runs"], list) or not case["runs"]:
        return out + ["case: runs must be a non-empty list"]
    for i, run in enumerate(case["runs"]):
        where = "run %d" % i
        if not isinstance(run, dict) or sorted(run) != sorted(RUN_KEYS):
            out.append("%s: keys must be exactly %s" % (where, ", ".join(RUN_KEYS)))
            continue
        if not isinstance(run["count_default"], bool):
            out.append("%s: count_default must be a bool" % where)
        if not isinstance(run["target"], str) or run["target"] not in nodes:
            out.append("%s: target is not a node" % where)
        if not isinstance(run["power"], str) or run["power"] not in enum_values(v, "powers"):
            out.append("%s: unknown power %r" % (where, run["power"]))
        e = run["expect"]
        if not isinstance(e, dict):
            out.append("%s: expect must be an object" % where)
            continue
        before = len(out)
        _check_table(e, v["result_fields"], where + " expect", v, out)
        if len(out) > before:         # wrong types: reported; the checks below would read nonsense
            continue
        for k in ("reasons", "also_unresolved"):
            if isinstance(e.get(k), list):
                if not _byte_sorted(e[k]):
                    out.append("%s: %s is not byte-sorted" % (where, k))
                if any(c not in enum_values(v, "reason_codes") for c in e[k]):
                    out.append("%s: %s holds an unknown code" % (where, k))
        if isinstance(e.get("flags"), list) and any(f not in v["flags"] for f in e["flags"]):
            out.append("%s: unknown flag in %r" % (where, e["flags"]))
        figures = [("", e)]
        for k in ("alternatives", "candidate", "gate", "bounds"):
            items = e.get(k)
            items = [] if items is None else [items] if isinstance(items, dict) else items
            for j, it in enumerate(items if isinstance(items, list) else []):
                if not isinstance(it, dict) or sorted(it) != SHAPES[k]:
                    out.append("%s: %s item %d must hold exactly %s" % (where, k, j, ", ".join(SHAPES[k])))
                elif k in ("alternatives", "candidate"):
                    figures.append(("%s %d " % (k, j), it))
        for prefix, f in figures:
            ids = f.get("key_ids")
            if not isinstance(ids, list) or not all(isinstance(x, str) for x in ids):
                out.append("%s: %skey_ids must be a list of node ids" % (where, prefix))
                continue
            if any(x not in accounts for x in ids):
                out.append("%s: %skey_ids holds a node that is not an account of the graph" % (where, prefix))
            if not _byte_sorted(ids):
                out.append("%s: %skey_ids is not sorted" % (where, prefix))
            if f.get("keys") is not None and f.get("keys") != len(ids):
                out.append("%s: %skeys is not len(key_ids)" % (where, prefix))
        c = e.get("candidate")
        if isinstance(c, dict) and (not isinstance(c.get("marks"), list) or any(not isinstance(m, str) or m not in v.get("candidate_marks", ["tv", "hb"]) for m in c["marks"])):
            out.append("%s: candidate marks must be a list of %s" % (where, ", ".join(v.get("candidate_marks", ["tv", "hb"]))))
        b = e.get("bounds")
        if isinstance(b, list) and all(isinstance(x, dict) for x in b):
            got = [x.get("edge") for x in b]
            if not all(isinstance(x, str) for x in got) or any(x not in edges for x in got):
                out.append("%s: bounds names an edge that is not in the graph" % where)
            elif not _byte_sorted(got):
                out.append("%s: bounds are not in edge-id order" % where)
    # R2: every (target, power) has exactly two runs, count_default false then true, next to each other.
    runs = [r for r in case["runs"] if isinstance(r, dict)]
    pairs = [(r.get("target"), r.get("power")) for r in runs]
    if len(runs) % 2 or any(pairs[i] != pairs[i + 1] or runs[i].get("count_default") is not False
                            or runs[i + 1].get("count_default") is not True for i in range(0, len(runs) - 1, 2)) \
            or len(set(map(repr, pairs))) * 2 != len(runs):
        out.append("runs: each (target, power) must have two runs, count_default false then true")
    return out


def _case_files(cases_dir):
    return sorted(n for n in os.listdir(cases_dir) if re.fullmatch(r"case-[0-9]{2}\.json", n))


def _dump(doc, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def strip(cases_dir: str, out_dir: str) -> None:
    """Copies each case with every expect replaced by {} and notes by "". Refuses an out_dir inside this folder."""
    repo = os.path.dirname(os.path.realpath(__file__))
    out = os.path.realpath(out_dir)
    if os.path.commonpath([repo, out]) == repo:
        raise ValueError("strip: %s is inside the repository %s" % (out_dir, repo))
    os.makedirs(out, exist_ok=True)
    for name in _case_files(cases_dir):
        with open(os.path.join(cases_dir, name), encoding="utf-8") as fh:
            case = json.load(fh)
        case["notes"] = ""
        for run in case["runs"]:   # keep visible which runs need a headline, never its value
            run["expect"] = {k: None for k in HEADLINE if k in run.get("expect", {})}
        dest = os.path.join(out, name)
        if os.path.islink(dest):      # never write through a link that may point back at the real cases
            os.unlink(dest)
        _dump(case, dest)


def compare(cases_dir: str, worked_dir: str) -> list:
    """One line per differing field: `case-NN run i field: expected … got …`."""
    diffs = []
    show = lambda x: "(missing)" if x is _MISSING else json.dumps(x, ensure_ascii=False)
    for name in _case_files(cases_dir):
        stem = name[:-5]
        path = os.path.join(worked_dir, name)
        if not os.path.exists(path):
            diffs.append("%s: not worked" % stem)
            continue
        with open(os.path.join(cases_dir, name), encoding="utf-8") as fh:
            want = json.load(fh)["runs"]
        with open(path, encoding="utf-8") as fh:
            got = json.load(fh)["runs"]
        if len(want) != len(got):
            diffs.append("%s: expected %d runs got %d" % (stem, len(want), len(got)))
        for i, (w, g) in enumerate(zip(want, got)):
            for k in ("count_default", "target", "power"):
                if w.get(k) != g.get(k):
                    diffs.append("%s run %d %s: expected %s got %s" % (stem, i, k, show(w.get(k)), show(g.get(k, _MISSING))))
            we, ge = w.get("expect", {}), g.get("expect", {})
            for k in list(we) + [k for k in ge if k not in we]:
                a, b = we.get(k, _MISSING), ge.get(k, _MISSING)
                if k in HEADLINE and b is None:      # a stripped placeholder is a missing answer
                    b = _MISSING
                if a != b:
                    diffs.append("%s run %d %s: expected %s got %s" % (stem, i, k, show(a), show(b)))
    return diffs


_MISSING = object()
HEADLINE = ("headline_full", "headline_limited")


def main(argv):
    here = os.path.dirname(os.path.abspath(__file__))
    cases_dir = os.path.join(here, "cases")
    args = argv[1:]
    if args == ["lists"]:
        problems = check_lists(here)
    elif args == ["cases"]:
        vocab, problems = load_vocabulary(here), []
        for name in _case_files(cases_dir):
            try:
                with open(os.path.join(cases_dir, name), encoding="utf-8") as fh:
                    case = json.load(fh)
            except ValueError as exc:
                problems.append("%s: %s" % (name, exc))
                continue
            problems += ["%s: %s" % (name, p) for p in check_case(case, vocab)]
            if case.get("case") != int(name[5:7]):
                problems.append("%s: case number does not match the file name" % name)
    elif len(args) == 2 and args[0] == "strip":
        try:
            strip(cases_dir, args[1])
            problems = []
        except ValueError as exc:
            problems = [str(exc)]
    elif len(args) == 2 and args[0] == "compare":
        problems = compare(cases_dir, args[1])
    else:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    for p in problems:
        print(p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
