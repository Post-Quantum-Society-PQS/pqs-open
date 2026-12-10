# SPDX-License-Identifier: Apache-2.0
"""Pattern pack F: pattern 38, the project's post-quantum gate (package S06f; index design 6.7). Standard library only.

Recognition (CS 4.3 last bullet, 3 item 5; ruling 33): a node is a `pq-gate` only when
the code hash at its address equals a gate-list entry's `code_hash` for its chain AND the code hash of the entry's
`logic` at the block equals the entry's `logic_code_hash`. Code that is no listed clone, a look-alike with the same
views and storage layout included, is left to the other patterns and stays a `contract`. A listed clone whose logic
code is unread or not the reviewed one is a `contract` emitted not-resolved (`unknown-interface`): never a gate.

Fields (CS 1.1): `logic` = the 20 bytes at offset 10 of the clone's runtime code;
`classical` = `classical()`, null when zero; `threshold` = `threshold()`; `signers` = bits set in `activeSlots()`;
`hatch_delay_seconds` = `hatchDelay()`. The four views are the gate's public-variable getters
and are field probes of `probes.json` (source `gate-and-vault-5.1`): they make no edge. The
route rules (G(X) ∪ IN(X), the `#hatch` marker) are routes.py's; this pack only builds the node.
"""
import hashlib
import json
import re

import graph
from classify import keccak256, sel

_VIEWS = (("classical", "classical()", 160), ("threshold", "threshold()", 8),
          ("signers", "activeSlots()", 16), ("hatch_delay_seconds", "hatchDelay()", 32))
_MIN_HATCH_DELAY = 7 * 86400     # the gate's rule R-INI-3: hatchDelay is 0 or at least this


def gate_list(spec: dict, override_path: str | None = None) -> dict:
    """The gate list (`gates.json` schema: {control, count, items: [{chain, logic, code_hash, logic_code_hash}]}).
    Production reads spec["gates"]; tests pass a fixture path. A malformed list raises ValueError, and by design that
    stops the run: a control list that fails its check must stop every run. Malformed: an item that fails
    graph.gate_entry_ok (the four keys only, lower-case hex, code_hash the EIP-1167 clone of logic, logic_code_hash
    not the hash of empty code), or two items with the same (chain, logic)."""
    if override_path is None:
        doc = spec["gates"]
    else:
        with open(override_path, encoding="utf-8") as fh:
            doc = json.load(fh)
    items = doc.get("items") if isinstance(doc, dict) else None
    if not isinstance(items, list) or sorted(doc) != ["control", "count", "items"] or doc["control"] != "control-1" \
            or type(doc["count"]) is not int or doc["count"] != len(items):
        raise ValueError("gates: not a control-1 gate list")
    seen = set()
    for i, it in enumerate(items):
        if not graph.gate_entry_ok(it):
            raise ValueError("gates.items[%d]: not {chain, logic, code_hash, logic_code_hash} in lower-case hex with "
                             "code_hash the EIP-1167 clone of logic and non-empty logic code" % i)
        if (it["chain"], it["logic"]) in seen:
            raise ValueError("gates.items[%d]: a second entry for chain %s and logic %s" % (i, it["chain"], it["logic"]))
        seen.add((it["chain"], it["logic"]))
    return doc


def _uint(result, bits):
    """One ABI word holding an unsigned value below 2**bits, else None (a bad answer)."""
    if not (isinstance(result, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", result)):
        return None
    v = int(result, 16)
    return v if v < 1 << bits else None


def _impossible(node, self_id):
    """Fields of a state no real gate can hold (the gate's rules R-INI-2/3/7, R-MGT-5, R-CLS-1). A hatch delay
    with classical 0 (excluded by P6) is not refused: CS case 13 holds that state, and rule G ignores it."""
    t, n, c, h = (node.get(f) for f in ("threshold", "signers", "classical", "hatch_delay_seconds"))
    bad = []
    if t == 0 and (n, c, h) != (0, None, 0):              # threshold 0 only for a never-initialised (all-zero) clone
        bad.append("threshold")
    if t is not None and n is not None and t > n:          # 1 <= threshold <= signers
        bad.append("threshold")
    if c == self_id:                                       # BadClassical: never the gate itself
        bad.append("classical")
    if h is not None and 0 < h < _MIN_HATCH_DELAY:         # R-INI-3 floor; only init writes a non-zero value
        bad.append("hatch_delay_seconds")
    return bad


def pattern_38(ctx):
    nid = ctx["node_id"]
    chain_id, at = nid.rsplit(":", 1)
    at, block, rpc = at.lower(), ctx["block"], "$RPC_" + chain_id.split(":", 1)[1]
    records, fe = {}, {}

    def record(argv, output, supports_field):
        rid = "f-" + hashlib.sha256(json.dumps(argv).encode()).hexdigest()[:12]
        records[rid] = {"id": rid, "chain": chain_id, "argv": argv, "output": output or "",
                        "outcome": "revert" if output is None else "value",
                        "compare": "revert" if output is None else "exact", "supports": []}
        fe.setdefault(supports_field, []).append(rid)

    def code_at(addr):
        code = ctx["chain"].send([("eth_getCode", [addr, hex(block)])])[0]
        return code if isinstance(code, str) and re.fullmatch(r"0x([0-9a-fA-F]{2})*", code) else None

    code = code_at(at)
    if code is None:
        return None
    raw = bytes.fromhex(code[2:])
    code_hash = "0x" + keccak256(raw).hex()
    listed = [g for g in gate_list(ctx["spec"])["items"] if g["chain"] == chain_id and g["code_hash"] == code_hash]
    if not listed or len(raw) < 30:
        return None
    record(["cast", "codehash", at, "-b", str(block), "-r", rpc], code_hash, "kind")
    logic = listed[0]["logic"]                 # code_hash fixes the logic address: every listed match names it
    logic_code = code_at(logic)
    if logic_code is not None:
        logic_hash = "0x" + keccak256(bytes.fromhex(logic_code[2:])).hex()
        record(["cast", "codehash", logic, "-b", str(block), "-r", rpc], logic_hash, "kind")
    if logic_code is None or logic_hash not in [g["logic_code_hash"] for g in listed]:
        # unread or not the reviewed logic: not a gate, and doubt rather than a clean contract. `_keep_reasons` (private,
        # consumed and stripped by discover._merge_nodes) keeps that doubt when another pack resolves the same address.
        return {"nodes": [{"id": nid, "kind": "contract", "status": "not-resolved",
                           "reasons": [{"code": "unknown-interface", "at": nid}], "label": None, "proxy": None,
                           "_keep_reasons": True}],
                "edges": [], "annotations": {nid: {"field_evidence": fe}}, "gated_powers": {},
                "evidence": [records[k] for k in sorted(records)], "requests": []}
    record(["cast", "code", at, "-b", str(block), "-r", rpc], code.lower(), "logic")
    node = {"id": nid, "kind": "pq-gate", "status": "resolved", "reasons": [], "gated_powers": [], "label": None,
            "logic": chain_id + ":0x" + raw[10:30].hex()}
    for field, signature, bits in _VIEWS:
        out = ctx["chain"].send([("eth_call", [{"to": at, "data": sel(signature)}, hex(block)])])[0]
        record(["cast", "call", at, signature, "-b", str(block), "-r", rpc], out, field)
        v = _uint(out, bits)
        if v is None:
            del fe[field]
            continue
        node[field] = (chain_id + ":0x%040x" % v if v else None) if field == "classical" else \
            bin(v).count("1") if field == "signers" else v
    for field in _impossible(node, chain_id + ":" + at):
        if field in node:                                  # a state the real gate cannot hold: read as bad
            del node[field], fe[field]
    if any(f not in node for f, _, _ in _VIEWS):
        node.update(status="not-resolved", reasons=[{"code": "unknown-interface", "at": nid}])
    return {"nodes": [node], "edges": [], "annotations": {nid: {"field_evidence": fe}}, "gated_powers": {},
            "evidence": [records[k] for k in sorted(records)], "requests": []}


PATTERNS = {38: pattern_38}
