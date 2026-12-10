# SPDX-License-Identifier: Apache-2.0
"""Per-row overrides, CS 6: an override may only add the reason `disputed` with a source to a node, or add an
`asserted` edge. It never removes an edge, lowers a count or sets a result to `none-found`.

File `index/overrides/<row-id>.json`:
    {"row_id": str, "add_reasons": [{"node": id, "code": "disputed", "source": url}], "add_edges": [<CS edge>]}
"""
import copy
import re

import graph

_KEYS = ["add_edges", "add_reasons", "row_id"]


def _fail(path, why):
    raise ValueError("%s: %s" % (path, why))


def validate_override(doc: dict) -> None:
    if not isinstance(doc, dict) or sorted(doc) != _KEYS:
        _fail("override", "keys must be exactly row_id, add_reasons, add_edges (CS 6)")
    if not isinstance(doc["row_id"], str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", doc["row_id"]):
        _fail("row_id", "not a plain slug")
    for k in ("add_reasons", "add_edges"):
        if not isinstance(doc[k], list) or not all(isinstance(x, dict) for x in doc[k]):
            _fail(k, "must be a list of objects")
    for i, r in enumerate(doc["add_reasons"]):
        p = "add_reasons[%d]" % i
        if sorted(r) != ["code", "node", "source"]:
            _fail(p, "fields must be exactly node, code, source")
        if r["code"] != "disputed":
            _fail(p + ".code", "an override adds only disputed (CS 6)")
        if not isinstance(r["source"], str) or not graph._URL.fullmatch(r["source"]):
            _fail(p + ".source", "not an http(s) URL or #<evidence id> (CS ruling 18)")
        if not isinstance(r["node"], str):
            _fail(p + ".node", "not a node id")
    for i, e in enumerate(doc["add_edges"]):
        p = "add_edges[%d]" % i
        if e.get("status") != "asserted":
            _fail(p + ".status", "an override adds only asserted edges (CS 6)")
        items = e.get("evidence")
        # ponytail: stricter than fit (CS ruling 16): any item of a kind that can establish an edge is refused,
        # so no override edge can ever enter the route rules, whatever graph it lands in.
        if not isinstance(items, list) or any(not isinstance(x, dict) or x.get("kind") in graph.POSITIVE_KINDS
                                              for x in items):
            _fail(p + ".evidence", "holds an item that can be positive; an override edge stays asserted")


def apply(graph_doc: dict, doc: dict) -> dict:
    """A new graph with the override applied; the input is not changed. The result is checked by graph.validate."""
    validate_override(doc)
    g = copy.deepcopy(graph_doc)
    nodes = {n["id"]: n for n in g["nodes"]}
    for i, r in enumerate(doc["add_reasons"]):
        n = nodes.get(r["node"])
        if n is None:
            _fail("add_reasons[%d].node" % i, "not a node of the graph")
        reason = {"code": "disputed", "source": r["source"]}
        if reason not in n["reasons"]:
            n["reasons"].append(reason)
        n["status"] = "not-resolved"
    ids = {e["id"] for e in g["edges"]}
    for i, e in enumerate(doc["add_edges"]):
        if e.get("id") in ids:
            _fail("add_edges[%d].id" % i, "an edge with this (from, to, power) exists; an override never replaces it")
        ids.add(e.get("id"))
        g["edges"].append(copy.deepcopy(e))
    graph.validate(g)
    return g
