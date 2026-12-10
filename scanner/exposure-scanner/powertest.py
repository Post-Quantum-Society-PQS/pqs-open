# SPDX-License-Identifier: Apache-2.0
"""The power test: whether a controller really holds a power, by simulated calls (package S03a; CS 2.2, index
R-DISC-6 and R-DISC-8).

A power is established only by a read-only simulated call (`eth_call` at the pinned block) that passes from
the controller and fails from the contrast sender. Nothing here sends a transaction or overrides state.

For the next packages (S03b and the pattern packs):
- A pass through an alternate is filed in `passing` under the entry's main signature.
- An entry with no argument template is not simulated and has no key in `passing`.
- `test_powers` raises on an RPC error (`rpc.RpcError`, also for an answer that is neither None nor `0x` hex)
  and returns nothing partial.
- The contrast call's own outcome is in its command record in `evidence` (`outcome`: revert, absent or value;
  `output`): the record whose argv has `--from` the contrast address.
- Never a sender: the zero address, and a node on another chain than T (it is skipped, its edges left as they are).
"""
import copy
import hashlib
import json
import re

from classify import keccak256
from keyless import is_keyless
from rpc import RpcError

CONTRAST = "0x000000000000000000000000000000000000dead"       # CS 2.2, lower case (ruling 17)
CONTRAST_ALT = "0x00000000000000000000000000000000deadbeef"
ZERO = "0x" + "0" * 40
LIST_FIELDS = ("members", "proposers", "executors", "admins", "cancellers")
DISPUTED_SOURCE = "#{id}"   # CS ruling 18: a same-document reference to the command record


def _bare(x):
    return x.rsplit(":", 1)[-1].lower()


def contrast_for(at: str, controllers) -> str:
    """CS 2.2 rule 2: 0x…dead, unless it is itself a controller of `at`."""
    return CONTRAST_ALT if CONTRAST in {_bare(c) for c in controllers} else CONTRAST


def keyless_note(annotations, target, read, address):
    """R2-FLOOR F3: `address` was read as a holder of `target` and can never sign (keyless.py): recorded as
    annotations[target]["keyless"] [{read, address}] (the totals tool's keyless count)."""
    e = {"read": read, "address": _bare(address)}
    got = annotations.setdefault(target, {}).setdefault("keyless", [])
    if e not in got:
        got.append(e)


def senders(graph: dict, at: str, extra=(), keyless=False) -> list:
    """R-DISC-6: T; its list fields and `classical`; every `from` of an edge into T; `extra` (getter and role reads).
    A keyless holder (R2-FLOOR F3) is never a sender; `keyless=True` keeps them, for the contrast choice only, so
    that 0x…dead stays out of the contrast when it is read as a holder."""
    at = at.lower()
    prefix = at.rsplit(":", 1)[0] + ":" if ":" in at else ""
    t = next((n for n in graph.get("nodes", []) if n["id"] == at), {})
    found = {at} | {e["from"] for e in graph.get("edges", []) if e["to"] == at}
    for f in LIST_FIELDS:
        found.update(t.get(f) or [])
    if t.get("classical"):
        found.add(t["classical"])
    found.update(x if ":" in x else prefix + x for x in extra)
    # CS ruling 17: a full lower-case address, never the zero address; anything else is never sent
    return sorted(x for x in found if isinstance(x, str) and re.fullmatch(r"0x[0-9a-f]{40}", x.rsplit(":", 1)[-1])
                  and x.rsplit(":", 1)[-1] != ZERO and (keyless or not is_keyless(x.rsplit(":", 1)[-1])))


def fill_args(template: list, placeholders: dict) -> list:
    """Index 5.5 placeholders: `$name` -> placeholders[name]. A missing one raises KeyError (not simulated)."""
    return [placeholders[a[1:]] if a.startswith("$") else a for a in template]


def argv_call(at: str, signature: str, args: list, frm: str, block: int) -> list:
    return ["cast", "call", _bare(at), signature, *args, "--from", _bare(frm), "-b", str(block), "-r", "$RPC_1"]


def _static(t, a):
    if t == "address":
        v = int(a, 16)
        if v >> 160:
            raise ValueError(a)
    elif t == "bool":
        v = {"true": 1, "false": 0}[a]
    elif re.fullmatch(r"u?int\d*", t):
        v = int(a, 0) % (1 << 256)
    elif re.fullmatch(r"bytes\d+", t):
        raw = bytes.fromhex(a[2:])
        if len(raw) > int(t[5:]):
            raise ValueError(a)
        return raw.ljust(32, b"\0")
    else:
        raise ValueError(t)
    return v.to_bytes(32, "big")


def _encode(signature, args):
    """ABI calldata for the flat types the dictionary uses (address, bool, intN, bytesN, bytes, string)."""
    inner = signature[signature.index("(") + 1:-1]
    types = inner.split(",") if inner else []
    if len(types) != len(args):
        raise ValueError(signature)
    heads, tail = [], b""
    for t, a in zip(types, args):
        if t in ("bytes", "string"):
            raw = bytes.fromhex(a[2:]) if t == "bytes" else a.encode()
            heads.append((32 * len(types) + len(tail)).to_bytes(32, "big"))
            tail += len(raw).to_bytes(32, "big") + raw.ljust(-(-len(raw) // 32) * 32, b"\0")
        else:
            heads.append(_static(t, a))
    return "0x" + (keccak256(signature.encode())[:4] + b"".join(heads) + tail).hex()


def _answer(r):
    """None (a revert, as rpc.py gives it) or `0x` hex; anything else is an error, never a pass or a revert."""
    if r is None or (isinstance(r, str) and re.fullmatch(r"0x[0-9a-fA-F]*", r)):
        return r
    raise RpcError("not a chain answer: %r" % (r,))


def _call(chain, at, signature, args, frm, block):
    data = _encode(signature, args)
    return _answer(chain.send([("eth_call", [{"from": _bare(frm), "to": _bare(at), "data": data}, hex(block)])])[0])


def _passes(r):
    """Did not revert and did not return false. The dictionary gives no return types, so a single zero word reads as false."""
    return r is not None and not (isinstance(r, str) and len(r) == 66 and int(r, 16) == 0)


def _simulate(chain, at, entry, frm, contrast, block, placeholders):
    """-> (item with `commands` argv, [controller result, contrast result]) or None."""
    if entry.get("args") is None:
        return None
    for t in [entry] + list(entry.get("alternates") or []):
        try:
            args = fill_args(t["args"], placeholders)
            _encode(t["signature"], args)
        except (KeyError, ValueError, TypeError):
            return None                       # no safe template: no simulation (index 5.5)
        mine = _call(chain, at, t["signature"], args, frm, block)
        theirs = _call(chain, at, t["signature"], args, contrast, block)
        if mine is None and theirs is None:
            continue                          # both revert: the next alternate (CS 2.2)
        if not (_passes(mine) and not _passes(theirs)):
            return None
        item = {"kind": "simulated-call", "at": at.lower(), "signature": t["signature"], "args": args,
                "from": frm.lower(), "contrast_from": _bare(contrast),
                "commands": [argv_call(at, t["signature"], args, f, block) for f in (frm, contrast)]}
        return item, [mine, theirs]
    return None


def simulate(chain, at: str, entry: dict, frm: str, contrast: str, block: int, placeholders: dict):
    """CS 2.2 incl. alternates: a `simulated-call` item whose `commands` are the two argv, or None."""
    res = _simulate(chain, at, entry, frm, contrast, block, placeholders)
    return res and res[0]


def second_contrast(block_hash: str, at: str) -> str:
    """R-DISC-8: keccak(block hash ‖ T's 20 bytes)[12:]."""
    return "0x" + keccak256(bytes.fromhex(block_hash[2:]) + bytes.fromhex(_bare(at)[2:]))[12:].hex()


def _implementation(chain, at, spec, block):
    """$implementation: the first non-zero implementation slot at the block (index 5.5)."""
    for s in spec["probes"]["slot_reads"]:
        if s.get("field") == "proxy":
            w = _answer(chain.send([("eth_getStorageAt", [_bare(at), s["slot"], hex(block)])])[0])
            if w and int(w[2:] or "0", 16):
                return "0x" + ("%064x" % int(w, 16))[24:]
    return None


def _role_ids(graph, at, spec):
    """$role per sender: the role ids of its `role-check` items on edges into T."""
    names = {r["signature"]: r["role"] for r in spec["probes"]["roles"]}
    out = {}
    for e in graph.get("edges", []):
        if e["to"] == at:
            for x in e.get("evidence", []):
                r = x.get("role") if x.get("kind") == "role-check" else None
                r = names.get(r, r)
                if isinstance(r, str) and re.fullmatch(r"0x[0-9a-f]{64}", r):
                    out.setdefault(e["from"], set()).add(r)
    return {k: sorted(v) for k, v in out.items()}


def _record(records, chain_id, argv, result, edge):
    rid = "s-" + hashlib.sha256(json.dumps(argv).encode()).hexdigest()[:12]
    outcome = "revert" if result is None else ("absent" if result == "0x" else "value")
    rec = records.setdefault(rid, {"id": rid, "chain": chain_id, "argv": argv, "output": result or "",
                                   "outcome": outcome, "compare": "revert" if result is None else "exact",
                                   "supports": []})
    if edge and edge not in rec["supports"]:
        rec["supports"] = sorted(rec["supports"] + [edge])
    return rid


def test_powers(chain, graph: dict, at: str, spec: dict, block: int, block_hash: str, extra_senders=()) -> dict:
    """Every simulable dictionary function from every R-DISC-6 sender. A pass from T itself is in `passing`, no edge."""
    import graph as g   # local, so the parameter name `graph` stays free
    at = at.lower()
    chain_id = at.rsplit(":", 1)[0] if ":" in at else None
    ss = senders(graph, at, extra_senders)
    contrast = contrast_for(at, senders(graph, at, extra_senders, keyless=True))
    second = second_contrast(block_hash, at)
    base = {"dead": CONTRAST, "zero": ZERO, "self": _bare(at)}
    impl = _implementation(chain, at, spec, block)
    if impl:
        base["implementation"] = impl
    roles = _role_ids(graph, at, spec)
    if hasattr(chain, "prefetch"):     # X-BATCH: each first template's two calls, made below whatever the answers
        pre = []
        for entry in [e for e in spec["probes"]["functions"] if e.get("args") is not None]:
            uses_role = any("$role" in (t.get("args") or []) for t in [entry] + list(entry.get("alternates") or []))
            for s in [s for s in ss if not chain_id or s.rsplit(":", 1)[0] == chain_id]:
                rs = roles.get(s, []) if uses_role else [None]
                if not rs:
                    continue                  # no role: no call below either
                try:
                    data = _encode(entry["signature"], fill_args(entry["args"], dict(base, role=rs[0]) if rs[0] else base))
                except (KeyError, ValueError, TypeError):     # the tuple _simulate catches (review L-C)
                    continue                  # no safe template: no call below either
                pre += [("eth_call", [{"from": _bare(f), "to": _bare(at), "data": data}, hex(block)]) for f in (s, contrast)]
        chain.prefetch(pre)
    have = {e["id"]: e for e in graph.get("edges", [])}
    edges, records, disputed, passing, seconds = {}, {}, [], {}, {}
    for entry in spec["probes"]["functions"]:
        if entry.get("args") is None:
            continue
        uses_role = any("$role" in (t.get("args") or []) for t in [entry] + list(entry.get("alternates") or []))
        passing.setdefault(entry["signature"], [])
        for s in ss:
            if chain_id and s.rsplit(":", 1)[0] != chain_id:
                continue                      # another chain: no call, no edge
            for r in (roles.get(s, []) if uses_role else [None]):
                res = _simulate(chain, at, entry, s, contrast, block, dict(base, role=r) if r else base)
                if res:
                    break
            else:
                continue
            item, results = res
            passing[entry["signature"]].append(s)
            eid = None
            if s != at:
                eid = g.edge_id(s, at, entry["power"])
                # CS 2.1 identity, 2.3 order: a same-triple edge (a default one) is merged and takes `simulated`
                e = edges.setdefault(eid, dict(copy.deepcopy(have[eid]), power_basis="simulated", status="established")
                                     if eid in have else
                                     {"id": eid, "from": s, "to": at, "power": entry["power"], "via": [],
                                      "delay_seconds": 0, "delay_is_floor": False, "condition": None,
                                      "bound": None, "power_basis": "simulated", "evidence": [],
                                      "status": "established"})
                e["evidence"].append({k: v for k, v in item.items() if k != "commands"})
                if item["signature"] not in e["via"]:
                    e["via"].append(item["signature"])
            for argv, result in zip(item["commands"], results):
                _record(records, chain_id, argv, result, eid)
            key = (item["signature"], tuple(item["args"]))
            if key not in seconds:      # R-DISC-8: only adds doubt
                result = _call(chain, at, item["signature"], item["args"], second, block)
                argv = argv_call(at, item["signature"], item["args"], second, block)
                seconds[key] = (_record(records, chain_id, argv, result, None), _passes(result))
                if seconds[key][1]:
                    disputed.append({"code": "disputed", "source": DISPUTED_SOURCE.format(id=seconds[key][0])})
    return {"edges": [edges[k] for k in sorted(edges)], "evidence": [records[k] for k in sorted(records)],
            "disputed": disputed, "passing": passing}
