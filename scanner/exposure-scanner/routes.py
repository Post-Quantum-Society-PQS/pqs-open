# SPDX-License-Identifier: Apache-2.0
"""Route rules of control spec `control-1` (the control spec, CS), sections 4 and 5. Standard library only.

Written from CS 4 and 5 alone. A way is (K, D, F, U) with F split into marks M = F & {tv, hb} and a floor bit;
the passed set and the `at` details ride beside it and never enter dominance, order or equality.
"""
import itertools

import graph as _graph

FULL = ("acts-as", "upgrade", "move-funds", "mint", "grant-roles")
LIMITED = ("pause", "freeze", "veto", "rate-limit", "parameter", "other-limited")
POWERS = FULL + LIMITED
REASON_ORDER = ("members-not-enumerable", "unknown-interface", "module-not-analysed", "guard-not-analysed",
                "power-not-established", "rule-not-established", "depth-limit", "search-cap", "outside-chains-read",
                "read-failed", "disputed")
FLAG_ORDER = ("delay is a floor", "rule from verified source", "hatch", "rests on the auditor")
CLASS_RANK = {"visible": 0, "probably-visible": 1, "not-seen": 2}
WAY_CAP = 64            # CS 4.1
SAFETY_CAP = 20000      # CS 4.3
PNE, GNA, MNE, CAP = "power-not-established", "guard-not-analysed", "members-not-enumerable", "search-cap"
LIST_FIELDS = ("members", "proposers", "executors", "admins", "cancellers", "classical")
MAX_DELAY = 2 ** 53 - 1  # CS ruling 31


class RoundBoundError(Exception):
    pass


class InvalidWayError(Exception):
    pass


class Way:
    __slots__ = ("K", "D", "M", "U", "floor", "passed", "at")

    def __init__(self, K=frozenset(), D=0, M=frozenset(), U=frozenset(), floor=False, passed=frozenset(), at=None):
        self.K, self.D, self.M, self.U = frozenset(K), D, frozenset(M), frozenset(U)
        self.floor, self.passed, self.at = floor, frozenset(passed), dict(at or {})

    @property
    def key(self):
        return (self.K, self.D, self.M, self.U)


def _merge_at(*ats):
    out = {}
    for at in ats:
        for code, ids in at.items():
            out[code] = out.get(code, frozenset()) | ids
    return out


def _join(*ws):
    return Way(frozenset().union(*(w.K for w in ws)), max(w.D for w in ws), frozenset().union(*(w.M for w in ws)),
               frozenset().union(*(w.U for w in ws)), any(w.floor for w in ws),
               frozenset().union(*(w.passed for w in ws)), _merge_at(*(w.at for w in ws)))


def _extend(w, delay=0, floor=False, codes=(), at_id=None, passed=()):
    """add(w, s, floor) of CS 4.1, plus reasons and passed ids."""
    codes = frozenset(codes)
    d = w.D + delay
    if d > MAX_DELAY:            # CS ruling 31: saturate, and the delay becomes a floor
        d, floor = MAX_DELAY, True
    return Way(w.K, d, w.M, w.U | codes, w.floor or floor, w.passed | frozenset(passed),
               _merge_at(w.at, {c: frozenset([at_id]) for c in codes}))


def _doubt(codes, node_id, at=None):
    codes = frozenset(codes)
    return Way(U=codes, passed={node_id}, at=at or {c: frozenset([node_id]) for c in codes})


def _passed_rank(passed):
    """CS 4.6: a set without `#hatch` first, then fewer ids, then sorted ids joined by commas."""
    return (any(x.endswith("#hatch") for x in passed), len(passed), ",".join(sorted(passed)))


def _put(ws, w):
    """Add a way to a way dict (key -> Way). Equal ways are one way; floor is or-ed; one passed set is kept."""
    old = ws.get(w.key)
    if old is None:
        ws[w.key] = w
        return
    keep = w if _passed_rank(w.passed) < _passed_rank(old.passed) else old
    ws[w.key] = Way(w.K, w.D, w.M, w.U, old.floor or w.floor, keep.passed, keep.at)


def _dominates(a, b):
    return a.K <= b.K and a.D <= b.D and a.M <= b.M and a.U <= b.U and a.key != b.key


def _undominated(ws):
    # A dominator never sorts after what it dominates under this key, so one pass against the kept ways suffices.
    # ponytail: O(n * kept); fine for the sizes the safety cap allows.
    kept = []
    for w in sorted(ws.values(), key=lambda w: (len(w.K), w.D, len(w.M), len(w.U))):
        if not any(_dominates(k, w) for k in kept):
            kept.append(w)
    return {w.key: w for w in kept}


CAP_KEY = (frozenset(), 0, frozenset(), frozenset([CAP]))


class _Ctx:
    def __init__(self, g, count_default, case_file, spec=None):
        self.count_default, self.case_file = count_default, case_file
        self.spec = spec or _graph.load_spec()
        self.nodes = {n["id"]: n for n in g["nodes"]}
        self.edges = {e["id"]: e for e in g["edges"]}
        self.froms = {e["from"] for e in g["edges"]}
        self.positions = {}
        for n in g["nodes"]:
            for f in LIST_FIELDS:
                v = n.get(f)
                for m in (v if isinstance(v, list) else [v] if isinstance(v, str) else []):
                    self.positions.setdefault(m, set()).add((n["id"], f))
        self.into, self.roles, self.audited, self.p_sets = {}, {}, set(), set()
        for e in sorted(g["edges"], key=lambda e: e["id"]):
            items = e.get("evidence", [])
            pos = [x for x in items if x.get("kind") in _graph._POSITIVE and self._fits(x, e)]
            # CS 2.1: a condition counts only when a fitting code-hash or auditor item backs it;
            # a merely stated one is read as no condition, or a one-key route could be hidden.
            conditional = e.get("condition") is not None and any(x["kind"] in ("code-hash", "auditor") for x in pos)
            if any(x.get("kind") == "role-check" for x in items):
                enters = e["status"] == "established" and not conditional
                self.roles.setdefault(e["to"], []).append((e["power"], e["power_basis"] if enters else "default"))
            regs = sorted({(x["registry"], x["registry_power"]) for x in pos if x["kind"] == "registry-link"})
            self.p_sets.update(regs)
            if e["power"] == "grant-roles" and any(x["kind"] == "auditor" for x in pos):
                self.audited.add(e["to"])
            if e["status"] != "established" or conditional:
                continue
            srcs = [("P",) + r for r in regs]
            if any(x["kind"] != "registry-link" for x in pos):
                srcs.append(("A", e["from"]))
            codes = set()
            if e["power_basis"] == "default" and not count_default:
                codes.add(PNE)                                                    # CS 4.2
            walls = [e["to"]] if self.nodes[e["from"]]["kind"] == "module" and \
                self.nodes[e["to"]]["kind"] == "multisig" else []
            walls += [x.get("enabled_on") for x in pos if x["kind"] == "code-hash"
                      and self.nodes.get(x.get("at"), {}).get("kind") == "module"]
            if any(self._mgs(w) == "not-analysed" for w in walls):
                codes.add(GNA)                                                    # CS 4.2 module-guard doubt
            self.into.setdefault(e["to"], []).append((e, srcs, frozenset(codes)))
        for n in g["nodes"]:
            self.roles.setdefault(n["id"], []).extend((r["power"], r["power_basis"]) for r in n.get("roles", []))
        self.sids = [("A", i) for i in sorted(self.nodes)] + [("P", c, q) for c, q in sorted(self.p_sets)]

    def _mgs(self, w):
        n = self.nodes.get(w, {})
        if n.get("kind") == "multisig" and n.get("status") == "not-resolved" and "module_guard_status" not in n:
            return "not-analysed"                                                 # CS ruling 26
        return n.get("module_guard_status")

    def _fits(self, x, e):
        return _graph._fits(x, e, self.nodes, self.spec, self.case_file)

    def cls(self, i):
        return self.nodes.get(i, {}).get("class", "not-seen")

    def order(self, w):
        """CS 4.5."""
        classes = [self.cls(k) for k in w.K]
        return (len(w.K), w.D, -classes.count("visible"), -classes.count("probably-visible"),
                ",".join(sorted(w.K)), ",".join(sorted(w.M)), w.floor, ",".join(sorted(w.U)))

    # ------------------------------------------------------------ CS 1.2 implication
    def implies(self, t, p):
        """None when grant-roles on t does not give p; else the doubt codes the way gets."""
        n = self.nodes[t]
        if n["kind"] == "timelock":
            return None
        doubt = frozenset() if self.count_default else frozenset([PNE])
        bases = [b for pw, b in self.roles.get(t, []) if pw == p]
        if bases:
            return frozenset() if any(b != "default" for b in bases) else doubt
        swept = n.get("roles_swept", False) is True
        if self.count_default and t not in self.audited:
            swept = False
        return None if swept else doubt

    # ------------------------------------------------------------ sets
    def src(self, srcs, cur):
        out = []
        for s in srcs:
            out.extend(cur[s].values())
        return out

    def finalize(self, ws, nid):
        """The four steps of CS 4.1."""
        ws = _undominated(ws)
        aside = ws.pop(CAP_KEY, None)
        dropped = len(ws) > WAY_CAP
        if dropped:
            ws = {w.key: w for w in sorted(ws.values(), key=self.order)[:WAY_CAP]}
        if aside is not None or dropped:
            ws[CAP_KEY] = aside or _doubt([CAP], nid)
        return _undominated(ws)

    def compute(self, sid, cur):
        ws = {}
        for w in (self.a_ways(sid[1], cur) if sid[0] == "A" else self.p_ways(sid[1], sid[2], cur)):
            _put(ws, w)
        return self.finalize(ws, sid[1])

    def in_ways(self, x, cur):
        """IN(X), or IN'(X) on a timelock (CS 4.3)."""
        n, out = self.nodes[x], []
        tl = n["kind"] == "timelock"
        for e, srcs, codes in self.into.get(x, []):
            extra = []
            if e["power"] in ("acts-as", "upgrade"):
                doubts = [frozenset()]
            elif e["power"] == "grant-roles":
                if tl:
                    doubts, extra = [frozenset()], [self._tl_delay(n)]
                else:
                    doubts = [d for d in (self.implies(x, "acts-as"), self.implies(x, "upgrade")) if d is not None]
            else:
                continue
            for w in self.src(srcs, cur):
                for d in doubts:
                    v = _extend(w, e["delay_seconds"], e["delay_is_floor"], codes, e["to"], (e["id"], x))
                    v = _extend(v, codes=d, at_id=x)
                    for s, f in extra:
                        v = _extend(v, s, f)
                    out.append(v)
        for gp in n.get("gated_powers", []):
            w = _doubt([gp["code"]], x)
            if gp["power"] in ("acts-as", "upgrade"):
                out.append(w)
            elif gp["power"] == "grant-roles":
                if tl:
                    out.append(_extend(w, *self._tl_delay(n)))
                elif self.implies(x, "acts-as") is not None or self.implies(x, "upgrade") is not None:
                    out.append(w)
        return out

    @staticmethod
    def _tl_delay(n):
        """CS ruling 25: a missing delay field gives delay 0 with floor."""
        if "delay_seconds" in n and "delay_is_floor" in n:
            return n["delay_seconds"], n["delay_is_floor"]
        return 0, True

    def a_ways(self, x, cur):
        n = self.nodes[x]
        kind = n["kind"]
        if kind == "program":
            return [_doubt({"unknown-interface"} | {r["code"] for r in n["reasons"]}, x)]
        out = []
        if n["status"] == "not-resolved":
            at = {}
            for r in n["reasons"]:
                at[r["code"]] = at.get(r["code"], frozenset()) | {r.get("at", x)}
            out.append(_doubt(at, x, at))
            if not all(f in n for f in self.reads(n)):
                return out + ([] if kind == "account" else self.in_ways(x, cur))   # CS ruling 25: IN(X) stays
        if kind == "account":
            out.append(Way(K={x}, passed={x}))
        elif kind == "token-vote":
            out += [Way(M={"tv"}, passed={x})] + self.in_ways(x, cur)
        elif kind in ("multisig", "quorum"):
            out += self.m_ways(x, cur) + self.in_ways(x, cur)
        elif kind == "timelock":
            out += self.t_ways(x, cur) + self.in_ways(x, cur)
        elif kind == "pq-gate":
            out += self.g_ways(x, cur) + self.in_ways(x, cur)
        else:
            out += self.in_ways(x, cur)
        return out

    @staticmethod
    def reads(n):
        kind = n["kind"]
        if kind == "multisig":
            return ("threshold", "members", "members_complete", "guard_status", "rule_basis")
        if kind == "quorum":
            return ("rule", "members", "members_complete", "rule_basis") + \
                (("threshold",) if n.get("rule") != "all-of" else ())
        if kind == "timelock":
            return ("delay_seconds", "delay_is_floor", "proposers", "executors", "open_execution", "roles_complete",
                    "flavour") + (("admins",) if n.get("flavour") == "compound" else ())
        if kind == "pq-gate":
            return ("threshold", "classical", "hatch_delay_seconds")
        return ()

    def m_ways(self, x, cur):
        """M(X), CS 4.3."""
        n = self.nodes[x]
        members = list(dict.fromkeys(n["members"]))
        all_of = n["kind"] == "quorum" and n["rule"] == "all-of"
        k = len(members) if all_of else n["threshold"]
        groups, rest = {}, []
        for m in members:
            mn = self.nodes[m]
            if mn["kind"] == "account" and mn["status"] != "not-resolved":
                ck = ("alone", m) if m in self.froms else ("pos", frozenset(self.positions.get(m, ())))
                groups.setdefault(ck, []).append(m)
            else:
                rest.append(m)
        groups = sorted((sorted(g, key=lambda i: (CLASS_RANK.get(self.cls(i), 2), i)) for g in groups.values()),
                        key=lambda g: g[0])
        rways = [(m, sorted(cur[("A", m)].values(), key=self.order)) for m in rest]
        rways = [(m, ws) for m, ws in rways if ws]
        poly = [1]
        for g in groups:
            new = [0] * (len(poly) + len(g))
            for i, c in enumerate(poly):
                for j in range(len(g) + 1):
                    new[i + j] += c
            poly = new
        esym = [1]
        for _, ws in rways:
            esym = [a + (esym[j - 1] * len(ws) if j else 0) for j, a in enumerate(esym + [0])]
        big_n = sum(poly[j] * esym[k - j] for j in range(len(poly)) if 0 <= k - j < len(esym))
        out = []
        if big_n > SAFETY_CAP:
            firsts = [(Way(K={m}, passed={m}), m) for g in groups for m in g] + [(ws[0], m) for m, ws in rways]
            firsts.sort(key=lambda p: (self.order(p[0]), p[1]))
            out = [_extend(_join(*[w for w, _ in firsts[:k]]), passed=(x,)), _doubt([CAP], x)]
        elif big_n:
            for counts, s in self._counts(groups, k, len(rways)):
                accs = [m for g, c in zip(groups, counts) for m in g[:c]]
                base = Way(K=accs, passed=accs)
                for subset in itertools.combinations(rways, s):
                    for pick in itertools.product(*[ws for _, ws in subset]):
                        out.append(_extend(_join(base, *pick), passed=(x,)))
        if n["members_complete"] is False:
            unlisted = _doubt([MNE], x)
            out = [unlisted] if all_of else out + [unlisted]
        if n["kind"] == "multisig" and n["guard_status"] == "not-analysed":
            out = [_extend(w, codes=[GNA], at_id=x) for w in out]
        return out

    @staticmethod
    def _counts(groups, k, nrest):
        """Every (c1..cq) with 0 <= ci <= |Ci| and k - sum(c) in [0, nrest], with that remainder."""
        def rec(i, left):
            if i == len(groups):
                if left <= nrest:
                    yield (), left
                return
            if left > nrest + sum(len(g) for g in groups[i:]):
                return
            for c in range(min(len(groups[i]), left) + 1):
                for tail, s in rec(i + 1, left - c):
                    yield (c,) + tail, s
        return rec(0, k)

    def t_ways(self, x, cur):
        """T(X), CS 4.3."""
        n = self.nodes[x]
        if n["flavour"] == "compound":
            props = execs = n["admins"][:1]
            open_ex = False
        else:
            props, execs, open_ex = n["proposers"], n["executors"], n["open_execution"]
        out = []
        for p in props:
            for wp in cur[("A", p)].values():
                joined = [wp] if open_ex else [_join(wp, we) for e in execs for we in cur[("A", e)].values()]
                out += [_extend(w, n["delay_seconds"], n["delay_is_floor"], passed=(x,)) for w in joined]
        if n["roles_complete"] is False:
            out.append(_extend(_doubt([MNE], x), n["delay_seconds"], n["delay_is_floor"]))
        return out

    def g_ways(self, x, cur):
        """G(X), CS 4.3."""
        n = self.nodes[x]
        if n["threshold"] == 0:
            return []
        c = n["classical"]
        if c is None:
            return [Way(M={"hb"}, passed={x})]
        out = []
        for w in cur[("A", c)].values():
            out.append(Way(w.K, w.D, w.M | {"hb"}, w.U, w.floor, w.passed | {x}, w.at))
            if n["hatch_delay_seconds"] > 0:
                out.append(_extend(w, n["hatch_delay_seconds"], False, passed=(x, x + "#hatch")))
        return out

    def p_ways(self, t, p, cur):
        """P(T, p), CS 4.4, before the four steps."""
        n = self.nodes[t]
        out = list(cur[("A", t)].values())
        if n["kind"] == "program" or p in ("acts-as", "upgrade"):
            return out
        for e, srcs, codes in self.into.get(t, []):
            if e["power"] == p:
                d = frozenset()
            elif e["power"] == "grant-roles":
                d = self.implies(t, p)
                if d is None:
                    continue
            else:
                continue
            for w in self.src(srcs, cur):
                v = _extend(w, e["delay_seconds"], e["delay_is_floor"], codes, e["to"], (e["id"], t))
                out.append(_extend(v, codes=d, at_id=t))
        for gp in n.get("gated_powers", []):
            if gp["power"] == p or (gp["power"] == "grant-roles" and self.implies(t, p) is not None):
                out.append(_doubt([gp["code"]], t))
        if n["kind"] == "timelock" and p == "veto":
            for c in n.get("cancellers", []):
                out += list(cur[("A", c)].values())
        return out


def _signature(sets):
    return {sid: {k: (w.floor, w.passed) for k, w in ws.items()} for sid, ws in sets.items()}


def _solve(g, count_default, case_file, bound=None, spec=None):
    """Rounds of CS 4.3 over every A(X) and every registry-link P(C, q). Returns the context with settled sets."""
    ctx = _Ctx(g, count_default, case_file, spec)
    cur = {sid: {} for sid in ctx.sids}
    bound = len(ctx.sids) + 1 if bound is None else bound
    for _ in range(bound):
        new = {sid: ctx.compute(sid, cur) for sid in ctx.sids}
        changed = _signature(new) != _signature(cur)
        cur = new
        if not changed:
            ctx.sets = cur
            return ctx
    raise RoundBoundError("still changing after %d rounds" % bound)


def _p_set(ctx, t, p):
    ws = {}
    for w in ctx.p_ways(t, p, ctx.sets):
        _put(ws, w)
    return ctx.finalize(ws, t)


def _prepare(g, target, case_file, power=None, spec=None):
    if power is not None and power not in POWERS:
        raise ValueError("power: not one of the eleven of CS 1.2 (CS ruling 27)")
    _graph.validate(g, spec, case_file=case_file)
    if target not in {n["id"] for n in g["nodes"]}:
        raise ValueError("target: not a node of the graph")


def _way_out(w):
    return {"keys": sorted(w.K), "delay_seconds": w.D, "marks": sorted(w.M | ({"floor"} if w.floor else set())),
            "reasons": sorted(w.U), "at": {c: sorted(ids) for c, ids in sorted(w.at.items())},
            "passed": sorted(w.passed)}


def ways(graph: dict, target: str, power: str, count_default: bool, *, case_file: bool = False,
         spec: dict | None = None) -> list:
    """Every way of P(target, power) in CS 4.5 order, with its passed set (CS 4.6). `spec` (in every entry point):
    the caller's spec as graph.load_spec gives it, its gate list included; None is the real spec/control."""
    _prepare(graph, target, case_file, power, spec)
    ctx = _solve(graph, count_default, case_file, spec=spec)
    return [_way_out(w) for w in sorted(_p_set(ctx, target, power).values(), key=ctx.order)]


def _by_order(codes):
    return [c for c in REASON_ORDER if c in codes]


def delay_part(seconds: int, floor: bool) -> str:
    """CS 5."""
    if seconds == 0:
        return ""
    t = seconds // 360
    h = "under 0.1" if t == 0 else str(t // 10) if t % 10 == 0 else "%d.%d" % (t // 10, t % 10)
    return " after %s h%s" % (h, " (at least)" if floor else "")


def _count_string(keys, delay, floor):
    return ("1 key" if keys == 1 else "%d keys" % keys) + delay_part(delay, floor)


def display(res: dict) -> str:
    """CS 5 string of a result."""
    st, floor = res["status"], "delay is a floor" in res["flags"]
    if st == "count":
        return _count_string(res["keys"], res["delay_seconds"], floor)
    if st == "at-most":
        return "at most %s; not resolved: %s" % (_count_string(res["keys"], res["delay_seconds"], floor),
                                                 ", ".join(_by_order(res["reasons"])))
    if st == "token-vote":
        return "token vote" + delay_part(res["delay_seconds"], floor)
    if st == "hash-based":
        gate = res["gate"]
        return "hash-based signatures (%d of %d)" % (gate["threshold"], gate["signers"]) + \
            (" with %d keys" % res["keys"] if res["keys"] else "") + delay_part(res["delay_seconds"], floor)
    if st == "not-resolved":
        return "not resolved: " + ", ".join(_by_order(res["reasons"]))
    return "no route found"


def display_also(res: dict) -> str | None:
    """Index design 5.3."""
    if not res["also_unresolved"]:
        return None
    return "other routes not resolved: " + ", ".join(_by_order(res["also_unresolved"]))


def _flags_bounds(ctx, w):
    """CS 4.6 `flags` and `bounds` of one way, read with its own passed set."""
    nodes = [ctx.nodes[i] for i in w.passed if i in ctx.nodes]
    edges = [ctx.edges[i] for i in sorted(w.passed) if i in ctx.edges]
    flags = {"delay is a floor": w.floor,
             "rule from verified source": any(m["kind"] in ("multisig", "quorum") and m.get("rule_basis") ==
                                              "source" for m in nodes),
             "hatch": any(i.endswith("#hatch") for i in w.passed),
             "rests on the auditor": any(e["power_basis"] == "auditor" for e in edges)}
    return ([f for f in FLAG_ORDER if flags[f]],
            [{"edge": e["id"], "bound": e["bound"]} for e in edges if e.get("bound") is not None], nodes)


def _marked(ctx, co, chosen):
    """CS 4.6 `marked`: per F ∩ {tv, hb}, the (|K|, D) front of the certain marked ways, the figure's own pair left
    out of its group; the first way by 4.5 for each pair; all in 4.5 order."""
    groups, out = {}, []
    for w in co:                                       # co is in 4.5 order
        groups.setdefault(w.M, []).append(w)
    for ws in groups.values():
        pairs = {(len(w.K), w.D) for w in ws}
        keep = {q for q in pairs if not any(r != q and r[0] <= q[0] and r[1] <= q[1] for r in pairs)}
        if chosen is not None and chosen in ws:
            keep.discard((len(chosen.K), chosen.D))
        out += [next(w for w in ws if (len(w.K), w.D) == q) for q in keep]
    res = []
    for w in sorted(out, key=ctx.order):
        flags, bounds, _ = _flags_bounds(ctx, w)
        classes = [ctx.cls(k) for k in sorted(w.K)]
        res.append({"marks": sorted(w.M), "keys": len(w.K), "delay_seconds": w.D, "key_ids": sorted(w.K),
                    "flags": flags, "bounds": bounds, "visible": classes.count("visible"),
                    "probably_visible": classes.count("probably-visible"), "not_seen": classes.count("not-seen")})
    return res


def _figure(ctx, t, p, pset):
    """CS 4.6. Returns (result fields, chosen way or None)."""
    allw = sorted(pset.values(), key=ctx.order)
    for w in allw:
        if not w.K and not w.M and not w.U:
            raise InvalidWayError("a certain way with no key, no mark and no reason")
    ck = [w for w in allw if not w.U and not w.M]
    co = [w for w in allw if not w.U and w.M]
    un = [w for w in allw if w.U]
    res = {"status": None, "keys": None, "delay_seconds": None, "key_ids": [], "reasons": [], "flags": [],
           "alternatives": [], "marked": [], "also_unresolved": [], "bounds": [], "candidate": None, "gate": None}
    chosen, entered = None, []
    if not allw:
        res["status"] = "none-found"
    elif ck:
        chosen = ck[0]
        entered = [u for u in un if not u.M and (len(u.K) < len(chosen.K) or u.D < chosen.D)]
        res["status"] = "at-most" if entered else "count"
        res["reasons"] = sorted(frozenset().union(*(u.U for u in entered)))
        pairs = {(len(w.K), w.D) for w in ck}
        keep = [q for q in pairs if q != (len(chosen.K), chosen.D) and not any(
            r != q and r[0] <= q[0] and r[1] <= q[1] for r in pairs)]
        for q in keep:
            res["alternatives"].append(next(w for w in ck if (len(w.K), w.D) == q))
        res["alternatives"] = [{"keys": len(w.K), "delay_seconds": w.D, "key_ids": sorted(w.K)}
                               for w in sorted(res["alternatives"], key=ctx.order)]
    elif [w for w in co if w.M == {"tv"}]:
        chosen = [w for w in co if w.M == {"tv"}][0]
        res["status"] = "token-vote"
    elif [w for w in co if "hb" in w.M]:
        chosen = [w for w in co if "hb" in w.M][0]
        res["status"] = "hash-based"
    else:
        res["status"] = "not-resolved"
        entered = un
        res["reasons"] = sorted(frozenset().union(*(u.U for u in un)))
        cand = next((u for u in un if u.K or u.M), None)
        if cand is not None:
            res["candidate"] = {"keys": len(cand.K), "delay_seconds": cand.D, "key_ids": sorted(cand.K),
                                "marks": sorted(cand.M)}
    if res["status"] != "not-resolved":
        res["also_unresolved"] = sorted(frozenset().union(*(u.U for u in un if u not in entered)))
    if chosen is not None:
        if res["status"] != "token-vote":
            res["keys"], res["key_ids"] = len(chosen.K), sorted(chosen.K)
        res["delay_seconds"] = chosen.D
        res["flags"], res["bounds"], nodes = _flags_bounds(ctx, chosen)
        if res["status"] == "hash-based":
            gate = min((m for m in nodes if m["kind"] == "pq-gate"), key=lambda m: m["id"])
            res["gate"] = {"threshold": gate["threshold"], "signers": gate["signers"]}
    res["marked"] = _marked(ctx, co, chosen)
    classes = [ctx.cls(k) for k in res["key_ids"]]
    res.update(visible=classes.count("visible"), probably_visible=classes.count("probably-visible"),
               not_seen=classes.count("not-seen"))
    return res, chosen


def _vetoable_by(ctx, chosen):
    if chosen is None:
        return []
    out = set()
    on_way = {i for i in chosen.passed if i in ctx.nodes}
    for e in ctx.edges.values():
        if e["power"] == "veto" and e["status"] == "established" and e["to"] in on_way:
            out.add((e["from"], repr(sorted((e.get("bound") or {}).items())), e["id"]))
    for i in on_way:
        if ctx.nodes[i]["kind"] == "timelock":
            for c in ctx.nodes[i].get("cancellers", []):
                out.add((c, "", None))
    return [{"node": c, "bound": ctx.edges[eid]["bound"] if eid else None} for c, _, eid in sorted(out, key=str)]


def _result(ctx, t, p):
    res, chosen = _figure(ctx, t, p, _p_set(ctx, t, p))
    res = dict({"power": p}, **res)
    res["display"] = display(res)
    res["display_also"] = display_also(res)
    res["route_edges"] = sorted(i for i in chosen.passed if i in ctx.edges) if chosen is not None else []
    res["vetoable_by"] = _vetoable_by(ctx, chosen)
    return res, chosen


def result(graph: dict, target: str, power: str, count_default: bool, *, case_file: bool = False,
           spec: dict | None = None) -> dict:
    """The per-power result object (CS 4.6 under CS 8 names, plus index design 5.3 fields)."""
    _prepare(graph, target, case_file, power, spec)
    return _result(_solve(graph, count_default, case_file, spec=spec), target, power)[0]


_GROUP = {"count": 0, "at-most": 0, "token-vote": 1, "hash-based": 2, "not-resolved": 3, "none-found": 4}


def results(graph: dict, target: str, count_default: bool, *, case_file: bool = False,
            spec: dict | None = None) -> dict:
    """Every power's result and the two headline powers (CS 4.7)."""
    _prepare(graph, target, case_file, spec=spec)
    ctx = _solve(graph, count_default, case_file, spec=spec)
    got = {p: _result(ctx, target, p) for p in POWERS}

    def rank(p):
        res, w = got[p]
        g = _GROUP[res["status"]]
        return (g, ctx.order(w) if g < 3 else (), 0 if res["status"] == "at-most" else 1, POWERS.index(p))

    return {"powers": {p: got[p][0] for p in POWERS}, "headline_full": min(FULL, key=rank),
            "headline_limited": min(LIMITED, key=rank)}
