# Control spec, version `control-1`

Written 6 December 2026 with AI models for the project (see "How this was made" in `README.md`), after two independent reads by AI workers found that two earlier designs (a statement design and an index design) each defined the control graph and the key-count rules, differently and incompletely.

This document is the only place where these are defined:

1. the vocabulary (node kinds, powers, evidence kinds, reason codes);
2. the graph schema (nodes and edges);
3. when a power counts as established;
4. the route rules: how "how many keys, after what delay" is computed from a graph;
5. the fixed display strings.

Other designs of the project (not released) cite sections here and do not restate them. Where one of them disagrees with this document, this document wins. Where the lists' entries come from is in `PROVENANCE.md`; how the lists and cases were built is in section 9.

What stays in the product designs: how a statement proves each piece of evidence offline from proof files; how the scanner discovers a graph, the review of every row, and publication; the gate contract and what its route tool reports. Those designs are not released.

Terms: MUST, MUST NOT and MAY are used as in RFC 2119. All ids are exact lower-case strings. All addresses are CAIP-10, lower-case hex for EVM chains (`eip155:1:0xabc…`).

---

## 1. Vocabulary

### 1.1 Node kinds

| `kind` | What it is | Kind-specific fields (all required unless marked) |
|---|---|---|
| `account` | An address with no code, or with an EIP-7702 delegation marker. One elliptic-curve key | `class` (section 1.5), `delegate` (address or null). An account whose `delegate` is not null MUST be `not-resolved` with `unknown-interface` (`at` = the delegate) unless the delegate's code hash is in the module catalogue: code an account delegates to may let others act for it. An account is never the `to` of an edge and carries no `gated_powers`; a graph that breaks this is invalid (what can act for an account is its delegate, which this row covers) |
| `contract` | Any contract not covered by a kind below | `proxy` (null or an object with any keys; shown, read by no rule; what goes in it is the products' own); `roles`: list of {`role`, `power`, `power_basis`, `evidence`}, where `role` is the 32-byte id as `0x` + 64 lower-case hex where the contract uses ids and otherwise the name its getter uses, `power_basis` is `simulated`, `standard` or `default` (never `auditor`: an auditor backs the whole list, section 1.2), and `evidence` is a list of items as on an edge; `roles_swept` bool (every kind that can be the target of a `grant-roles` edge carries these two) |
| `multisig` | An on-chain k-of-n wallet (Safe, legacy multisig, BitGo-style wallet) | `threshold` int ≥ 1; `members` list of node ids; `members_complete` bool; `guard` node id or null; `guard_status`: `none` \| `analysed` \| `not-analysed`; `module_guard_status`: the same three values (a Safe 1.5 module guard; `none` where the wallet has no such thing); `rule_basis`: `read` \| `source`; `flavour` string. `guard` is null exactly when `guard_status` is `none`. `flavour` is a flavour id of `node-reads.json` for the kind, recomputed from its recogniser; no rule reads it |
| `quorum` | A k-of-n or all-of rule over parties that is not a wallet: a council counting member wallets, an oracle committee, a merchant plus a custodian, a bridge's guardian set | `rule`: `k-of-n` \| `all-of`; `threshold` int ≥ 1 (for `all-of` it equals the number of listed members, and no rule reads it); `members`; `members_complete`; `rule_basis`: `read` \| `source` |
| `timelock` | A contract that delays what it executes | `delay_seconds` int ≥ 0; `delay_is_floor` bool; `proposers`, `executors`, `admins`, `cancellers`: lists of node ids; `open_execution` bool; `roles_complete` bool; `flavour` string: a flavour id of `node-reads.json` for the kind, recomputed from its recogniser (`compound-unidentified` for a Compound look-alike whose code is not listed); `compound` is the only value a rule reads (4.3) |
| `token-vote` | A governor decided by a token vote. Never resolved into keys | `token` address; `quorum_votes` decimal string or null; `voting_period_seconds` int or null (all three required; no rule reads them) |
| `module` | A contract enabled as a module on a multisig | `module_type`: an id from the module catalogue (section 3.4) or `unknown` |
| `guard` | A transaction guard or module guard of a multisig | — |
| `pq-gate` | A gate contract of the project (design not released): acts on k-of-n hash-based signatures | `logic` address (shown; no rule reads it); `classical` node id or null; `threshold` int and `signers` int with 0 ≤ `threshold` ≤ `signers` (0 only for a clone never initialised); `hatch_delay_seconds` int (0 = no hatch) |
| `program` | A non-EVM program (Solana). Reserved; no route rules in `control-1` | — |

Common fields of every node: `id` (CAIP-10), `kind`, `status`: `resolved` \| `not-resolved`, `reasons` (a list of objects `{"code": …}`; each MAY also hold `at`, a node id or an address, and one with code `disputed` MUST hold `source`, a URL; empty when resolved; section 1.4 says which codes may appear), `gated_powers` (a list of {`power`, `code`}, section 2.2; a node without the field is read as an empty list), `label` (string or null; never used in any computation).

`rule_basis` = `source` means the rule or threshold of a quorum, or the threshold of a multisig whose threshold is a constant in its code, was read from verified source code whose compiled bytecode match was recorded, because no getter exposes it. Members MUST always be proven by reads; only the rule and threshold may come from source. The `source-code` item that supports it is held in the node field `rule_evidence` (a list of evidence items), which a node with `rule_basis` = `source` MUST carry. A node with `rule_basis` = `read` has no `rule_evidence`, or an empty one; the two are read alike.

### 1.2 Powers

| Group | `power` | Display label | Meaning |
|---|---|---|---|
| full | `acts-as` | act as | make the controlled node execute arbitrary calls |
| full | `upgrade` | upgrade | replace the contract's code |
| full | `move-funds` | move funds | transfer assets the contract holds |
| full | `mint` | mint | create the contract's token |
| full | `grant-roles` | grant roles | give or take roles on the contract |
| limited | `pause` | pause | stop some or all functions |
| limited | `freeze` | freeze or blacklist | stop named accounts |
| limited | `veto` | veto or cancel | stop a queued action |
| limited | `rate-limit` | rate limit | cap or throttle flows |
| limited | `parameter` | parameter | change settings that are none of the above |
| limited | `other-limited` | other | anything else; named in `via` |

There is no membership power. Members of a multisig, quorum or timelock role are fields on the node.

**Implication** (on the same controlled node T): `acts-as` and `upgrade` each imply every power. `grant-roles` implies the powers of the roles of T. The roles of T are: every edge into T that has a `role-check` evidence item (one such item is enough), with that edge's power and `power_basis`; and every entry of T's `roles` field, which lists each role found to guard a function of T, with that function's power and the basis it was found by, whether or not anyone holds the role today (a role nobody holds can be granted by its admin). A way that uses the implication for a power p stands exactly as a holder of the role would: it gets no reason when some role of T shows p with a basis other than `default`, and when p is shown only with basis `default` it gets `power-not-established` in U unless `count_default` is true (as in 4.2). So an admin who can grant a role is never more certain than the role's own holder. If `roles_swept` is true, the roles are all known and `grant-roles` implies no other power. If `roles_swept` is false, they are not: `grant-roles` also implies every power that no role shows, as a default, with `power-not-established` unless `count_default` is true. `roles_swept` MAY be true only when every function of T, in every implementation or facet in use at the block, was examined and found either open to anyone or guarded by something identified (a role in `roles`, a controller that has its own edge, T itself); one function whose guard was not identified, or one implementation not examined, makes it false. A node that lacks the two fields is read as `roles` empty and `roles_swept` false. When `count_default` is true (a statement) a `roles` list narrows what an admin can do, so it is believed only when a `grant-roles` edge into T carries a positive `auditor` evidence item (an auditor item on any other edge into T does not back the list); otherwise `roles_swept` is read as false and `grant-roles` counts for every power. A holder cannot shrink an admin's reach by listing fewer roles. Where a role of T shows `acts-as` or `upgrade`, its admin reaches every power through it; no rule is needed here, because section 4.4 counts the ways to make T act for every power. On a `timelock`, `grant-roles` implies no power by this paragraph: what a role admin of a timelock can do is counted by IN′ (4.3), with the timelock's delay. Nothing else implies anything.

### 1.3 Evidence kinds

An evidence item is `{"kind": …, …}`. An edge is **established** when it has at least one item that is positive by this table.

| `kind` | Fields | Positive when |
|---|---|---|
| `slot` | `at` node id, `slot` (name from the slot list or 32-byte hex), `value` | the storage word at the block holds the controller's address, and the slot is in the slot list (section 3.1) |
| `getter` | `at`, `signature`, `value` | a zero-argument view on `at` returns the controller's address, and the signature is in the probe list |
| `role-check` | `at`, `role` (name or 32-byte id), `signature` | `hasRole(role, controller)` or a listed membership function returns true |
| `simulated-call` | `at`, `signature`, `args`, `from`, `contrast_from` | section 2.2 |
| `event-log` | `at`, `event`, `tx`, `log_index` | the log exists in a proven receipt and no later log of the listed revoking event exists up to the block; coverage from the contract's creation block is recorded |
| `registry-link` | `at` (the obeying contract), `getter`, `registry`, `registry_power` | the getter on `at` returns the registry's address, the pair (getter, the edge's power) is in the registry-link list (section 3.3), and `registry_power` is the dictionary's power of that entry's function on the registry. The route rules read `registry_power` from the item and never open a list |
| `code-hash` | `at`, `hash`, `catalogue_id`; for a module entry also `enabled_on`, the node id of the multisig the module is enabled on (4.2 reads it) | the code hash of `at` equals an entry of the module catalogue or the gate list (sections 3.4, 3.5); and, for a module entry, `enabled_on` is a `multisig` node whose module check, as the probe list gives it for the wallet's interface (a Safe's `isModuleEnabled(address)`, or `at` being in the list its modules getter returns, which is how the scanner finds it), confirms `at` at the block. A wallet with no module check, or a module that is deployed and not enabled, never makes the item positive |
| `source-code` | `at`, `url`, `bytecode_match` bool | never positive for an edge. With `bytecode_match` = true it supports `rule_basis` = `source` on a quorum or a multisig, and is held in that node's `rule_evidence` (section 1.1), not on an edge |
| `auditor` | `signer`, `text` | statements only: an auditor's signed assertion. Never used by the index |
| `documentation` | `url` | never positive |

An edge whose only items are not positive has `status` = `asserted`. Asserted edges are shown and MUST NOT enter the route rules. `status` is computed from the items by whoever checks the graph; a file whose stored `status` differs from the computed one is invalid.

### 1.4 Reason codes for "not resolved"

`members-not-enumerable`, `unknown-interface`, `module-not-analysed`, `guard-not-analysed`, `power-not-established`, `rule-not-established`, `depth-limit`, `search-cap`, `outside-chains-read`, `read-failed`, `disputed`.

Each is a fixed string. In a node's `reasons` it is the `code` of an object shaped as section 1.1 says (`at`; `source` for `disputed`). No free text.

**Where each reason comes from.** Seven codes are node reasons: a `not-resolved` node carries at least one of them, and its doubt enters through the first row of the table in 4.3. Four are never node reasons: a rule adds them to ways, and the node they concern stays `resolved`. One of those four in a node's `reasons` makes the graph invalid.

| Code | Node reason | Set when |
|---|---|---|
| `module-not-analysed` | yes | a `module` node with `module_type` = `unknown`: it MUST be `not-resolved` with this reason. A catalogued module is `resolved`; also a Safe-flavour multisig of version 1.3.0, 1.4.1 or 1.5.0 that is a member of a multisig or quorum and whose fallback handler is non-zero and not in `known-fallback-handlers` (`node-reads.json`) |
| `unknown-interface` | yes | a `program`; an `account` whose delegate is not catalogued (1.1); a node whose kind's reads did not answer, as `node-reads.json` says (a field unsettled, code identity failed, or the kind ambiguous) |
| `rule-not-established` | yes | a `multisig` or `quorum` whose threshold or rule is given neither by a getter nor by verified source |
| `depth-limit` | yes | discovery stopped at this node |
| `outside-chains-read` | yes | the node is on a chain that was not read |
| `read-failed` | yes | a read the node needs failed |
| `disputed` | yes | an override (section 6) |
| `guard-not-analysed` | no | 4.3, from `guard_status`; 4.2, from `module_guard_status`. A multisig whose guard was not analysed is `resolved` |
| `members-not-enumerable` | no | 4.3, the unlisted way of `members_complete` or `roles_complete` false; a `gated_powers` entry (2.2) |
| `power-not-established` | no | 4.2 (a `default` edge), 1.2 (the implication), 4.4 (`gated_powers`) |
| `search-cap` | no | 4.1 and 4.3, the cap ways |

When a node is not resolved is for the products to say (the index's discovery rules, the statement's node checks). This section fixes which codes they may use and what each does.

### 1.5 Account classes

`visible` (the key is on a chain that was read), `probably-visible` (inferred, for example an owner of a multisig that has executed with a threshold that needs it), `not-seen` (no key found on any chain read). The list of chains read is part of every result. `not-seen` is never called safe. How a class is established is the products' business (the statement's visible-key rules, the index's account rules); an account with none established is `not-seen`. The route rules read the class in two places only: the order of 4.5 and the counts of 4.6.

---

## 2. Graph schema and when a power is established

### 2.1 Edge

| Field | Type | Meaning |
|---|---|---|
| `from` | node id | the controller |
| `to` | node id | the controlled node |
| `power` | section 1.2 | |
| `via` | list of strings | how, as read (role names, getters, function signatures). Not part of the edge's identity. For `other-limited` it MUST be non-empty: its entries are the name the power is shown by |
| `delay_seconds` | int ≥ 0 | a delay this edge adds, other than a timelock's own delay (a pending-owner wait, an upgrade-delay slot). A timelock's delay is on the timelock node, never on an edge |
| `delay_is_floor` | bool | true when the real delay may be longer |
| `condition` | null or `{"kind": "inactivity"\|"emergency"\|"other", "seconds": int or null}` | a conditional edge. Shown; MUST NOT enter the route rules |
| `bound` | null or `{"kind": "amount"\|"duration"\|"other", "value": decimal string or null, "unit": string or null}` | a limit on the power. Shown; never changes a count |
| `power_basis` | `simulated` \| `standard` \| `default` \| `auditor` | section 2.3 |
| `evidence` | list | section 1.3 |
| `status` | `established` \| `asserted` | section 1.3 |

**Conditions must be established too.** An edge MAY carry a `condition` only when the condition comes from a catalogue entry (section 3.4) or, in a statement, from an `auditor` item. An edge whose condition is merely stated is treated as unconditional and enters the route rules. Otherwise a one-key route could be hidden by calling it conditional.

**Identity.** An edge is identified by (`from`, `to`, `power`). Two reads that give the same triple are one edge with merged `via` and `evidence`. `id` = `e-` + first 12 hex of SHA-256 of `from|to|power`.

### 2.2 The simulated call

A `simulated-call` item is positive when all hold, at the stated block:

1. The call `signature(args)` on `at`, sent from `from` (the controller), does not revert, and if the function returns a single `bool`, returns true.
2. The same call sent from `contrast_from` reverts, or returns false. `contrast_from` is `0x000000000000000000000000000000000000dEaD` unless that address is itself a controller of `at`; then it is `0x00000000000000000000000000000000DeaDBeef`.
3. `signature` is in the power dictionary (section 3.2), and `args` are the dictionary's template for it.

If both calls revert, the dictionary's alternates for the same power are tried in order (for example `unpause()` after `pause()`). If none separates the two senders, the result is no evidence for that controller, and nothing more. No state override is used.

**Gated powers.** Whoever builds a graph MAY record on a node T powers that someone unknown may hold. `gated_powers` is a list of {`power`, `code`}. `code` is `power-not-established` when a dictionary function for that power on T reverts from the contrast sender and passes from no controller that was tried. It is `members-not-enumerable` when holders were found but the holders of the role or membership that guards the power could not be read to the end (a role with no enumeration, a mapping). Either way the entry stands for a holder nobody found: sections 4.3 and 4.4 count it as an entering edge of that power whose only way is the doubt (∅, 0, ∅, {`code`}), for either value of `count_default`. Two rules keep the field honest. The senders tried MUST include T itself and every node named in one of T's list fields or its `classical` (`members`, `proposers`, `executors`, `admins`, `cancellers`): a timelock that is its own admin has no gated `grant-roles`. And a power that T's own rule in 4.3 already counts is never recorded as gated: a wallet's execute function needs its members' signatures, not a particular sender, and that is M(X); the same holds for a timelock's schedule and execute functions, a gate's execute function and a token vote's. The index fills the field. A statement's graph carries only the `members-not-enumerable` entries `node-reads.json` gives; the statement verifier recomputes them and records no `power-not-established` entry (section 7).

A simulated call proves the power the dictionary gives for that function, and nothing wider.

### 2.3 What a link proves about power

| `power_basis` | When | Power |
|---|---|---|
| `simulated` | a positive `simulated-call` | the dictionary's power for the function |
| `standard` | the meaning is fixed by a standard: EIP-1967 admin and beacon slots (`upgrade`); an enabled module of unknown type on a multisig (`acts-as`); a catalogued module or the gate, by `code-hash` (the catalogue's edges); a `registry-link` (the list's power) | as stated |
| `default` | a `getter` or `role-check` in the probe list with no positive simulated call | the probe list's default power for it, which is the widest plausible one |
| `auditor` | statements only | as asserted |

Ownership transfer (`transferOwnership` and the like) is not a power by itself. An owner has the powers its own simulated calls show.

**Probe completeness.** For every hit of the probe list (a getter, role or membership function that returns or confirms a controller C for a node T), the graph MUST contain an edge C → T at the probe's default power or a wider one. Edges are per power (2.1), so one pair can have several. The edge at the default power has basis `default` unless a positive simulated call or a standard establishes that same power for the pair; then it has that basis. A simulated call that shows another, narrower power makes a second edge with basis `simulated` and leaves the default edge as it is, basis `default`: simulated calls add powers, and never remove or strengthen the default edge. In a statement an `auditor` item MAY replace the default edge by an edge at a narrower power with basis `auditor`; it is the only thing that may narrow a default. A graph that lists a probe-found controller only at a narrower power, without that, is invalid. Where the items of one edge support more than one basis for its power, `power_basis` is the first of `simulated`, `standard`, `auditor`, `default` that they support.

**Probes on an account.** A hit where T is an `account` (an account with delegated code can answer a probe) makes no edge: no edge enters an account (1.1). Such an account is `not-resolved` unless its delegate is catalogued, and that doubt is what stands for whoever the probe named.

**Field probes.** A hit whose holder is recorded in a field of T that the rule for T's kind reads (`members`, `proposers`, `executors`, `cancellers`, `classical`, and the `admins` entry of a Compound-style timelock) satisfies completeness through that field and produces no edge: the rule for T's kind already counts the holder, with T's threshold or delay, and an extra `acts-as` edge would let it skip them. A role admin of any other timelock is listed in `admins` and also has its `grant-roles` edge, because IN′ (4.3) counts it through that edge. `probes.json` marks every probe as a field probe or an edge probe.

**The one difference between the two products.** A statement is a holder speaking about itself, so a `default` edge counts at its default (widest) power: a holder cannot understate by leaving a link unexamined. The index is the lab speaking about others, so a `default` edge is uncertain (section 4.2). The route rules take this as a parameter, `count_default`: true for statements, false for the index.

---

## 3. Lists that are part of the version

These are the data files of this version (where each list's entries come from: `PROVENANCE.md`). Each is closed: an item not in the list is not recognised under `control-1`. A new item means a new version.

1. **Slot list** (`slots.json`): name, slot, power. First content: the storage slots of an earlier statement design (see `PROVENANCE.md`).
2. **Power dictionary and probe list** (`probes.json`): for each getter, role and membership function its default power; for each privileged function its power, argument template and alternates. First content: an earlier statement design merged with an earlier index design (see `PROVENANCE.md`); where they give different powers for the same item: if one implies the other (1.2), that one is the default; otherwise the build settles it from the verified source of a contract that has the item and records that source, and where it cannot, the default is `acts-as`. The file states its item count. The verifier of a statement uses exactly this list and names it in the statement as `probe_set`: `control-1`. The scanner MAY probe more for discovery; anything it finds outside the list is `asserted` until the list has it.
3. **Registry-link list** (`registry-links.json`): (getter on the obeying contract, power conferred, function on the registry that exercises it). First entries: `superchainConfig()` → `pause` by `pause(string)`; `pauserRegistry()` → `pause` by `isPauser(address)` membership. Others are added from an earlier index design's pattern catalogue (not released).
4. **Module catalogue** (`modules.json`): code hash, `module_type`, and the edges that type creates (from which getter on the module, to what, with what power and bound). A catalogue edge runs from the address the entry's getter returns straight to the target the entry names, carries a `code-hash` item for the module, whose `enabled_on` names the multisig the module is enabled on, and does not pass the module node. A module not in the catalogue is `unknown`. The catalogue MAY also hold code that accounts delegate to: an entry with `module_type` = `delegate` and no edges says the code lets nobody but the account's own key act, and an account delegating to it is `resolved` (1.1). The first content has no such entry.
5. **Gate list** (`gates.json`): entries {`chain`, `logic`, `code_hash`, `logic_code_hash`}: `code_hash` is keccak256 of the 45-byte EIP-1167 clone runtime of `logic`, `logic_code_hash` the code hash of the reviewed logic; a node is a gate only when both match at the block. Empty until a gate design is frozen and reviewed.
6. **Node-read list** (`node-reads.json`): recognisers, field reads, enumerations and code lists per kind and flavour. The verifier and the scanner use exactly this list.

---

## 4. Route rules

These rules turn a graph into figures. They are pure functions of the graph and one parameter. Two implementations MUST give identical results; section 8 lists the cases every implementation is tested on.

### 4.1 Ways

A **way** is a tuple (K, D, F, U):

- K: a set of `account` node ids. The elliptic-curve keys that must sign.
- D: an integer, seconds of delay.
- F: a subset of {`tv`, `hb`, `floor`}. `tv`: a token vote is needed. `hb`: hash-based signatures are needed (the way passes a `pq-gate`). `floor`: D is a lower bound.
- U: a set of reason codes. Non-empty means the way is uncertain. U holds codes only. The `at` details of a reason (1.4) are kept beside the way, per code as a sorted set of node ids, the way the passed set is kept; they are shown, and they never enter dominance, the order of 4.5, equality of ways or `also_unresolved`.

**Dominance.** Ways are compared on four things: K, D, F ∩ {`tv`, `hb`} and U. `floor` takes no part. w1 dominates w2 when K1 ⊆ K2, D1 ≤ D2, F1∩{tv,hb} ⊆ F2∩{tv,hb} and U1 ⊆ U2, and at least one of the four differs. Two ways equal on all four are one way; if they differ in `floor`, that way has `floor`.

**A way set** is a set of ways with no member dominated by another. Four steps run in this order, once per round on each A(X) and once on each P(T, p), after the whole rule for that node has been applied (the additions under "Then" in M(X) and T(X) included), never inside a rule: (1) dominated ways are removed; (2) a way equal to the **cap way** (∅, 0, ∅, {`search-cap`}), if the set holds one, is set aside, and if more than 64 ways then remain, they are sorted by the order of 4.5 and the first 64 are kept as they are; (3) the cap way is added if one was set aside or step 2 dropped any way; (4) dominated ways are removed once more. The cap way never counts toward the 64, whether this node's step 3 made it or it arrived from another node, so a set holds at most 65 ways and step 2 is never run on its own output. Only the exact cap way is set aside: one that picked up a delay or a mark on the way here, such as (∅, 3600, ∅, {`search-cap`}), is an ordinary way and takes a place among the 64. In step 4 the cap way can remove kept ways that already carry `search-cap` with no `tv` or `hb`; that is intended, they say nothing the cap way does not. Keeping the first 64 is deterministic and rounds are computed all at once (4.3), so every implementation walks the same sets round by round; where this cap or the safety cap of 4.3 applies inside a cycle (neither is monotone) the iteration may not settle within the bound of 4.3, and then every implementation fails alike. That is a graph to look at by hand, not a result. The kept ways are real: each is a route that exists. The cap way stands for the ways that were dropped and says only that a cheaper one may exist; through 4.6 it turns a count into "at most". With the position classes of 4.3 an ordinary multisig never comes near this; a result that carries `search-cap` is a graph to look at by hand.

**Combining.** join(w1, w2) = (K1 ∪ K2, max(D1, D2), F1 ∪ F2, U1 ∪ U2). add(w, s, floor) = (K, D + s, F ∪ ({`floor`} if floor), U).

### 4.2 Which edges enter

An edge enters the rules when `status` = `established`, `condition` is null or merely stated (section 2.1), and:

- `power_basis` is `simulated`, `standard` or `auditor`: it enters as it is;
- `power_basis` is `default`: with `count_default` = true it enters as it is; with `count_default` = false it enters with `power-not-established` added to U of every way through it.

**Module-guard doubt.** An edge that acts through a module of a multisig W enters with `guard-not-analysed` added to U of every way through it when W's `module_guard_status` = `not-analysed`: a module guard can block what a module does, and one that was not analysed might. Two kinds of edge act through a module: an edge whose `from` is a `module` node and whose `to` is a `multisig` (W is the `to`); and an edge that holds a positive `code-hash` item for a module (W is the item's `enabled_on`), wherever the edge points and whatever other items it holds. No other edge gets this doubt: not the members' own route (that is `guard_status`, 4.3), and not an upgrade through a proxy admin, unless that edge also holds a module's `code-hash` item, in which case the doubt wins (section 7). It is added on top of what the bullets above add, in IN (4.3) and in the edge part (4.4) alike.

### 4.3 A(X): the ways to make node X act

Defined for every node as the least solution of these equations, together with the sets P of 4.4, which the equations use through registry links. Both are computed by rounds. The rounds compute exactly these sets: A(X) for every node, and P(C, q) for every positive `registry-link` item in the graph (C its registry, q its `registry_power`; a pair that occurs twice is one set). Every set starts empty. A round computes every next set from the sets as they stood at the end of the round before, never from a set already updated in the same round, and then runs the four steps of 4.1 on each. The computation stops after the first round that changes no set. A set changes when its ways change, or when the passed set kept for one of its ways changes (4.6). At most S + 1 rounds are run, that last unchanged round included, where S is the number of sets the rounds compute (a way never needs a derivation that visits the same set twice, so S rounds fill every set); an implementation that has run that many and still saw a change MUST fail with an error. The bound is proven for ways. For the passed sets it is not: no graph is known in which a passed set still changes after that many rounds, and if one exists every implementation fails alike rather than report a flag from a set that has not settled. When the rounds have settled, any other P(T, p) that is asked for is one application of 4.4 to the settled sets, followed by the four steps of 4.1; it is not part of the rounds, so what is asked never changes when they stop. Because the solution is a least fixed point, cycles need no special rule. Without the cap the order of evaluation would not matter; the fixed rounds are what make implementations agree, set by set, where the cap applies.

For an entering edge e = (C → X), let src(e) be the ways it starts from: A(C); or, when e has a positive `registry-link` item (such an edge runs from the registry C to the obeying contract X), P(C, q) of 4.4 with q the item's `registry_power`: those who hold the matching power on the registry hold the edge's power on X. An edge that has both a positive `registry-link` item and a positive item of another kind starts from the union of the two.

Let IN(X) = ⋃ over entering edges e whose power is `acts-as` or `upgrade`, or is `grant-roles` and implies `acts-as` or `upgrade` on X by section 1.2, of { add(w, e.delay_seconds, e.delay_is_floor) : w ∈ src(e) }, with 4.2's U applied and, for a way that enters by the implication, the `power-not-established` of section 1.2 where that section adds it. When X is a `timelock`, every entering `grant-roles` edge is in IN(X) once, with 4.2's U and without the implication's doubt: the roles a timelock's admin can grant are the ones that propose and execute, which the delay rule below counts. IN(X) uses the implication, not the literal power: whoever can give itself a role that makes X act, or replaces X's code, can use everything X controls.

Each entry of X's `gated_powers` counts in IN(X), and in the edge part of 4.4, as an entering edge of its power with no delay whose src is the one way (∅, 0, ∅, {its `code`}); 4.2 and the implication's doubt add nothing to it. So an unknown holder of `upgrade` on X puts its doubt on everything X controls.

| Kind of X | A(X) |
|---|---|
| any, with `status` = `not-resolved` | { (∅, 0, ∅, R) }, one way whose U is R, the set of all the codes in X's `reasons` however many, ∪ (set union, not the join of 4.1) the rule for its kind, when every field that rule reads is present on the node; otherwise that one way alone. A field is present when its key exists. A null that section 1.1 allows as a value (`classical`, `guard`, `proxy`, `delegate`) counts as present and keeps its meaning: a not-resolved gate with `classical` = null is still read as phase 2. For an `account` this gives two ways: its own key, and the doubt |
| `account` | { ({X}, 0, ∅, ∅) } |
| `token-vote` | { (∅, 0, {tv}, ∅) } ∪ IN(X) |
| `multisig`, `quorum` | M(X) ∪ IN(X) |
| `timelock` | T(X) ∪ IN′(X) |
| `pq-gate` | G(X) ∪ IN(X) |
| `contract`, `module`, `guard` | IN(X) |
| `program` | { (∅, 0, ∅, {`unknown-interface`} ∪ the codes in X's `reasons`) }: one way, whatever its `status`; the first row adds nothing to it. Edges into a program are shown and enter no rule, and a program carries no `gated_powers` (section 7) |

IN(X) is part of A(X) for every kind but two: an `account` (no edge enters one, 1.1) and a `program`. Whoever can replace a node's code, or make it act directly, can use everything it controls, whatever the node's own rule asks for. So a way that enters a gate or a token vote through IN carries no `hb` or `tv`: it needs neither the hash-based signatures nor the vote. A gate deployed as its design describes has no such edge; the rule is there so that one that has is never read as safer than it is (case 40).

**M(X), members.** Let k = `threshold`, members m1…mn.

*Position classes.* The **positions** of an account are the list entries where its id appears: (node id, field) for each of these fields in the graph, and no others: `members`, `proposers`, `executors`, `admins`, `cancellers`, `classical`. The fields are read on nodes of every kind. Two accounts are in the same **position class** when their sets of positions are equal, neither is the `from` of any edge, and neither has `status` = `not-resolved`. An account that is the `from` of an edge is alone in its position class. An account with `status` = `not-resolved` is in no position class: it is treated as a non-account member (it is in R below), so that its ways, with its reasons, are used. Accounts in one position class are interchangeable: swapping them changes no figure. Within a position class, accounts are ordered by their `class` field of section 1.5 (`visible`, then `probably-visible`, then `not-seen`), then by id ascending as byte strings. A position class and the `class` field are two different things.

*The rule.* Group X's account members by position class: C1…Cq. Let R be X's members that are not accounts. For every choice of counts c1…cq with 0 ≤ ci ≤ |Ci|, and every subset S of R with c1 + … + cq + |S| = k, and every choice of one way per member of S: the way is the join of the chosen ways with ({the first ci accounts of each Ci}, 0, ∅, ∅).

This is the definition, not a shortcut. Taking the first accounts of each class everywhere makes the picks nest, so keys shared between two multisigs are counted once and the union is the smallest possible; the reported count, delay and key ids are the ones a listing of every k-subset would give. It also keeps the sets small: a 9-of-13 multisig of accounts used nowhere else has one way, not 715.

*Safety cap.* Let N be the number of ways the rule above would build: the sum, over every choice of counts and S, of the product of |A(m)| over the members m of S (1 when S is empty). If N > 20,000, then instead: for each member that has at least one way, take its first way by 4.5 (an account's way is itself); sort those members by that way using 4.5, members with equal ways by member id ascending as byte strings; join the first k (N > 0 means at least k members have a way); M(X) is that one way, unchanged, together with the cap way (∅, 0, ∅, {`search-cap`}) of 4.1. This is reached only by many non-account members with several ways each (case 15).

Then, in this order (where a bullet says every way in M(X), the unlisted way and the safety cap's cap way are included):

- if `members_complete` is false, the ways above stay as they are (a way built from members that were proven is a route that exists) and the **unlisted way** (∅, 0, ∅, {`members-not-enumerable`}) is added: a member that was not found might act more cheaply. It is added even when fewer than k members are listed and no other way exists, so that an incomplete list never reads as "no route found". For a `quorum` with `rule` = `all-of` the ways built from listed members are not kept: every member must act and one is missing, so M(X) is the unlisted way alone;
- (multisig only) if `guard_status` = `not-analysed`, add `guard-not-analysed` to U of every way in M(X). IN(X) is not affected by this field: a module does not pass the transaction guard;
- (multisig only) `module_guard_status` is not read here: 4.2 puts its doubt on the edges that act through a module, wherever they point;
- if `rule_basis` = `source`, the ways are unchanged. X is in the passed set of each of its ways (4.6), which is how the flag `rule from verified source` finds it.

**T(X), a timelock.** For every proposer p and every executor e (if `open_execution`, e is omitted): join(wp, we) then add `delay_seconds` of X with `delay_is_floor` of X, for all wp ∈ A(p), we ∈ A(e). If `roles_complete` is false, those ways stay as they are and the **unlisted way** (∅, `delay_seconds` of X, {`floor`} if `delay_is_floor`, {`members-not-enumerable`}) is added: a role holder that was not found might act more cheaply, and still waits for the delay. It is added even when a role list is empty. A Compound-style timelock is one with `flavour` = `compound`. T(X) uses the single entry of its `admins` as its only proposer and its only executor. Its `admins` MUST hold exactly one entry, its `proposers` and `executors` MUST be empty lists, `open_execution` MUST be false and `roles_complete` true (the one admin is read by a getter; nothing is left to enumerate); a graph that breaks this is invalid. On every other timelock T(X) does not read `admins`: the field gives account positions and is shown, and an admin counts through its `grant-roles` edge. IN′(X) is IN(X) with X's `delay_seconds` (and its `floor`) also added to the ways that enter through a `grant-roles` edge, and to no others: an admin must give itself the roles and then wait like any proposer. A way that enters through an `upgrade` or `acts-as` edge gets only that edge's own delay: whoever can replace the timelock's code, or make it act directly, does not wait for it. `cancellers` do not enter A; they are reported as "can be vetoed by", and 4.4 counts them for `veto` on the timelock itself.

**G(X), the project's gate.** Let C = `classical`.

- `threshold` = 0 (a clone that was never initialised; it cannot act): G(X) has no ways. This rule comes first within G(X). IN(X) is still added by the table: an uninitialised clone whose code someone can replace is not safe.
- C is null (phase 2): { (∅, 0, {hb}, ∅) }.
- C is not null (phase 1): { (K, D, F ∪ {hb}, U) : (K, D, F, U) ∈ A(C) }, and, if `hatch_delay_seconds` > 0, also { add(w, hatch_delay_seconds, false) : w ∈ A(C) }. The second set is the hatch: an elliptic-curve route with a delay. Every way of the second set records the id `<gate id>#hatch` in its passed set (4.6), so a hatch way can be told from any other way without `hb`.
- X is a `pq-gate` only when its code hash is in the gate list. That check belongs to whoever builds or verifies the graph; the route rules take the kind as given. A contract that merely claims to be a gate is a `contract`.

### 4.4 P(T, p): the ways to exercise power p on T

P(T, p) = A(T) ∪ the **edge part**: ⋃ over entering edges e = (C → T) that give p directly, of { add(w, e.delay_seconds, e.delay_is_floor) : w ∈ src(e) }, with 4.2's U applied and, for a way that enters by the `grant-roles` implication, the `power-not-established` of section 1.2 where that section adds it. src(e) is defined in 4.3. An edge gives p directly when its power is p, or when it is `grant-roles` and section 1.2 gives p from a role that shows p, or as a default. `acts-as` and `upgrade` edges, and `grant-roles` through a role that shows `acts-as` or `upgrade`, are not taken again here: A(T) holds them through IN(T), together with what T's own rule adds to them (a timelock's delay). So for p = `acts-as` or `upgrade` the edge part is empty and P(T, p) = A(T). If T is a `program`, no edge is taken at all: P(T, p) is its one doubt way.

A(T) is in P(T, p) for every p: whoever can make T act can do everything T can do. This is what gives a multisig, a timelock or a gate its own members' ways when it is the target (a treasury wallet asked who can move its funds), and it is how a role that shows `acts-as` or `upgrade` reaches every power. A node that is `not-resolved` needs no rule here: its doubt is in A(T).

T's `gated_powers` entries count in the edge part as 4.3 says.

If T is a `timelock` and p is `veto`, the ways of every node in T's `cancellers` are added as they are: T's delay is not added to them, and a delay a canceller's own way already has stays. A canceller can stop what is queued. (This is the rule that reads `cancellers`; 2.3 lets a canceller be recorded in the field with no edge.)

The P sets that registry links need are iterated together with A by the rounds of 4.3. Every other P(T, p) is computed once from the settled sets.

### 4.5 Order of ways

Ways are ordered by, in turn: |K| ascending; D ascending; number of `visible` keys in K descending; number of `probably-visible` keys descending; the sorted ids of K joined by commas, ascending as byte strings; then F ∩ {`tv`, `hb`} written as one of ``, `hb`, `hb,tv`, `tv`, ascending as byte strings; then a way without `floor` before one with it; then the sorted reasons of U joined by commas, ascending as byte strings. The third and fourth keys make the reported way the most exposed one among equals. The last three make the order total: no two different ways compare equal, so "the first" always names one way.

### 4.6 The result for (T, p)

Let P = P(T, p). Split it: **certain key ways** have U = ∅ and F ∩ {tv, hb} = ∅; **certain other ways** have U = ∅ and `tv` or `hb`; **uncertain ways** have U ≠ ∅. A certain key way always holds at least one key: every rule that makes a way without keys marks it `tv` or `hb` or gives it a reason. An implementation that meets a way with no key, neither mark and no reason MUST fail.

| Case | `status` | Figure |
|---|---|---|
| P is empty | `none-found` | no route was found in the graph. This is never worded as "no one can" |
| a certain key way exists, and no uncertain way could be cheaper than it | `count` | the first certain key way by 4.5, call it w: `keys` = \|K\|, `delay_seconds` = D, `key_ids` = sorted K |
| a certain key way exists, and some uncertain way could be cheaper than it | `at-most` | the same figure, with the union of those ways' reasons |
| no certain key way; a certain way with `tv` and without `hb` exists | `token-vote` | `delay_seconds` of the first such way |
| no certain key way, none with only `tv`; a certain way with `hb` exists | `hash-based` | `delay_seconds`, and K of the first such way (the classical approver's keys in phase 1; empty in phase 2) |
| only uncertain ways | `not-resolved` | the union of their reasons; the candidate is the first uncertain way by 4.5 that has a non-empty K or carries `tv` or `hb`; if there is none, no candidate is shown. A candidate is not a figure |

**Could be cheaper.** An uncertain way u could be cheaper than w when u has neither `tv` nor `hb`, and \|K of u\| < \|K of w\| or D of u < D of w. "At most" then means what it says: the true fewest keys, or the true shortest delay, may be lower. An uncertain way that needs at least as many keys and at least as much delay does not change the status.

An unknown module, a node that is not resolved and an unlisted way all have K = ∅, so each makes a result "at most". That is intended. Some modules let anyone act once a condition holds, so the honest floor for an actor nobody has examined is no key at all. The doubt is removed by examining it: a catalogued module, an analysed guard, a complete role list. It is never removed by assuming a cost.

`also_unresolved`: the union of the reasons of every uncertain way that did not enter the status. In a file it is a list of codes sorted ascending as byte strings; printed, it follows section 5. It is shown beside the result as "other routes not resolved: …" and is compared between implementations. It is empty when the status is `not-resolved` (every uncertain way entered the status) or `none-found`. When the status is `token-vote` or `hash-based` and uncertain ways exist, their reasons are listed here too.

`alternatives`: take the certain key ways and look at each one's pair (|K|, D). A pair is kept when no certain key way has no more keys and no more delay, with one of the two strictly smaller. The figure's own pair is left out. For each pair that remains, the first way by 4.5 that has it is an alternative; they are listed in 4.5 order. This is what shows "9 keys with no delay" beside "3 keys after 240 hours". An alternative is a certain route: under `at-most` the result's reasons are not repeated on it.

`flags`: `delay is a floor` (the chosen way has `floor`); `rule from verified source` (a quorum or multisig with `rule_basis` = `source` is in the chosen way's passed set); `hatch` (the chosen way came from the hatch set of a gate); `rests on the auditor` (an edge with `power_basis` = `auditor` is in the chosen way's passed set; a route the auditor took away is on no way, and only the statement's second computation can see that). To compute these, an implementation keeps, with each way, its **passed set**: the id of every node whose rule produced the way or that the way went through (the accounts of K, a token vote, each multisig, quorum, timelock or gate whose rule joined it, each node it entered by an edge, the target included; a doubt way holds the node whose rule added it), the id of every edge it entered by, and the `#hatch` marker of 4.3. The `at` detail kept beside a reason (4.1) is the `at` of the node reason it came from, or else the id of the node whose rule added the reason (for a `default` edge, the edge's `to`). The passed set is not part of the way's identity and is not compared between implementations; the flags are. When two derivations give the same way, one passed set is kept: a set with no `#hatch` id before a set with one (a route that is not the hatch cannot be vetoed, so it is the worse fact and is the one shown); then the set with fewer ids (so a derivation that goes round a cycle never replaces the one it came from); then the set whose sorted ids, joined by commas, come first as byte strings. An implementation MUST be able to return, for every way in P(T, p) and not only the chosen one, its (K, D, F, U) and its passed set.

**A caution for anyone who asks "is the hatch the only elliptic-curve route?".** Do not answer it from the hatch markers of one run: a hatch way can dominate another elliptic-curve way (more keys, longer delay, no veto), and dominated ways are removed. Run section 4 a second time on the same graph with that gate's `hatch_delay_seconds` set to 0, so that G(X) has no hatch set, and require that no way without `hb` remains. The gate's route check does this.

`bounds`: the `bound` of every edge in the chosen way's passed set that has one, each with its edge id, in edge-id order. Shown with the result; the case files hold it.

`visible`, `probably_visible`, `not_seen`: counts over `key_ids`.

`marked`: a list of certain other ways, chosen as follows. Group every certain other way by F ∩ {`tv`, `hb`}. Under a `token-vote` or `hash-based` figure the chosen way is itself a certain other way and is in its group; under `count` or `at-most` the chosen way has no mark, is in no group, and nothing is left out for it. In each group take each way's pair (|K|, D); a pair is kept when no way of the group has no more keys and no more delay, with one of the two strictly smaller. The chosen way takes part in the comparison of its own group. Then the figure's pair, the chosen way's (|K|, D) with its keys counted even where the figure shows `keys` null, is left out of that group only; the other groups are not touched. This is the relation `alternatives` has to the chosen way (case 42). For each pair that remains, the first way of its group by 4.5 that has it is an entry. The entries of all groups are listed together in 4.5 order, each as {`marks`, `keys`, `delay_seconds`, `key_ids`, `flags`, `bounds`, `visible`, `probably_visible`, `not_seen`}: `marks` is F ∩ {`tv`, `hb`} as a list sorted as byte strings; `keys` is |K| and `key_ids` the sorted K, also for a way with no key (`keys` 0 and an empty list, where a `token-vote` figure shows `keys` null); `delay_seconds` is D; `flags` and `bounds` are computed as above with that way's own `floor` and its own passed set (kept as this section says) in place of the chosen way's; the three counts are over its `key_ids`. The list is present with every status and empty when there is no entry. It never changes the status, the figure or any other field. An entry says that a route of that kind exists with those keys and that delay. It is not a figure: a `tv` entry needs a vote and an `hb` entry hash-based signatures, besides its keys.

### 4.7 The headline for a contract

Two lines per contract. **Full power:** among the results of the five full powers, the one that comes first by these keys in turn: (1) the status group: `count` or `at-most`, then `token-vote`, then `hash-based`, then `not-resolved`, then `none-found`; (2) within the first three groups, the figure's way by 4.5; (3) `at-most` before `count` (the same figure with a doubt is the worse news); (4) the order of the power table in 1.2. That result's power is named; other powers with an equal result are not listed in the headline. **Limited power:** the same over the six limited powers; shown always, with its power named. Every power's own result is on the contract's page; the headline never replaces them.

---

## 5. Display strings

Fixed, so that two tools print the same thing.

| `status` | String |
|---|---|
| `count` | `N keys` or `1 key`, then the delay part |
| `at-most` | `at most ` + the `count` string + `; not resolved: ` + reasons joined by `, ` |
| `token-vote` | `token vote` + the delay part |
| `hash-based` | `hash-based signatures (k of n)` + ` with N keys` if K is not empty + the delay part. k and n are `threshold` and `signers` of the `pq-gate` node in the chosen way's passed set; if there are several, the one whose id comes first as a byte string |
| `not-resolved` | `not resolved: ` + reasons joined by `, ` |
| `none-found` | `no route found` |

The **delay part** of a way is empty when D = 0. Otherwise it is ` after H h`, then ` (at least)` if the way has `floor`; this holds for every status. H is D in tenths of an hour, rounded down: t = D // 360 in integers, printed as t / 10 with a trailing `.0` dropped (`240`, `1.5`); when t = 0 it is printed as `under 0.1`. Rounding down never shows a delay as longer than it is.

Reasons are printed in the order of section 1.4, codes only: the `at` details are not part of these strings. `also_unresolved`, when not empty, is printed as `other routes not resolved: ` + its reasons in that order joined by `, `.

This section fixes those strings and no others. An alternative is printed with the `count` string of its way, a flag by its name in 4.6, and a candidate with the string its way would have as a figure, always labelled a candidate. Where these go on a page or a terminal line, and how bounds, the visible counts, the chain list and the two headline lines are laid out, is each product's own design. The fields under them are what implementations are compared on.

---

## 6. What an override may do

A per-row override in the index MAY (a) add the reason `disputed`, with a source, to a node, or (b) add an `asserted` edge. It MUST NOT remove an edge, lower a count, or set any result to `none-found`.

---

## 7. What this version does not cover

- Solana programs and Tron contracts: no route rules. A statement lists them with what was read live.
- A guard that has been analysed: `guard_status` = `analysed` means the ways through members are certain. What analysis is required is the index's review procedure; no guard is in a catalogue yet.
- Vote delays of a token vote are not added to D. Only timelock and edge delays are.
- Quorums whose members are themselves chosen by a vote that changes per action.
- A figure that exists only through the role-admin implication is not marked as such in a result. Where a `roles` list is not believed, a role admin is counted for every power, `upgrade` included, even on a contract that cannot be upgraded. That errs toward fewer keys, never more, and can read as odd; a later version may add a mark.
- The unlisted way of an incomplete multisig or timelock has no keys, even where the threshold is read and every listed member is an account. A later version could give it the fewest members any k-subset must still contain.
- A change that is pending on a gate (a new classical approver, a hatch proposed and not yet ready) and the cooldown after a veto. `control-1` reads the gate as it stands at the block. The gate's own tools (`pqwatch`, `pqroute`) report these; a later version may show them on the node.
- Gated functions in a statement. `gated_powers` is filled by the index's sweep. The statement verifier does not sweep for functions that someone unknown holds, so a statement's results do not carry the `power-not-established` doubt. They do carry `members-not-enumerable` entries, which need no sweep.
- A module's edge that is also established another way. One edge per power (2.3) cannot tell a deputy who acts through a module from the same deputy holding the power directly, so where the wallet's module guard was not analysed the edge carries the doubt (4.2). The result is then "at most", which is true and weaker than it could be.
- What the code an account delegates to allows. `control-1` does not read it: such an account is not resolved unless its delegate is catalogued (1.1), which turns the results that pass it into "at most".
- Which function of a registry a holder can call. A registry link gives the edge's power to everyone who holds the registry power q on the registry (P(C, q)), not only to those who can call the one listed function. Someone who holds q there through another function is counted too. The error goes one way: a figure can be lower than the truth, never higher. The lists give a registry function the narrowest power that fits it.

---

## 8. Cases every implementation is tested on

The case files hold these as graph files with expected results. They are made-up graphs with made-up addresses. No project is named in them.

A case file holds one graph and a list of runs. A run is (`count_default`, target, power) with the expected result in these fields: `status`; `keys`, `delay_seconds` and `key_ids` as 4.6 gives them for the status (null, null and an empty list where it gives none); `reasons` (the reasons of an `at-most` or `not-resolved` result, byte-sorted; otherwise empty); `flags`; `alternatives` (a list of {`keys`, `delay_seconds`, `key_ids`}); `marked` (as 4.6 gives it; a run without the field expects an empty list); `also_unresolved`; `bounds`; `candidate` (null, or {`keys`, `delay_seconds`, `key_ids`, `marks`}, `marks` being the way's `tv` and `hb`); `gate` ({`threshold`, `signers`} for a `hash-based` result, otherwise null); `visible`, `probably_visible`, `not_seen`; `display`, the section 5 string; and, where the case gives a headline, `headline_full` and `headline_limited`, the powers it names. The `at` details and the chain list are not in a case file. Node kinds are taken as given and `registry_power` is on the item, so no case needs an entry in a list file.

Unless a case says otherwise: every node is `resolved` and every list complete; every account is `not-seen` and appears nowhere but where the case puts it; "owns" or "admin of" a contract is an `acts-as` edge with basis `simulated`, a proxy admin's link to its proxy an `upgrade` edge with basis `standard`, a role admin's link a `grant-roles` edge with basis `simulated`, and a named limited power, or any other edge a case names, an edge with basis `simulated`; a timelock has `open_execution` false, and where a case names one node as its proposer that node is its executor too; `roles` is empty, `roles_swept` false and `gated_powers` empty; a multisig has `guard` null and `guard_status` and `module_guard_status` both `none`; a `code-hash` item for a module names in `enabled_on` the multisig the case says the module is enabled on; and the result is the same for both values of `count_default`.

1. One account owns a proxy admin that can upgrade a contract: `1 key`. The full headline names `act as`: every full power has the same result, and it is first in the power table.
2. A 3-of-5 multisig behind a timelock with a separate executor multisig: keys are the union; the delay is the timelock's.
3. A 1-of-2 multisig whose members are a timelock (240 h; one 3-of-5 multisig is both its only proposer and its only executor) and a 9-of-13 multisig: `3 keys after 240 h`, alternative `9 keys`.
4. Two members of a 2-of-2 that share three signers: the union is counted once.
5. A multisig with a module of unknown type: `at most N keys; not resolved: module-not-analysed`.
6. A multisig with a guard not analysed and no other route: `not resolved: guard-not-analysed`.
7. A pause that goes through a registry the contract obeys (`registry_power` `pause`), exercised by a 1-key deputy through a catalogued module with a bound: `1 key` for pause, bound shown.
8. A Compound-style timelock whose admin is a token vote, and a 5-of-11 pause guardian: full `token vote after 48 h`, limited `5 keys`.
9. A quorum that is all-of two councils, rule from verified source: counted, flag set.
10. A cycle of two contracts that own each other, with one outside owner; and a cycle with no way in: the first gives the outside owner's keys, the second `no route found`.
11. An owner link found by a getter with no simulated call (basis `default`): with `count_default` true, counted as `acts-as`, `1 key`; with false, `not resolved: power-not-established`.
12. A gate in phase 1 with a 30-day hatch behind a 3-of-5 multisig, owning the target contract: headline `3 keys after 720 h` with flag `hatch`; the per-way listing of 4.6 and `marked` also hold the way that needs hash-based signatures and has no delay.
13. The same gate in phase 2: `hash-based signatures (k of n)`.
14. A timelock with a delay that is a floor: `(at least)`.
15. A 7-of-20 multisig whose members are contracts with several ways each, past the safety cap: `at most 7 keys after 2 h; not resolved: search-cap` for the graph the case file fixes (20 contracts, each reachable by 1 key after 2 h, 2 keys after 1 h, or 3 keys at once), and the same result whatever order the members and edges are listed in.
16. Ties: two 3-key ways with the same delay and different keys; the one with more visible keys is reported.
17. A 9-of-13 and a 5-of-13 multisig over the same 13 accounts. Either may act: `5 keys`. Both must act: `9 keys`. No way set holds more than two ways and `search-cap` does not appear.
18. Two 4-of-7 multisigs that share three signers, both needed: `5 keys` (the three shared, one more from each).
19. A 1-key pauser beside a 10-of-10 multisig with a guard not analysed, both holding `pause`: `1 key`, with `also_unresolved` = `guard-not-analysed`. Not "at most": the unresolved route cannot be cheaper.
20. Case 19 with an unknown module also enabled on the guarded multisig: `at most 1 key; not resolved: module-not-analysed`, with `also_unresolved` = `guard-not-analysed`. The unknown module might let anyone pause.
21. Case 3 with the timelock's `roles_complete` false: `at most 3 keys after 240 h; not resolved: members-not-enumerable`, alternative `9 keys`. The proven 3-key route stays the figure.
22. A timelock with no proposer listed and `roles_complete` false, as the only controller: `not resolved: members-not-enumerable`. Never `no route found`.
23. A proxied timelock (48 h) whose code can be replaced by a 2-of-3 multisig through a proxy admin, and whose proposer is a 5-of-9: `2 keys` with no delay; alternative none, because 5 keys after 48 h is dominated.
24. A role admin (1 key) on a token whose `roles` lists a mint role that nobody holds (entry basis `simulated`): `1 key` for `mint`, for both values of `count_default`.
25. Contract X can upgrade contract Y (an `upgrade` edge X → Y). X's `roles` lists one role with power `acts-as` (entry basis `simulated`) that nobody holds; the role's admin is a 2-of-3 multisig: `2 keys` for `upgrade` of Y. The same with X's `roles` empty and `roles_swept` false: `2 keys` with `count_default` true, `not resolved: power-not-established` with `count_default` false.
26. A Compound-style timelock (48 h) whose `admin()` is a token-vote governor, controlling a contract through an `upgrade` edge, `count_default` false: `token vote after 48 h`, `also_unresolved` empty. The `admin()` hit is a field probe and makes no edge.
27. A token whose `roles` lists only a pause role (basis `simulated`), `roles_swept` true, with a 1-key role admin and no other controller, `count_default` false: `1 key` for `pause`, `no route found` for `mint`. With `count_default` true and no auditor item the list is not believed (1.2): `1 key` for `mint` as well. With `roles_swept` false and `count_default` false: `not resolved: power-not-established` for `mint`.
28. A pauser found only by a `role-check` hit with no simulated call (basis `default`), and a 1-key admin of that role, `count_default` false: `not resolved: power-not-established` for `pause`, for the holder and for the admin alike. With `count_default` true: `1 key`.
29. The cap inside a cycle. Seventy accounts each control one contract (`acts-as`, with an edge delay of i hours for the i-th); a 1-of-70 multisig has the seventy contracts as its members and can act as contract Y; X and Y can upgrade each other; Y can act as the target. `at most 1 key after 1 h; not resolved: search-cap`. The computation settles well inside the bound, and Y's set holds 64 ways and the cap way.
30. A 3-of-5 multisig asked about itself (who can move its funds), with no edge into it: `3 keys`. The same with a module of unknown type enabled on it: `at most 3 keys; not resolved: module-not-analysed`.
31. Contract X obeys a registry for `upgrade` (a `registry-link` edge from the registry to X, `registry_power` = `parameter`). A 2-of-3 multisig holds `parameter` on the registry and nobody can act as the registry. X owns contract Y: `2 keys` for `acts-as` of Y.
32. A 2-of-3 multisig that owns a contract, one of whose members is an account with a delegate that is not catalogued (`not-resolved`, `unknown-interface`): `at most 2 keys; not resolved: unknown-interface`. The figure's keys may include that account: its own key still signs.
33. A quorum that is all-of its parties, two of them listed (`threshold` 2) and `members_complete` false, as the only controller: `not resolved: members-not-enumerable`, with no candidate.
34. A contract with three owners, each a timelock whose only proposer and executor is its own multisig of accounts used nowhere else: a 2-of-2 behind 10 h, a 3-of-3 behind 5 h, a 4-of-4 behind 8 h. `2 keys after 10 h`, alternative `3 keys after 5 h`. The 4-key route is not an alternative: the 3-key one beats it on both keys and delay.
35. A timelock (48 h) asked who can veto on it, with a 3-of-5 multisig as proposer and executor and one account in `cancellers`: `1 key` for `veto`, no alternative (3 keys after 48 h is beaten on both).
36. A 2-of-3 multisig asked about itself (any power), with `module_guard_status` = `not-analysed` and a catalogued module whose deputy (1 key) can act as it (a catalogue edge from the deputy to the multisig): `at most 2 keys; not resolved: guard-not-analysed`. The same result when the multisig owns a contract and the contract is asked about.
37. Contract X has a 1-key owner and owns contract Y; X's `gated_powers` holds `upgrade` with code `power-not-established`: `at most 1 key; not resolved: power-not-established` for `acts-as` of Y.
38. The round bound. One account can pause contract v; v and d hand powers back and forth by eight registry links (v → d `freeze` by `pause`, d → v `rate-limit` by `freeze`, v → d `parameter` by `rate-limit`, d → v `veto` by `parameter`, v → d `other-limited` by `veto`, d → v `mint` by `other-limited`, v → d `move-funds` by `mint`, d → v `upgrade` by `move-funds`; each pair is edge power by `registry_power`). `1 key` for `acts-as` of v. The rounds compute 11 sets; the 10th round is the last that changes one, and the bound of 12 is not reached.
39. A 3-of-5 multisig owns a registry that a contract obeys for `pause` (a registry link, `registry_power` `pause`). A catalogued module enabled on the multisig lets a 1-key deputy pause on the registry (a catalogue edge from the deputy to the registry), and the multisig's `module_guard_status` is `not-analysed`: `at most 3 keys; not resolved: guard-not-analysed` for `pause` of the contract. The doubt comes with the edge although the edge does not point at the multisig. With `module_guard_status` = `none`: `1 key`.
40. The gate of case 13 (phase 2, owning the target) with a 1-key proxy admin (an account) that holds `upgrade` on the gate: `1 key`. Whoever can replace the gate's code needs no hash-based signature. The per-way listing of 4.6 and `marked` also hold the way that needs hash-based signatures.
42. A contract owned by two compound timelocks (48 h and 72 h), whose admins are 2-of-2 multisigs each of one account and the same token vote, and by a 3-of-3 multisig of two accounts and that token vote: `token vote after 48 h`. `marked` lists only the 2-key way with no delay: the 72-hour way is beaten by the figure on both keys and delay, so it is not listed (4.6).
43. A contract owned by a 2-of-2 multisig of one account and a token vote, by a hash-based gate without a hatch whose classical key is a second account, and by a 2-of-2 multisig of the token vote and a second such gate (classical key a third account): `token vote`. `marked` lists two entries, both 1 key with no delay: the gate's way (hash-based) and the way through the second multisig (token vote and hash-based). The figure's pair (1 key, no delay, counted with its key although the figure shows `keys` null) is left out of the figure's own group only; the same pair in the other two groups is listed (4.6).
44. A contract owned by one account, a compound timelock (48 h) whose admin is a token vote, a 5-of-5 multisig of that token vote and four accounts (two visible, one probably visible, one not seen), two hash-based gates without a hatch whose classical keys are an account not seen and a visible account, and a 2-of-2 multisig of the token vote and an account with a guard whose `guard_status` is `not-analysed`: `1 key`, other routes not resolved: `guard-not-analysed`. `marked` lists three entries in 4.5 order across groups: the token vote after 48 h, the gate of the visible key (1 key, the first of the two gates' ways by 4.5), and the 4-key token-vote way with class counts 2, 1 and 1. Under `count` nothing is left out, and the uncertain token-vote way through the guarded multisig is not listed (4.6).

The 44 cases have 108 runs. Cases 1 to 41 (102 runs) were worked by hand twice, by separate AI workers, and the two workings agree; case 42 and the `marked` field were checked by two implementations, and case 42 was also worked through by an AI reviewer; cases 43 and 44 were checked by two implementations and worked by hand once, by an AI worker (see PROVENANCE.md, which also says what "by hand" means here). Points where two readers could diverge were settled in this text and in the rulings below.

---

## 9. How the lists and cases were built

The data files of this version are `vocabulary.json`, `slots.json`, `probes.json`, `registry-links.json`, `modules.json` and `gates.json` (both empty), `node-reads.json`, and `cases/` (the cases of section 8 with expected results). They were built from this document and from two earlier designs of the project, not released, and an entry requested from those designs went into the lists only after its interface was confirmed from verified source (see `PROVENANCE.md`).

The route rules are meant to be implemented more than once, independently, and every implementation is tested on the same case files. That is the check that this document is unambiguous.

## Rulings

These clarify the text above and change no rule of section 4.

1. **A getter that returns more than one address (1.3).** A `getter` item is also positive when the listed view returns a list that contains the controller's address, or a tuple whose first address word is the controller's address. The probe list marks such an entry with `returns`: `address[]` or `address-first`; with no `returns` the view returns one address. A listed view that takes arguments carries its argument template in the probe list, as a function does.
2. **Slot list and slot reads (3, item 1).** `slots.json` holds only slots that name a controller, each with a power. A slot that names no controller (an implementation slot, a guard slot, a fallback-handler slot) is a slot read in `probes.json` with no power: it fills a node field or an annotation and makes no edge.
3. **Pending owner (2.1).** The "pending-owner wait" is a `delay_seconds` on the current owner's edge. A pending owner or pending admin gets no node and no edge until it accepts.
4. **Edge ids in the case files (2.1, 4.6).** Case files use the `e-` ids of 2.1, computed, never typed by hand.
5. **An elected address (the `hat()` of an approval-voting chief).** It is entered as a getter with `acts-as` (statement Appendix A); the same view also serves as a kind detector for the `token-vote` node.
6. **`roles` and `roles_swept` (1.1, 1.2).** Both are optional on every node kind except `account`, and required on none. A node that lacks them is read as 1.2 says a node without them is read (the widest case). The vocabulary marks them optional; no checker refuses a node for lacking them.
7. **Which probe entry applies on a timelock (2.3, field probes).** A probe entry that carries a `flavour` applies only to a timelock of that flavour and is then the only entry that applies for that view. On every other timelock the plain edge entry applies, so `owner()` and `admin()` make an `acts-as` edge there as on any contract.
8. **A view that returns pairs.** Ruling 1 has two `returns` forms and no third. A listed view that returns pairs or structs is not entered until a form for it is added in a later version; the node it would have filled keeps `roles_complete` false.
9. **Module ids in the case files (3.4, 8).** The module catalogue is empty in this version, and some cases need a catalogued module. A case file names such a module with an id that starts with `test-` (for example `test-allowance`). No catalogue entry may ever use an id that starts with `test-`. The checker accepts `test-` ids only when it checks a case file; in any other graph a `module_type` is an id of `modules.json` or `unknown`.
10. **An item must fit its edge (1.3, 2.2, 2.3).** An evidence item supports an edge's basis only when it is about that edge: its `at` is the edge's `to`; a `simulated-call` item's `from` is the edge's `from`; and the power the lists give for its signature or slot (the function dictionary for a simulated call, the slot list for a slot, the probe list for a getter or role check) is the edge's power. A graph whose item contradicts the lists is refused. Outside the case files a signature or slot that is in no list supports nothing (2.2 item 3); a case file may use a made-up signature, which the checker accepts there only.
11. **An unknown module (1.3, 2.3).** The `standard` edge from a module of unknown type to its multisig is supported by the multisig's module check: a `role-check` item on `isModuleEnabled(address)`, or a `getter` item on the wallet's modules getter as the probe list gives it.
12. **An event log alone (1.3, 2.3).** An `event-log` item is positive, but 2.3 names no basis that rests on it alone. In `control-1` whoever builds a graph confirms a log with a `role-check` at the block; an edge whose only item is an `event-log` is refused.
13. **Case 38 and the tie order (9).** An earlier version of section 9 said case 38 settles within the round bound under either order of the passed-set tie rule. That was wrong: with byte order applied before size, a passed set still changes in round 12 and the rounds do not settle inside the bound of 12 (ruling 23). Case 38 therefore also catches that wrong order, beside case 41.
14. **A `code-hash` item must fit its edge too (1.3, 3.4).** Ruling 10 exempted `code-hash` items from "`at` = the edge's `to`" and left nothing in its place. A `code-hash` item for a module supports an edge only when all three hold: `catalogue_id` is a `module_type` of `modules.json` (or, in a case file, an id starting `test-`, ruling 9); `at` is a `module` node of the graph whose `module_type` is that id; and `enabled_on` is present and is a `multisig` node of the graph. An item whose `catalogue_id` is in neither `modules.json` nor `gates.json` supports nothing; with both lists empty, as in control-1, no `code-hash` item supports an edge outside case files.
15. **A `registry-link` item must fit its edge and the list (1.3, 4.3).** The item's `registry` equals the edge's `from` and its `at` equals the edge's `to`. Outside case files the pair (`getter`, the edge's power) must be an entry of `registry-links.json` and the item's `registry_power` must equal that entry's; a getter in no entry supports nothing. In case files a made-up getter is accepted and a listed one must agree, as in ruling 10.
16. **Stored status and fitting items (1.3).** Whether an item is positive is a chain fact that a graph file cannot show, so a graph writer includes on an edge only items it found positive, and a checker without chain access computes `status` from fit alone: `established` exactly when some item fits the edge by rulings 10 to 15, else `asserted`. A stored `asserted` on an edge that has a fitting item is invalid, like a stored `established` on an edge with none (1.3, last paragraph). An item that was tried and was not positive is not written on the edge.
17. **Addresses are lower case in files (1.1, 2.2).** Every address in a graph document or a case file, `contrast_from` included, is `0x` plus 40 lower-case hex digits. The mixed-case spellings in 2.2 and in the index design's examples are for reading only: `0x000000000000000000000000000000000000dead` and `0x00000000000000000000000000000000deadbeef`.
18. **The `source` of a `disputed` reason (1.1).** `source` is an absolute `http://` or `https://` URL, or a same-document reference `#<id>` (`#` followed by letters, digits, `.`, `_` or `-`) that names an item of the evidence list of the document carrying the graph. An index uses the second form, because a row's evidence has no public address before it is published. A statement, which carries no such list, uses an absolute URL only. Nothing else about `disputed` changes.
19. **A field probe never supports an edge (2.3 "Field probes").** A `getter` or `role-check` item does not fit an edge when the probe-list entry that applies to the edge's `to` node (by its kind, and by its flavour as ruling 7 says) is marked as a field probe: the holder is counted through the node's field, with its threshold or delay, and an established edge would let it skip them. So a member's `getOwners()` hit, a Compound-style timelock's `admin()` hit and a timelock's proposer, executor or canceller role make no established edge to that node. Such an edge, if written, computes as `asserted` (ruling 16) and is invalid if stored `established`.
20. **The stored basis is the strongest one its fitting items give (2.3).** An edge that holds a fitting `simulated-call` item has `power_basis` = `simulated`; else one that holds a fitting `slot`, `code-hash` or `registry-link` item, or an unknown module's item (ruling 11), has `standard`; else `default`. In a statement an `auditor` basis stands as 2.3 says. An edge stored `default` that holds a fitting simulated or standard item is invalid: two writers must not differ on whether the doubt `power-not-established` applies.
21. **Well-formed files (1.1).** The chain reference in a node id has no leading zero (`eip155:1`, never `eip155:01`), so one address has one id. Every integer lies within ±(2^53 − 1). Every string is valid Unicode (no lone surrogate). A node with `rule_basis` = `read` has `rule_evidence` absent or empty (1.1 already says so; checkers enforce it). A value of the wrong JSON type anywhere is a validation error, never a crash.
22. **Ruling 12 made exact.** An edge whose only item is an `event-log` is refused as `established`. Stored `asserted`, it is valid and stays out of the route rules.
23. **Ruling 13 confirmed by an implementation.** One implementation of the route rules (not released) matches all 108 runs. With byte order put before size, case 38 still changes a passed set in round 12 and fails at the bound of 12 in both runs; under the right order round 10 is the last change. So that earlier sentence of section 9 was wrong (it has been removed), and case 38 catches that wrong order by failing the bound. Case 41 shows no difference under that order, and shows `flags` = `["hatch"]` instead of `[]` when size is put before the hatch rule. Readings its author had to choose, which stand as the rule: a hash-based result prints the count as CS 5 writes it, also for one key; the `at` details of a way are kept with the passed set the tie rule picks; cancellers' ways enter P(timelock, `veto`) as they are, without the timelock in their passed sets; a node's roles include every edge into it that holds a `role-check` item, asserted and conditional ones too (1.2 "every edge").
24. **A delegating account in `control-1` (1.1, 3).** A graph has no field that can show an account's delegate is catalogued: `delegate` is an address, catalogue entries are keyed by code hash, and an account node holds no evidence item. So in `control-1` the exception "unless the delegate's code hash is in the module catalogue" is never taken: every account whose `delegate` is not null is `not-resolved` with `unknown-interface` at the delegate, and a graph that says otherwise is invalid. A later control version that catalogues delegate code adds the field that carries the `code-hash` item.
25. **A not-resolved node keeps IN(X) (4.3 first row).** The first row's "otherwise that one way alone" drops only the node's own part of its rule (M(X), T(X), G(X), the token-vote way), which is the part that reads the missing field. IN(X) reads no field of the node's own rule and is always in A(X) for every kind but `account` and `program`: a proven route that replaces the node's code must not vanish because a threshold could not be read. For a `timelock` this is IN′(X); when `delay_seconds` or `delay_is_floor` is absent, the ways that enter through a `grant-roles` edge get delay 0 with `floor`. No case of section 8 has such a node, so no expected result changes.
26. **A missing `module_guard_status` (4.2).** On a `not-resolved` multisig whose `module_guard_status` key is absent, 4.2 reads it as `not-analysed`: what was not read is doubt.
27. **A power outside section 1.2.** Asked for a power that is not one of the eleven, an implementation fails with an error; it never answers.
28. **Roles from edges that do not enter (1.2, 1.3, 2.1).** This narrows the reading in ruling 23. An edge into T that holds a `role-check` item and is `asserted`, or has a `condition`, still shows that the role exists, but it shows its power with basis `default` whatever is stored: a grant-roles admin is never more certain than the role's holder, whose own edge does not enter at all. And ruling 20 holds for every edge: an edge with no fitting positive item stores `power_basis` = `default` (or `auditor` where ruling 20 lets it stand), so an asserted edge stored `simulated` or `standard` is invalid. No case of section 8 has such an edge.
29. **Member lists (1.1).** No id appears twice in one of `members`, `proposers`, `executors`, `admins`, `cancellers`. A `multisig` or `quorum` with `members_complete` true has `threshold` ≤ the number of members. A graph that breaks either is invalid: such a wallet would read as "no route found" when the likelier truth is a bad read.
30. **A delay past the integer bound (ruling 21).** If the delay of a way would pass 2^53 − 1, an implementation fails with an error, as it does past the round bound.
31. **Ruling 30 replaced: a delay saturates (4.1, ruling 21).** Failing was wrong: a timelock that is its own admin, with a very long delay, raised an error for a way that the order of 4.5 would have dropped anyway, and a timelock "switched off" by a maximal delay is a real thing. Instead, whenever a delay is added (4.1's add and join, T(X), IN′(X), the hatch), a sum above 2^53 − 1 becomes 2^53 − 1 and the way gets `floor`: "at least that long" stays true. No error is raised for a delay. For the same reason, whoever builds a graph stores a delay read from a chain that is above 2^53 − 1 as 2^53 − 1 with `delay_is_floor` true. No case of section 8 has such a delay.

32. **Ruling 3 amended: a pending owner or pending admin that can accept alone (2.1).** Ruling 3 said a pending owner or pending admin gets no node and no edge until it accepts. That hid a key: where acceptance needs only the pending party's own call, that party can take the role alone. Whoever builds a graph gives such a pending party, when it is non-zero and not the controlled node itself, a node and the same edges the current holder has (same kind, same powers), with `delay_seconds` 0. The "pending-owner wait" stays a `delay_seconds` on the current holder's edge. No rule of section 4 changes and no case of section 8 has a pending party.

33. **The node-read list is part of control-1 (`node-reads.json`).** `node-reads.json` fixes how each node kind and flavour is recognised and which calls read each field. Where it and this text differ, this text wins. It comes with these limits. Code identity proves the code of a multisig of the `safe` flavour, not its storage, so its member list is never complete: `members_complete` is false and every figure through it reads "at most". A module the lists do not show is doubt. A delayed executor is recognised by its calls; its delay is always counted as 0, because its owner can change it at once, and without code identity it is not resolved. A quorum read from a member registry is never complete. A role whose holders cannot be enumerated is doubt. In `control-1` every code list of `node-reads.json` is empty, so every node whose flavour needs code identity is not resolved with `unknown-interface`.
