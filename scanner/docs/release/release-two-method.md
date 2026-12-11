# Release two: method note, fixed before the run (version 2)

Status: no reading of the 500 has been made, so every figure is a placeholder `{LIKE_THIS}`. Every command line in
this note is **not run**. Whether and what to publish is the owner's decision. This note was first frozen before the
first pilot read, with SHA-256 6d3e7cf4314fc49c510e7a8a5216df37e67749534ddf12780d611bf809494ff4.
It was then amended after the pilots' output had been seen; every change of substance is listed under "Amendments
since the first freeze", at the end. It is frozen again before any reading of the 500, its new SHA-256 written to
`docs/release/release-two-method.frozen.sha256`, and it is not changed once a reading of the 500 has begun.

Sources: the scanner as listed in `tools/accepted.sha256` at the run, with `exposure-scanner/r2.py` (r2) and the
driver `exposure-scanner/r2run.py` among its files; `exposure-scanner/LIVE-READS.md`; and
`docs/release/first-live-run-plan.md` (the plan). Version 1 of this note promised a plain figure for each contract.
The scanner as built gives no real contract one, so this version states floors: routes that were found to exist.

What release two says is fixed now, and these are its only numbers: "For at least X of the 500 contracts we found a
route by which keys alone can use a full power; for at least S of the 500, one key can, with no delay. On at least M of
the Y routes in Table A whose reads all succeeded, every key is exposed." X is the Table A total, S the count in its
cell (1 key, 0 s), and M of Y is line B (section 4). No other cell, sum or range of Table A leads. Every figure is a
route that exists. Other routes may need fewer keys or less time, so every figure is a floor on the risk,
never a total.

## 1. Sampling rule

- The sample is the top 500 Ethereum contract accounts by ETH balance, ranked by us. This is the same sampling rule as
  the March admin-key paper (arXiv 2603.28846, section V.2). It is not the paper's list, which was not published
  (checked on the paper's public pages), and the contracts may differ.
- Contract account: an address the ranking source lists as a created contract. A contract destroyed since can be on
  the list; it is then "could not be checked". An ordinary account that only points at contract code is not on it. Ties at place 500 are broken by address, lowest first.
- The ranking source is the owner's choice (plan, "What the owner is asked to approve"). A query was proposed to the
  owner; the source stays the owner's decision. Whatever it is, we publish the ranking query exactly as
  run, the dataset it ran on, and the ranking block (or, if the source has none, the date and time it states for its
  data): {RANKING_BLOCK_OR_DATE}. With those, anyone can run the same query; it gives the same list only on the same data. We publish no address and no per-contract
  result.
- The list becomes `rows.json`, rows r001 to r500 in rank order (not run):
  `python3 exposure-scanner/r2.py rows $RUN/list.txt $RUN/rows.json`

## 2. How a row is read

**Blocks.** The 500 rows are read in groups of {GROUP_SIZE} rows, in rank order: rows 1 to {GROUP_SIZE}, then the
next {GROUP_SIZE}, and so on. {GROUP_SIZE} is 10, 5 or 2, set from the pilot's time by the rule in section 6, which is
fixed before the pilot. The groups are fixed before the group reads start. Each group is read at its own Ethereum
block, N_g: 2 blocks behind the lower of the newest blocks that the two operator sets report when the group starts (2, so
that a host one block behind, or a reorganisation of one block, still finds N_g; anything deeper voids the group
through the block checks below). Both readings of a group read N_g side by side. Before its first row, each reading asks hosts of two different operators
for N_g's header; their block hashes must be equal, or that reading is refused. After a group's readings, and once
more at the end of the run, N_g's block hash is asked again from two operators; if it changed, or no answer came,
every row of that group is "could not be checked". The first and last group blocks are stated: {FIRST_BLOCK} to
{LAST_BLOCK}. The gap between the ranking point and the first group block is stated: {GAP}. Elsewhere in this note, N
means the block of the row's group.

**Old-state check.** A node that no longer holds block N's state can answer with well-formed empty values: no code, a
zero count, a zero storage word, an empty call. Each of those reads as the favourable answer, so the scanner checks for
it. Before the first row it reads three values of one fixed contract at N from two operators: Ethereum's deposit
contract's code, its balance and its deposit count (a storage word). The two answers must be equal and the code not
empty, or the run is refused. These three reads then ride first in every later main-chain request. A host whose answer
to them is present and wrong is dropped for the rest of the run and the request is thrown away. A row whose own target
has no code at N is "could not be checked", never a one-key row.

**Batched requests.** Reads the scanner is about to make anyway are sent together, up to 37 reads plus the three check
reads in one request (never more than 40 items). The results are the same as reads made one by one. A batched request
that fails is dropped whole and its reads are made one by one.

**Operators.** An operator is a host's registrable domain (its last two labels). Relays, which pass requests on to other
providers, never count as an operator. Each run is told which operators it may ask; it asks no other host.

**Each contract is read alone.** The scanner reads each contract as if it were alone in the run. A second reading of
one contract on its own gives the same result, and the cost grows in step with the length of the list. (This is the
ROW-INDEP change, accepted on 8 December: section 10.)

**Cost.** The only figure is local: on local test contracts one contract cost 53 to 127 main-host requests per
reading. The live figure comes from the pilot. On the other chains, each contract that reads one also makes two
header reads there per reading: that chain's newest block, and the header of the block it reads at. Each reading
adds, per other chain, one newest-block read, 1 to 11 blocks read with their transactions to pick the check
transaction, and one header read at the end. A failed read is asked again, up to twice per host, so these count
reads, not requests.

The old-state check, batching and operator choice are among the accepted packages listed in section 10.

## 3. Two readings

Every row is read twice, in two readings, A and B, of its group at the group's block N_g. The two readings ask
disjoint sets of operators,
so no single provider's answers can decide a row's keys, delays or floors alone. On each other chain a reading has
one host, so a route counts as every key exposed only when both readings saw every key of it (section 4). A different first operator is not enough, because after a
failure both runs could end up asking the same host.

A row **agrees** when both of these hold:
- the two result documents are equal, leaving out only the run id;
- the line the row lands on (section 4), computed from each run's own graph, is the same: its line, column, exposure,
  no-delay mark, line D marks, failed read and burn-address mark.

One difference is expected and allowed: keys are looked for on other chains two blocks behind the newest block each reading finds when it reads the contract, so a key can sign
between the readings. If the two results differ only in how many keys were seen, with the same keys everywhere, the
row agrees. Each exposure figure then goes the way that adds doubt (section 4, "Exposed"): line B and the share-table
bucket "a route with every key exposed" need both readings; elsewhere in the share tables a key seen by either reading
stays counted as seen.

A row whose readings differ in anything else is **could not be checked: two readings differed**. That includes the
same number of keys but different keys. A row that failed in either run is "could not be checked" for that reason. A
group whose reading is refused, stops or cannot be compared counts every one of its rows as could not be checked
(section 6).

The run and the totals (not run):
```
python3 -E -s -X pycache_prefix=$RUN/pycache exposure-scanner/r2run.py $RUN/rows.json --run $RUN/full --group {GROUP_SIZE} --lag 2 --ops-a {OPS_A} --ops-b {OPS_B} --group-requests {CEIL_TOTAL} --group-per-host {CEIL_HOST} --group-seconds {GROUP_SECONDS} --run-requests {CEIL_RUN} --run-seconds {WINDOW} --rate-wait {RATE_WAIT} --accepted tools/accepted.sha256 --scanner-dir exposure-scanner
python3 -E -s -X pycache_prefix=$RUN/pycache exposure-scanner/r2.py sum $RUN/rows.json $RUN/full/journal.jsonl --out $RUN/totals
```
The driver replays each reading offline from its own recording and compares it with `r2.py compare` (plan, "The full
run and the totals").

`agree` refuses, and writes nothing, when: either run was refused at start or read no row, is a replay or made no request (inside `r2.py sum` a stopped
reading never reaches `agree`: its group counts as could not be checked); the two
recordings are the same file; the runs differ in block number, block hash, chain (it must be Ethereum), rules, log
source (it must be plain RPC), endpoint list or row list; any of those fields is missing; or any host or operator made
requests in both runs, on any chain. It works out each host's operator from the host name itself.

`r2.py sum` refuses, and writes nothing, when any group's two finished readings would be refused by `agree` (except
two block hashes for one block number, which void that group), when a row is in two groups or in none, or when groups
differ in row file, rules, scanner version or operator sets; when the files the sum runs from are not those of the
run's copy of the accepted list; when the journal's plan line is malformed or ROWS is not the file the run was planned
on; when an attempt 2 follows an attempt that wrote rows, or a group has a third attempt; and when the run folder holds
a reading the journal does not name.

## 4. What the figures mean

**Table A, fewest keys for a full power, by delay read.** The full powers are: acting as the contract, upgrading it,
moving its funds, minting, and granting roles. For each contract we take the found route with the fewest keys over
those powers. Rows: 1 key, 2 keys, 3 or more keys. Columns: 0 s; 1 s to 86 399 s; 86 400 s or more; and "delay is a
floor", where the delay read is a lower bound, not a limit. The sentence: "For at least X of the 500 contracts we
found a route by which the row's number of keys can use a full power after a delay read in the column's range."

**Floors, never totals.** Each figure is a route that exists. A contract in the 2-key row may also have a 1-key route
we did not find. A key count of k reads "k keys can act", so the true fewest is k or less. A delay of t reads "no more than
t", except in the floor column.

**A found route stands only when it rests on nothing in doubt.** A route counts in Table A only when no node it passes
through, or that fills a position on it (members, proposers, executors, admins), is in doubt. A node is in doubt when
its rule (a threshold, a member list, a delay) could not be established, or an override disputes it. A node whose
emissions clash on a rule field is also in doubt (merged and accepted, section 10). A route that rests on such a node is not counted: the row goes to the line "a route may exist, but none
could be stated". So is a route whose graph cannot be tied to its result, a route resting on an outside auditor's
word, and a route that names a burn or zero address as a key.

**Exposed.** A key is exposed when its public key was seen on a chain read, because the key had signed there. Line B:
"On at least M of the Y routes in Table A whose reads all succeeded, every key is exposed." A route counts in M only
when both readings saw every key of it exposed, a key counting only where both saw it: on each other chain a reading has one host,
whose check refuses only answers that are too low, so one reading's word must not raise a floor. Right under it:
"On U further routes every key was seen exposed, but not by both readings; they are not counted." A route with a
failed read (line R) is in neither M nor Y, nor in U, so a failed read never lowers the share M of Y; with every read
failed, line B reads 0 of 0. When the two readings saw different keys, each figure goes the way that adds doubt: line B
and the share-table bucket "a route with every key exposed" take, key by key, only what both readings saw, because
they are floors (a row that is in that bucket on what either reading saw, but not on what both saw, goes to "with
a note"); the bucket "no key seen exposed on the chains read" takes the higher, so a key seen by either
reading keeps the row out of it, because "not seen" is the favourable answer; "some keys exposed" and "keys probably
exposed" take the higher too. Only keys that were seen count, so this is a floor; a key not seen may have signed on a chain not read. **"Probably visible" never counts as exposed.** It marks, for example, an
owner of a multisig wallet that has executed transactions, whose signature is likely but not shown to be on chain.

**Other lines.**
- Line C: "For at least Z contracts the route in Table A needs no delay." From the Table A route only.
- Line D: routes found that need a token vote, or hash-based signatures, besides keys. Such a route counts only when
  its figure, and the listed entry itself, rest on no outside auditor's word and name no burn or zero address. These
  may overlap Table A.
- Line E: "For Q contracts a route may exist but none could be stated; C of them are minimal proxies (EIP-1167) of
  other contracts' code. For F contracts no route was found by these rules. Of these, W name a burn or zero address
  as a holder." "No route found" never means "no admin". C counts the contracts in "none could be stated" whose
  own code is a minimal proxy, and only where both readings found it so; a contract whose readings differ on it
  could not be checked. When Q is 0 the clause on C is left out.
- Line R: how many contracts in Table A and line E had a failed read: in Table A a route with fewer keys may be hidden,
  in line E a route may exist that was not found.
- Could not be checked: a count, with "two readings differed" shown beside it.
- Pauses: when the run paused (section 6), one sentence says how often ("once" or "N times") and before which
  groups: "The run paused N times while no host of either operator set answered, before groups G: it waited and
  asked again. A pause changes when a group is read, not what counts." It counts no contract, and is left out when
  the run did not pause.

Every row is in exactly one of: Table A, routes that need more than keys, line E, could not be checked.

**Notes the totals tool prints, which the page keeps:**
- Vetoes are not counted: a route that a canceller or a veto holder could stop is counted as a route.
- An address with no code is counted as one key; an address where a contract is yet to be deployed would be counted so
  too.
- A delay read assumes the function acts in the transaction that calls it; a function whose effect is deferred inside
  the contract can make the real delay longer.

Below the floor section, r2 also prints the three share tables, under "Complete answers (every route resolved)". Every
row is in each of them; with the rulebook as it is, we expect few rows outside "not known" and "could not be checked".
The page shows them as printed.

## 5. The tool

- Tool: this project's exposure scanner (`exposure-scanner/scan.py` with the control-1 route rules); groups run by
  `exposure-scanner/r2run.py`, each group's two readings compared by `exposure-scanner/r2.py agree`, totals by
  `exposure-scanner/r2.py sum`. Before every group, the driver refuses to go on if any file on the accepted list has
  changed, or if any file under `exposure-scanner/` is not on it, except four named caches that a release-two reading
  does not read (tested).
- Version: {SCANNER_VERSION}, the SHA-256 of `tools/accepted.sha256` at the run. It counts as the version only when
  `shasum -a 256 -c tools/accepted.sha256` passes at the run (not run); that result is recorded with the run. Every
  scanner source file is on the manifest (section 10).
- A multisig is recognised by calling the contract: it is asked for its owners and its signing threshold.
- A timelock is recognised by calling the contract: it is asked for its minimum delay.
- The control-1 rulebook's published code lists are empty and play no part in these figures.

## 6. Stop rules and request ceilings

Stop rules, from the plan's section "Stop rules". (The scanner can leave rows after a stop only under its
`--values` or `--bundles` options; release two uses neither.)

A reading stops on its own when the old-state check fails, every main-chain host has been dropped or limited, a
request would pass its ceiling, or its time bound is reached. A stopped reading writes no rows; its group then counts
every row as could not be checked, and the other groups are unaffected. A group where neither reading wrote rows is
read once more, automatically, at a new block, unless no newest block was found for it; the earlier attempt is
recorded. A group where rows were written is never read
again. After a reading in which a host asked us to slow down, the run waits {RATE_WAIT} s before the next group;
after three such readings from one host the run ends. When no host of either operator set gives any HTTP answer to the
driver's ask for a group's newest block, the connection of the machine running the run is down, not the hosts: the run
pauses, recorded in its journal, asks again every {RATE_WAIT} s, and goes on with that group when a host answers. While
it pauses, no host is dropped for not answering, any answer ends the pause (a host that asks us to slow down counts as
before), its requests count toward the run's request ceiling, and the run ends during it only by its request ceiling,
its window, a changed scanner file or the operator's stop. A group being read when the connection drops fails or is
voided by these rules, and the next group's ask then pauses. A pause changes when a group is read, not how it counts.
The run also ends before a group that could pass the run's request ceiling ({CEIL_RUN}) or its time window ({WINDOW});
when a replay does not reproduce its reading; when a reading's request log does not match its request count; and when a
scanner file has changed. Groups not reached count as could not be checked. When the operator stops the run (an
interrupt, or SIGTERM or SIGHUP, which a closed terminal sends), each group already read gets its end-of-run block check
like any other and still counts if its block hash is unchanged; when the run ends because a host asked us to slow down
three times or no driver host is left, the driver sends no further request; when it ends before a group because of its
request ceiling or window, the end-of-run block check is still made within the reserve kept for it. When the driver ends
without the end-of-run block check (it was killed, the machine lost power, the run ended by a rate limit or with no
driver host left, or no host of either set answered the check), the operator makes it with `r2run.py end`, through the
same code, within the run's request ceiling and its window counted from the run's start, and asks no host that asked us
to slow down. It reads no row. It is refused while the driver or any of its readings still runs, once the check is made,
and when the row file, plan, accepted list, scanner files or hosts are not the run's own. It is all or nothing: unless
both operator sets answer for every group read, nothing is recorded and it is made again. A group read before the driver
ended then counts as if the check had been made at the end of the run; a group begun and not finished counts as could
not be checked and is never read again. A group whose end check was not made counts as could not be checked.

Ceilings per reading in the pilot (one group of 10): 4,000 requests, at most 3,000 per host, and 1,176 s, the state
window; the pilot run's window is 10,800 s.

The full run's group size and ceilings come from the pilot by a rule fixed before it. The real pilot plans 10
rows, read as one group; `size` reads the planned rows and the lag from the pilot's plan line, and the 10 and the
2 below are those two. From the pilot's last attempt: dur is the longer of its two readings' times, in the journal's
`after` line; h is the largest count any one host got in either reading, and req the larger `http_total`, in the two
readings' `summary.json` files; w is the pilot driver run's length in seconds, from its journal's `plan` line to its
`end` line, plus 1. The group size {GROUP_SIZE} is the largest of 10, 5 and 2 for which 3 × dur × {GROUP_SIZE} / 10,
rounded up to the next whole second, is at most the state window, (100 − 2) × 12 = 1,176 s. If none fits, the full
run is not asked for, and the finding goes to the owner. The rule looks only at the pilot's time, never at what its
rows showed. Then, with n = 500 / {GROUP_SIZE} groups and H the number of main-chain hosts of both operator sets, each
figure rounded up to the next whole second or the next whole request: {GROUP_SECONDS} = 3 × dur × {GROUP_SIZE} / 10 s;
{CEIL_HOST} = 3 × h × {GROUP_SIZE} / 10 and {CEIL_TOTAL} = 3 × req × {GROUP_SIZE} / 10 requests per reading;
{CEIL_RUN} = n × (4 × {CEIL_TOTAL} + 100) requests, two attempts of two readings per group and 100 for the driver's
own reads; {WINDOW} = n × (2 × ({GROUP_SECONDS} + 130) + 2 × {RATE_WAIT} + 3 × (w − dur)) + (4 × H + 2 × H × (n / 40,
rounded up)) × 90 + {GROUP_SECONDS} + 120 s, two attempts per group each at its time bound and the 130 s by which the
driver stops a reading past it, two rate waits, three times the pilot's time outside its reading, and the reserve the
driver keeps for its own reads. The driver's `r2run.py size` prints them from the pilot's own files; the request
figures it prints are reported to the owner with no pass or fail, because the ceilings are derived from them.

A time bound limits when requests are sent: no request is sent after it; an answer to one sent before it may still come
in until the driver stops the reading, 120 s after the bound.

The operator stops and does not go on when: a "live reads are off" or "request log not writable" refusal appears; a
chain-id mismatch appears; more than 2 of the 10 pilot rows, or more than 10% of full rows, end "failed" or "read-failed" (for the pilot,
the go rule in the plan decides);
`r2.py sum` refuses.

## 7. Known limits

- **Ethereum mainnet only.** The 500 are Ethereum contracts read at block N. Other chains are read only to look for
  keys.
- **Control-1 rules only.** Another rulebook could find other routes.
- **A server that splits one request across back ends** can answer the three check reads from a node with the state
  and the rest from one without. The old-state check does not catch this; only the second reading does.
- **Other chains and event logs have no old-state check.** BNB Chain is read at its own pinned block, the other chains
  two blocks behind the newest block found when each contract is read, where a host is kept only if it gives a signed transaction's sender at least the nonce that transaction proves, the transaction taken from a block no older than the group's block (a block in the group's block's own second counts as not older, so at most one second of earlier state is allowed); a host that fails that check is dropped for the rest of the reading; event-log history (which a node may have pruned) carries no check. BNB Chain has no host check at all: a host past its history can answer a zero nonce with no mark, and the key then reads not seen, in the direction of fewer keys seen.
- **Relays never count as an operator.** A provider that passes requests on to another provider's nodes without
  saying so cannot be detected. The endpoint list is what makes the two readings independent.
- **Two operators may share one back end.** The two readings are then less independent than they look.
- **An operator is identified by the last two labels of its host name**, so one provider under two domain names
  counts as two operators.
- **Each group is read at its own block.** The totals cover blocks {FIRST_BLOCK} to {LAST_BLOCK}; each contract's
  state is read at its own group's block only.
- **A group fails whole.** A heavy contract can push its group over a ceiling or a time bound; the group's other
  contracts are then not checked either.
- **We read getters, not enforcement.** Rules are read from the contract's own getters at N. Where a getter differs
  from what the contract's code enforces, a route may be shown that does not exist.
- **A zero answer from an address getter is read as no holder through that getter** (`getAdmin()`, a registry
  link, a manager's `owner()`). No link and no doubt come from it.
- **A governor's queue could in principle be written by a delegatecalled implementation** without the event we look
  for. On runs that read event logs over RPC (`--logs rpc`) a non-zero governor delay is therefore shown as 0 with
  "delay is a floor". Event logs read over
  RPC are never known to be complete either.
- **The agreement step checks the two readings' own records, not that they were made honestly.** It refuses the same
  recording file given twice and two readings with the same run id. A full forgery that renames the run id and the
  results would pass. The two readings must be written into differently named output folders, because the run id is
  the folder's name.
- **A wallet that answers like one common multisig design is read as one**, with no tie to a known code hash. Every
  such wallet is marked as having a member list we cannot call complete, so its key count is shown as "at most" in the share
  tables wherever unlisted members could lower it; in Table A it is a floor like every figure. Where the same key is needed anyway, the plain count stands.
- **Some contracts can only end in "a route may exist, but none could be stated".** When none of the scanner's
  patterns reads a contract's controller, the contract is put in "no route found" only if the absence of every
  controller is proven, which needs a reviewed entry for its code. Otherwise it is in "none could be stated". This
  covers, for example, a multisig wallet that offers no list of its signers, a minimal proxy (EIP-1167) whose fixed
  code is such a wallet, and a contract whose owner is held in a variable that no function returns. A minimal proxy
  is never put in "no route found". Line E counts the minimal proxies apart; the other kinds are not told apart.
- **Hand-written overrides skip the burn-address rule.** Release two uses no overrides.
- **Routes that may be shown though they may not exist:**
  - a catalogued wallet module whose reads failed is given unbounded power, though its real power may be bounded;
  - every entry found in one kind of contract registry is read as able to act as the contract, though a settings
    entry may have no such power;
  - where a contract has several threshold getters, the lowest is taken, so a low threshold meant for one action only
    becomes the node's threshold. These nodes are in doubt when the values differ, so their routes stay out of
    Table A.
- **`--values` is not used.** No price or value service is asked, and the page gives no ETH or dollar totals.
- **Role lists.** With plain RPC logs a contract's deployment block cannot be found, so no role list can be shown
  complete. A contract controlled through roles may have holders we did not list; its figure is still a floor, and a
  route with fewer keys may be hidden there.
- **Rows that fail lean deep.** The contracts that could not be checked are mostly those with deep control, so the
  counted ones lean to simple contracts.
- **A power granted in an outside contract that the target does not point to is not seen.** This can make a contract
  look better than it is. The figures are routes found, a floor on the risk.
- **A key's use that sits in a wallet of another row is not seen from this row.** So "a key not seen" has two possible
  reasons: no use was found on chain in what we read, or its use sits outside its own row. The exposure line is a
  floor.
- **A mint check behind a proxy is searched one step deep.** When a contract's minter check reverts for an address
  that is not a minter and the contract's own code hands its calls on, the scanner also searches the code one step
  behind: the target of a minimal clone, or the first non-zero of the standard proxy slots. If that code holds the
  check, mint counts as gated and its members as not enumerable. A failed or malformed slot read is a failed read. If
  no such code is found, the proxy is of the beacon kind, or that code itself leads one more step (a clone, a
  delegated account, no code, or the contract itself), the contract is not resolved. A check reached any other way can
  still be missed; the figures are routes found, a floor on the risk.
- **Exposure is read after its group's block**, two blocks behind the newest block each other chain has when the contract is read: each contract reads that newest block and the header of the block it reads at, and that block must not be older than its group's block (the same second counts as not older) nor below the block of the check transaction. A key that signed after its group's block counts as exposed. If any other chain falls into doubt for the whole reading (its newest block cannot be read, or is older than its group's block; a block searched for the check transaction cannot be read, comes without its transactions, or is older than its group's block before one is found; no ordinary signed transaction is in the 11 blocks searched, from 2 below its newest block down; no host passes the check; or anything else in that check fails), every contract of that reading whose route names a key has a failed read; if a contract's newest block or the header of the block it reads at cannot be read, or that block is older than its group's block or below the block of the check transaction, that contract has one. The three share tables count it as could not be checked. Table A keeps the route found and line R counts it as a failed read; the could-not-be-checked count under Table A does not include it; line B counts it in neither of its two figures. In the offline rehearsal on made-up data (`tests/test_live_run_plan.py`: local fake nodes and made-up contracts, no chain read), where one group's other chains had no usable host, line R counted 11 contracts with a failed read and line B read "On at least 6 of the 11 routes in Table A whose reads all succeeded, every key is exposed". These two figures come from that rehearsal, not from any chain.
- **Balances at N are not read**, so the page cannot say how much ETH the counted contracts held.

## 8. Publication rule (restated for floors)

- The table is published whatever it shows. If `r2.py sum` refuses, there is no table: the refusal and its reason go
  to the owner, and nothing from that run is published. On the page (not in the tool's own output, whose order is unchanged), the
  top line is the share of the 500 that could not be checked (with the count whose two readings differed), then the
  figures.
- A headline sentence about the sample is written only if at least 50% of the 500 (250 rows) are rows where both
  readings agreed and the row is in Table A, in "only routes that need more than keys", or in line E "no route found
  by these rules". These three are exclusive: a row is in one of them at most. Line D may overlap Table A and is not
  part of the base. Rows in line E
  "a route may exist, but none could be stated" are left out of that base, and their share is shown beside the
  headline. Below the bar the page says: "The run could not check enough contracts to say anything about the
  sample." The table is still published.
- The bar was first frozen with this note's first hash before the first pilot read. Its base and the headline rule
  were changed after the pilots' output had been seen ("Amendments since the first freeze"). The bar as written here
  is frozen with this note's hash before any reading of the 500 and is not moved after that reading has begun.
- "Could not be checked" includes the rows of groups that failed, were voided or were not reached. The bar's 50% is
  still of all 500 rows.
- The headline is the one fixed at the top of this note, with its numbers X, S and M of Y only; no other cell, sum or
  range of Table A leads. The share of line E "no route found by these rules" is shown apart from it, as a
  share of the headline's base (the rows counted toward the bar). If that share is more than half of that base, no
  headline is written; the table is still published.

## 9. What we do not do

- We do not set our totals beside the paper's figures. The paper flagged contracts by admin events; we count found
  routes, delays and exposure under other rules. The two count different things.
- We do not present this as a repeat of the paper's sample, and we do not say the two samples hold one set of
  contracts.
- We name no contract in the sample, except Ethereum's deposit contract, which the old-state check reads; no result
  is published for it or any other contract. We name no project, no address holder, no server host and no
  operator. Only the totals table (`totals.md`) is shown; the totals' JSON, which names the hosts that were
  limited or dropped, stays internal.
- Nothing here says elliptic-curve cryptography is broken.

## 10. Before the run (state at the freeze)

The frozen rules rest on these packages, and this note is frozen only after each is recorded as accepted: ROW-INDEP (each contract read alone); X-CANARY (the old-state check, batching and `--operators`); the
scanner's fixes (the clash rule, the edge-delay floor, the burn-address rules, ACC-FIX and the fields `agree` reads);
F2 (the other chains' host check); the short readings (groups, the driver `r2run.py` and `r2.py sum`); item 2 (the
mint check behind a proxy) with F2-b (each contract's own block on the other chains), on one full run; and F2-c
(exposure on both readings' word, the group-size rule and `r2run.py size`). Every scanner source file, the driver `r2run.py` among them, is on the accepted list, `tools/accepted.sha256`.
That file's SHA-256 at the run is the scanner version, {SCANNER_VERSION}. The driver refuses to start, and refuses
to go on to another group, when any listed file has changed or is missing, or when any file under `exposure-scanner/`
is not on the list, except the four control-0 caches named in r2.py (`cache.json`, `cache.bnb.json`,
`btc_cache.json`, `value_cache.json`).

Still open at the freeze:
1. The rehearsal passes on the tree that runs.
2. The owner's yes to read-only live reads.
3. The list source (section 1).
4. The owner's approval of the plan.
5. The pilot, and the owner's approval of the full run's numbers that `r2run.py size` prints from it.
6. This note, frozen again with the publication bar, its hash written down before any reading of the 500. It was
   first frozen before the first pilot read, with SHA-256
   6d3e7cf4314fc49c510e7a8a5216df37e67749534ddf12780d611bf809494ff4, and amended after the pilots ("Amendments since
   the first freeze").

Since the first freeze, the owner has agreed to read-only live reads, the pilot first (item 2), and the list has been
made (item 3). The other items stand as written.

## Amendments since the first freeze

This note was first frozen with SHA-256 6d3e7cf4314fc49c510e7a8a5216df37e67749534ddf12780d611bf809494ff4, written down
before the first pilot read on 9 December 2026. The pilots then read the pilot rows (every 50th line of the list, 10 contracts) several times through
public nodes. No pilot row is counted and no pilot figure is published; no reading of the 500 has been made. Every
change below was made after the pilots' output had been seen. Changes of substance, with the section they are in:

- Opening: the headline is fixed, with X of the 500 (Table A), S of the 500 (1 key, 0 s) and M of Y (line B) as its
  only numbers. Before: "For at least X contracts we found a way for K keys to act after delay D."
- Opening: the sources are the scanner as listed in `tools/accepted.sha256` at the run, with `r2run.py` and
  `LIVE-READS.md`. Before: `r2.py` as accepted on 8 December, the design note and two reviews.
- 2: the group size is 10, 5 or 2, set from the pilot's time by the rule in section 6, and the groups are fixed before
  the group reads start. Before: no rule for the size, and groups fixed before the first read.
- 2: event-log reads are sent together too, once a host has accepted a block range for them: a log query of 199,999
  blocks costs one request (two for a reading's first), where it cost 20. No sentence changed. Before: one log range
  a request. Made after the first pilot through a keyed node, which served these reads and ran out of time.
- 2: an eth_call that a node answers with exactly (-32000, "invalid opcode: INVALID"), a second node client's text
  for an invalid opcode, is a failed call with no data, as the first client's (-32003, "EVM error: InvalidFEOpcode")
  already was. Before: that text was no answer, so the call was asked of every host and failed. Made after the
  second pilot through keyed nodes, where one reading's hosts gave this text and the reading ran out of time.
- 2 and 3: the lag is 2 blocks, with its reason. Before: left blank.
- 3 and 4: a route counts in line B's M only when both readings saw every key of it; line U counts the routes that only
  one reading saw fully exposed; when agreeing readings saw different keys, each line and share-table bucket goes the way
  that adds doubt. Before: an agreeing row took the reading with more keys seen.
- 3: `agree` refuses a run that read no row, where it refused a stopped run; inside `r2.py sum` a stopped reading never
  reaches it.
- 3: `r2.py sum` also refuses on files not those of the run's accepted list, a malformed plan line or another row file,
  an attempt 2 after rows were written, a third attempt, and a reading the journal does not name.
- 4: a route that names a burn or zero address as a key stays out of Table A. Before: a route whose only holder is
  such an address.
- 4: the share tables hold every row, and few rows are expected outside "not known" and "could not be checked".
  Before: few or no rows expected in them.
- 4: line E also counts the contracts in "none could be stated" that are minimal proxies (EIP-1167) of another
  contract's code, a fact both readings must agree on. Before: line E did not tell them apart. Made after an AI
  model compared the rows of a pilot through keyed nodes with public explorers.
- 4: the totals say, in one sentence, how often the run paused and before which groups. Before: no pause, so no
  such sentence.
- 6: a group where neither reading wrote rows is read once more, automatically, unless no newest block was found for
  it. Before: it may be read once more.
- 6: the pilot's ceilings are 4,000 requests, 3,000 per host and 1,176 s per reading, in a run window of 10,800 s, and
  the full run's group size and ceilings come from the pilot by the rule written there. Before: the pilot's time a
  blank, and each full ceiling the pilot's figure × {GROUP_SIZE} / 10 × 3.
- 6: a time bound stops new requests, and the driver stops a reading 120 s after it. Before: not stated.
- 6: when no host of either operator set gives any HTTP answer to the driver's newest-block ask, the run pauses and asks
  again every {RATE_WAIT} s; no host is dropped for it, and its requests count toward the run's ceiling. Before: such
  misses dropped the driver's hosts, and the run ended with no driver host left.
- 6: when the driver ends without the end-of-run block check (killed, ended by a rate limit or with no driver host left,
  or no host answered the check), the check is made later with `r2run.py end`, within the run's ceiling and window, and
  the groups read count as if it had been made at the end of the run. Before: every group of such a run counted as could
  not be checked.
- 6: the journal's end line records a check not made as null, and `r2.py sum` takes the check from the one `end_check`
  line that `r2run.py end` writes after it. Before: an empty list, as for a check of no group.
- 6: the operator's stop also comes by SIGHUP, which a closed terminal sends. Before: SIGHUP ended the driver with no
  end line and no end check.
- 6: the operator stops when more than 2 of the 10 pilot rows end "failed" or "read-failed", and for the pilot the
  plan's go rule decides. Before: more than 5% of pilot rows.
- 7: limits added or widened: BNB Chain has no host check; a multisig count shown as "at most" in the share tables is a
  floor in Table A; the cases that put another chain in doubt for a whole reading are listed; the blank for the
  balance at N is gone.
- 7: limits added: the kinds of contract that can only end in "a route may exist, but none could be stated" are
  named. Made after an AI model compared the rows of a pilot through keyed nodes with public explorers.
- 8: if `r2.py sum` refuses, there is no table, and nothing from that run is published. Before: not stated.
- 8: the bar's base is the rows in Table A, in "only routes that need more than keys", or in line E "no route found by
  these rules", which are exclusive; line D is not part of it. Before: Table A, line D, or line E "no route found".
- 8: the headline is the one fixed at the top of this note, with X, S and M of Y only. Before: "A headline leads with
  Table A."
- 9: Ethereum's deposit contract is named, because the old-state check reads it, with no result for it; only
  `totals.md` is shown. Before: no contract named.
- Wording only: the title and status line; section 1's note that a query was proposed to the owner; section 2's note
  on accepted packages; the symbols k and t for K and D in section 4, and Y and W for two other uses of K; section 7's
  rehearsal sentence, which now says its figures come from made-up data; section 8's title and its sentence on the 500
  rows; section 10's list of packages and open items; the list of blanks.

## Blanks

{RANKING_BLOCK_OR_DATE}, {GAP}, {GROUP_SIZE}, {FIRST_BLOCK}, {LAST_BLOCK}, {OPS_A}, {OPS_B}, {CEIL_TOTAL},
{CEIL_HOST}, {GROUP_SECONDS}, {CEIL_RUN}, {RATE_WAIT}, {WINDOW}, {SCANNER_VERSION}, and every count (X, S, M, Y, U, Z,
Q, F, W).
