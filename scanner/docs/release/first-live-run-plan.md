# First live run ("release two"): plan for the owner's approval

Status: the owner has approved items 1 to 3 of part 8: the list source, read-only live reads and the pilot's
ceilings. Item 4, the full reading's numbers, waits for a pilot that sizes it.

The pilot rows have been read through public nodes, on 9 December 2026, and since then through keyed nodes of two
operators. No reading of the 500 has been made, no
pilot row is counted and no pilot figure is published. Every command in this plan is either run offline against local fake
nodes by `tests/test_live_run_plan.py`, in the order written here, or marked "not run" with the reason. That test
fails if a command that is not marked is not run.

**Aim.** The top 500 Ethereum contract accounts by ETH balance, ranked by us at a stated block. For each one: routes found,
how few keys can use a full power and how short a delay, and whether every key of the route was seen exposed; each
figure a floor on the risk, never a total. Totals only. No address and no name is shown. The method and the publication bar are in
`docs/release/release-two-method.md`.

**The list.** The owner's yes is needed for the source of the 500 addresses (a download or an account). The list
goes in the work folder as `$RUN/list.txt`: exactly 500 lines, one address per line, in rank order, with no header and
no blank lines.

## 1. Before the first live read

All commands are run from the project folder.

Work folder, one of your choice: `RUN=/path/of/your/choice` (not run: a shell setting; the test sets `$RUN` to a temporary folder).

1. ROW-INDEP must be accepted before the first live read, and its files must be on the accepted list (`tools/accepted.sha256`). With it, each
   contract is read as if alone in the run, so cost grows in step with the list. The rehearsal checks this on counts.
2. The rehearsal, `tests/test_live_run_plan.py`, passes on the tree that runs, with ROW-INDEP in it.
3. Make the work folder: `mkdir -p $RUN`
4. The scanner is the accepted one. This must pass, with no line other than OK:
   `shasum -a 256 -c tools/accepted.sha256` (not run: it passes only on an accepted tree, and the rehearsal also runs
   on trees under change).
5. Write down the scanner version. {SCANNER_VERSION} is the SHA-256 of `tools/accepted.sha256` at the run:
   `shasum -a 256 tools/accepted.sha256 > $RUN/scanner-version.txt`
6. The publication bar is frozen first. The method note holds the bar (its section 8) and is frozen with its hash
   (its section 10), written into `docs/release/release-two-method.frozen.sha256` (one line, in the format
   `shasum -a 256` prints). That record is rewritten only for an amendment that the note itself lists under
   "Amendments since the first freeze", and never after a reading of the 500 has begun. Before a reading, check that
   the note is still the frozen one. This must print OK:
   `shasum -a 256 -c docs/release/release-two-method.frozen.sha256`
   If that file is missing or the check fails, there is no live read.
7. Make the row files. The pilot takes every 50th line of the list: lines 50, 100, up to 500. That is 10 contracts.
   - `python3 exposure-scanner/r2.py rows $RUN/list.txt $RUN/rows.json`
   - `awk 'NR % 50 == 0' $RUN/list.txt > $RUN/list-pilot.txt`
   - `python3 exposure-scanner/r2.py rows $RUN/list-pilot.txt $RUN/rows-pilot.json`

   The pilot's rows are numbered r001 to r010 by the pilot list, not by their place in the 500.

## 2. The blocks

- The rows are read in groups of {GROUP_SIZE} rows, in rank order: rows 1 to {GROUP_SIZE}, then the next
  {GROUP_SIZE}, and so on. {GROUP_SIZE} is 10, 5 or 2, set from the pilot's time by the rule in part 4, which is fixed
  before the pilot. The driver, `exposure-scanner/r2run.py`, fixes the groups in its journal before the first
  read.
- Each group is read at its own block, N_g: 2 blocks behind the lower of the newest blocks that the two operator
  sets report when the group starts (2, so that a host one block behind, or a reorganisation of one block, still finds
  N_g; anything deeper voids the group through the block checks). The driver picks it; no block is chosen by hand.
- Both readings of a group read N_g side by side. They ask different operators, so they can run at the same time.
- Before its first row, each reading asks hosts of two different operators for N_g's header; their block hashes must
  be equal, or that reading is refused.
- After a group's readings, and once more at the end of the run, the driver asks two operators for N_g's block hash
  again. If it changed, or no answer came, every row of that group is "could not be checked".
- A group's time bound is never more than the state window allows, (100 − 2) × 12 = 1,176 s; the driver refuses a
  longer one.
- The local rehearsal cannot show a moving chain head or a host's short history; the pilot is the first place both
  are exercised.

## 3. The check lines the scanner expects from each host

Each reading is one scan.py run at its group's block, called N in this part. Before the first row, the scanner asks
the first hosts of two different operators (relays do not count) for:
- block N's header: both block hashes must be equal;
- three reads of Ethereum's deposit contract at block N: its code, its balance and its deposit count (a storage
  word). Both answers must be equal, and the code must not be empty.

If either check fails, the reading is refused and reads no row. After that, the same three reads ride first in every
main-chain request, to every host. A host whose answer to them is present and differs is dropped for the rest of the
run, and that request is thrown away. So each operator set must hold at least two operators on the main chain that
are not relays, and a host on every chain the run reads (the scanner refuses a set that leaves a chain with no host).

There is no separate endpoint check. Each reading's own first requests check each host at block N before the first
row.

## 4. The pilot: 10 contracts, one group, both readings

The two operator sets {OPS_A} and {OPS_B} share no operator. The pilot is one driver run on the pilot rows, as one
group of 10. The driver starts the group's two readings side by side, each into its own folder with its own recording
and request log; replays each offline from its own recording and compares it; checks each request log against its
reading's request count; and writes every step to its journal before the step happens. Then the totals:

- `python3 -E -s -X pycache_prefix=$RUN/pycache exposure-scanner/r2run.py $RUN/rows-pilot.json --run $RUN/pilot --group 10 --lag 2 --ops-a {OPS_A} --ops-b {OPS_B} --group-requests 4000 --group-per-host 3000 --group-seconds 1176 --run-requests 16100 --run-seconds 10800 --rate-wait {RATE_WAIT} --accepted tools/accepted.sha256 --scanner-dir exposure-scanner`
- `python3 -E -s -X pycache_prefix=$RUN/pycache exposure-scanner/r2.py sum $RUN/rows-pilot.json $RUN/pilot/journal.jsonl --out $RUN/pilot-totals`

The pilot run's 16,100 requests hold two attempts of two readings at 4,000 each, and 100 for the driver's own block
reads. The pilot's time bound per reading is the state window, 1,176 s. Its window is 10,800 s, counted from the driver
run's start: the driver keeps at most (16 + 8) × 90 + 1,176 + 120 = 3,456 s free before each attempt, so two attempts
fit. The driver does not start an attempt that could pass its window.

**The pilot report.** For each reading and each evidence chain, the driver prints and journals whether a block with
its full transactions was served, where the canary came from (how many blocks below that chain's newest block at the
reading's start), how many canary checks were made, which hosts were dropped, whether the oldest block any contract
read at on that chain was still readable at the end of the reading, and how
many rows ended in doubt. A chain with no usable host also prints "all K rows in doubt: evidence chain X had no usable
host". The owner sees this report before approving the full run.

**The go rule, fixed before the pilot.** The full run is asked of the owner only if the pilot meets all four:
1. at least 8 of the 10 rows are outside "could not be checked" in each of the three share tables of
   `$RUN/pilot-totals.json`, where a row is counted only when both readings agree;
2. both readings agree on every row written: the pilot totals list no row whose readings differed;
3. the pilot's time fits the state window at a group size of 10, 5 or 2: `r2run.py size` (below) prints a group
   size, because 3 × dur × {GROUP_SIZE} / 10, rounded up to the next whole second, is at most 1,176 s for one of them.
   The request figures it prints are reported to the owner with no pass or fail, because the ceilings are derived
   from them;
4. each of the 10 rows was compared by hand with what a public explorer shows (not run: done by people), and any
   difference in the favourable direction (fewer keys exposed, more keys needed or a longer delay than the explorer
   shows) stops the run.

A pilot that misses the rule is reported to the owner as it is, with what it measured, and the full run is not asked
for. The Table A count is not part of the rule; the pilot totals print it (`$RUN/pilot-totals.md`, Table A), and the
report to the owner gives it.

**The ceilings come from the pilot.** The full run's group size and ceilings come from the pilot by a rule fixed before it. The real pilot plans 10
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

- `python3 -E -s -X pycache_prefix=$RUN/pycache exposure-scanner/r2run.py size $RUN/pilot/journal.jsonl $RUN/rows.json`

It reads only the pilot's journal, the two `summary.json` files of the pilot's last attempt and `$RUN/rows.json`, and
sends nothing. It exits 0 when it prints a group size, 1 when the full run is not asked for, and 2, printing no figure,
when a file is missing or malformed. The factor is 3 because ten contracts are a small sample and real contracts differ
in size: on local test contracts the cost of one contract already ranges from 53 to 127 requests. The owner approves
the printed numbers before the full run. A reading that reaches its ceiling or its time bound stops, and its group counts as could not be checked (part
6).

**Request estimate (local).** Every figure here is from local test contracts and a local fake node, not from a live
host. The live figure comes from the pilot. Read alone, one contract cost one reading this many main-host requests:
53 for a plain owner key, 127 for a 2-of-3 multisig wallet, and 111 for a timelock with a proposer. So the local
figure is 53 to 127 per contract per reading. Two readings double it. Requests to other chains come on top and are
not in this estimate. Per reading and other chain (four of them) they are: for each contract that reads there, two
header reads (the newest block, and the block it reads at); and once, a newest-block read, 1 to 11 blocks read with
their transactions, and one header read at the end. A failed read is asked again, up to twice per host.

| Run (local figures) | Main-host requests, one reading | Both readings | Time, one reading (0.35 s pause only) |
|---|---|---|---|
| Pilot, 10 contracts | 530 to 1,270 | 1,060 to 2,540 | 3 to 8 min |
| Full, 500 contracts | 26,500 to 63,500 | 53,000 to 127,000 | 2.5 to 6.5 h |

The time column counts only the pause between requests. Network time comes on top.

## 5. The full run and the totals

The full run is one driver run on all 500 rows, in groups of {GROUP_SIZE}, with the same disjoint operator sets, then
the sum of its groups:

- `python3 -E -s -X pycache_prefix=$RUN/pycache exposure-scanner/r2run.py $RUN/rows.json --run $RUN/full --group {GROUP_SIZE} --lag 2 --ops-a {OPS_A} --ops-b {OPS_B} --group-requests {CEIL_TOTAL} --group-per-host {CEIL_HOST} --group-seconds {GROUP_SECONDS} --run-requests {CEIL_RUN} --run-seconds {WINDOW} --rate-wait {RATE_WAIT} --accepted tools/accepted.sha256 --scanner-dir exposure-scanner`
- `python3 -E -s -X pycache_prefix=$RUN/pycache exposure-scanner/r2.py sum $RUN/rows.json $RUN/full/journal.jsonl --out $RUN/totals`

Each group's two readings go into their own folders under `$RUN/full/`, named by group, attempt and set (`g001-1-a`,
`g001-1-b`). The folder's last part is the run id, so the two readings of a group never share one. After each group
the driver replays each reading offline from its own recording, with no network and no `--live`, and compares it with
`r2.py compare`. Before every group it refuses to go on if any file on the accepted list has changed, or if any file
under `exposure-scanner/` is not on it, except four named caches that a release-two reading does not read (tested). The driver and the sum start with Python's options -E, -s and -X
pycache_prefix, so no environment setting, user site folder or cached code in the scanner folder takes part; each
refuses to run without them.

**What `r2.py sum` refuses**, writing nothing: a row in two groups or in none; groups that differ in row file, rules,
scanner version or operator sets; and whatever `agree` refuses on a group's two finished readings:
- the same recording file given for both readings (also through a link). Two recordings with equal bytes are fine:
  a recording holds no host and no run id;
- two readings with the same run id, that is, the same output folder name;
- a replay, a reading that made no request, or a host or operator that made requests in both readings;
- readings at different blocks, endpoint lists or row lists.

A group whose reading was refused, stopped, crashed or could not be compared is no refusal: every row of that group
counts as could not be checked, and the other groups are unaffected. So does a group whose two readings give one
block number two different hashes.

**Limits.**
- The exposure line is a floor. A key's use that sits in a wallet of another row is not seen from this row.
- A power granted in an outside contract that the target does not point to is not seen.

**The limit of `agree`.** It checks the two readings' own records. It does not check that they were made honestly. A
full forgery, a copy of one reading with its run id, hosts and every result renamed, passes.

## 6. Stop rules

A reading stops on its own when:
1. the check lines of part 3 fail before the first row;
2. every main-chain host has been dropped or limited: a host that answers with a rate limit (HTTP 429 or 503, or a
   JSON-RPC limit code) is dropped, and so is a host whose answer to the check lines is present and wrong;
3. a request would pass its ceiling, `--max-requests` or `--max-per-host` (the driver sets them from the group
   ceilings): it is not sent, and the reading stops there;
4. its time bound is reached (`--max-seconds`, the group bound): no request leaves after it.

A stopped reading writes no rows; its group then counts every row as could not be checked, and the other groups are
unaffected. A group where neither reading wrote rows is read once more, automatically, at a new block, unless no newest
block was found for it; the earlier attempt is recorded. A group where rows were written is never read again.

The driver, on its own:
5. waits {RATE_WAIT} s before the next group after a reading in which a host asked us to slow down, and ends the run
   after three such readings from one host; and pauses when no host of either operator set gives any HTTP answer to its
   ask for a group's newest block (the machine's own connection is down): it asks again every {RATE_WAIT} s, drops no
   host for not answering, and goes on with that group when any host answers;
6. ends the run before a group, or during a pause, when it could pass the run's request ceiling ({CEIL_RUN}) or its time
   window ({WINDOW});
7. ends the run when a replay does not reproduce its reading, when a reading's request log does not match its
   request count, or when a scanner file has changed.

Groups not reached count as could not be checked. When the operator stops the run (an interrupt, or SIGTERM or SIGHUP,
which a closed terminal sends), each group already read gets its end-of-run block check like any other and still counts
if its block hash is unchanged; when the run ends because a host asked us to slow down three times or no driver host is
left, the driver sends no further request; when it ends before a group because of its request ceiling or window, the
end-of-run block check is still made within the reserve kept for it. When the driver ends without the end-of-run block
check (it was killed, the machine lost power, the run ended by a rate limit or with no driver host left, or no host of
either set answered the check), the operator makes it with `r2run.py end`, through the same code, within the run's
request ceiling and its window counted from the run's start, and asks no host that asked us to slow down. It reads no
row. It is refused while the driver or any of its readings still runs, once the check is made, and when the row file,
plan, accepted list, scanner files or hosts are not the run's own. It is all or nothing: unless both operator sets
answer for every group read, nothing is recorded and it is made again. A group read before the driver ended then counts
as if the check had been made at the end of the run; a group begun and not finished counts as could not be checked and
is never read again. A group whose end check was not made counts as could not be checked.

The operator stops and does not go on when:
8. a "live reads are off" or "request log not writable" refusal appears;
9. a chain-id mismatch appears: a host gives another chain's id, or the scanner prints that a chain was not read;
10. more than 2 of the 10 pilot rows, or more than 10% of full rows, end "failed" or "read-failed" (for the pilot,
    the go rule decides);
11. `r2.py sum` refuses.

## 7. What is written where

| Path under `$RUN` | What |
|---|---|
| `scanner-version.txt` | {SCANNER_VERSION} |
| `list.txt`, `list-pilot.txt`, `rows.json`, `rows-pilot.json` | the owner's list and the row files |
| `pilot/`, `full/` | each driver run: `journal.jsonl`, `driver.log` (the driver's own requests), `rows-gNNN.json` (the group row files), `accepted.sha256` (a copy of the list), `r2run.lock` (held while the driver or any of its readings runs), and `journal.torn` (only when `r2run.py end` cut off a torn last journal line) |
| `gNNN-K-x/` in a run folder | the reading of group NNN, attempt K, set x (a or b): `summary.json`, `results.md`, results, graphs, evidence |
| `gNNN-K-x-fx/`, `gNNN-K-x.log`, `gNNN-K-x.out` | that reading's recording (`calls.jsonl` with its format file), request log and console |
| `records-gNNN-K-x/` | its row records, so the run never writes the scanner's default records folder |
| `gNNN-K-x-replay/` | its offline replay |
| `pycache/` | compiled code of the driver and the sum, outside the scanner folder |
| `pilot-totals.json` and `.md`, `totals.json` and `.md` | the sum of the groups |

All of it stays internal. Only the totals table may be shown, under the method note's rules.

The scanner reads its rows from the row file it is given. A release-two run reads no other address list: the older
control-0 scan's address list is not an input of the control-1 path.

## 8. What the owner is asked to approve

1. The source of the 500 addresses, and the download or account that gets it.
2. Read-only live reads to the endpoints in `exposure-scanner/rpc.py`, split into the two operator sets {OPS_A} and
   {OPS_B}.
3. Before the pilot: its ceilings, 4,000 requests, at most 3,000 per host and 1,176 s per reading; 16,100 requests
   and a window of 10,800 s for the pilot run; the lag of 2 blocks; and the wait after a rate limit, {RATE_WAIT} s,
   for both runs.
4. After the pilot, the numbers `r2run.py size` prints from it by the rule in part 4: the group size {GROUP_SIZE}; the
   group ceilings {CEIL_TOTAL}, {CEIL_HOST} and {GROUP_SECONDS} s, per reading; the run's request ceiling {CEIL_RUN};
   and its time window, {WINDOW} s. The rule and the formulas do not move; the owner approves their results.
5. No other figure: every other number of both runs is fixed in this plan.
6. Output: the totals table only. Everything else stays internal.
