# Live reads (operator note)

Reads from any host other than this machine (127.0.0.1, ::1) are off by default. No environment variable
switches them on. Only the operator does, one run at a time, by passing `--live LOG` to a command-line entry point.

    python3 exposure-scanner/scan.py rows.json --rules control-1 --out run/out --live run/requests.log \
        --max-requests 200 --max-per-host 100

`--live LOG` is accepted by these entry points:

- **exposure-scanner:** scan.py, probe.py, btc.py, other_chains.py.

Other tools of the project that take `--live LOG` are not in this release.

## The log

LOG is an append-only file. It is created with mode 0600 if missing, and the run stops at once if it cannot be
written. Each line starts with the UTC time and a request id.

- **The first line** says live reads are on, with the process id.
- **Before each request**, one line is written: `send`, the host and the method. A GET adds the URL path without
  its query string. A POST (JSON-RPC) adds `rpc=` and the method names, and no path, because RPC endpoints carry
  their key there. Parameters are never written.
- **After the request**, the same id is written again with the outcome: `status N`, `read N bytes` or
  `failed <error>`.

If the line before a request cannot be written, the request is not sent. If the outcome line cannot be written,
the answer is discarded and the read fails.

Note: a GET keeps its path, since the path is what was asked of a block explorer. A GET endpoint that carries a
key in its path would leave that key in the log. Keep the log with the run's private output.

## Ceilings and rate limits

Whenever live reads are on there is a ceiling on the HTTP requests a process sends through net.py to hosts other
than this machine: one on the total, one per host (the host name in lower case, a trailing dot dropped). Every
Python request goes through net.py and is counted at its `send` line, so the counts are the `send` lines of the
log. That is all the ceiling bounds: `cast` is refused when live (it opens its own sockets), and DNS lookups are not
HTTP requests and are not counted. With live reads off nothing is counted or marked limited: only a test's no-socket
fake can be reached then.

- **scan.py and probe.py** take `--max-requests N` and `--max-per-host N` (positive whole numbers). With `--live`
  both are required; without them, or with one, zero or a non-number, the run is refused (argparse, exit 2) and
  live reads stay off. They are the only entry points that take explicit ceilings.
- **Every other entry point** gets the defaults: 200 in all, 100 per host.

**A stop.** A request that would pass either ceiling is not sent. One line is written, once:
`<time> stop request ceiling reached at <host> (<n> of <total> in all, <m> of <per-host> for this host)`. From then
on every request to a host other than this machine is refused without sending, whatever the caller catches. Each
refused read is a failed read.

**A limited host.** A rate limit is HTTP 429 or 503; a JSON-RPC error with code -32005 or 429 (also as a numeric
string); or an error `message`, or a string `data`, matching "rate limit" (also "rate-limit", "rate_limit"), "too
many requests", "limit exceeded", "quota" or "throttl", in any case. It can be a whole reply (a log API's HTTP 200
body included) or one batch item. A well-formed revert (code 3 with hex data) is an answer and never a limit,
whatever its text says. Ruling A (9 Dec) narrows X-02's "the message is never read" for one table only
(`rpc.HALTS`): an eth_call error whose (code, message) is exactly a listed pair is an exceptional EVM halt, read as
a revert with data `0x`. Each pair is one node client's text, actually seen; only invalid opcode and invalid jump
destination may be listed. Out of gas, stack errors, timeouts and every other text stay a failed read. A run
counts these calls in summary.json `halts_as_reverts`. A false positive only drops a host for the run. The host is written once, `<time> limited <host> <why>`, and is never sent another request in that
process; the unanswered items go to the next endpoint. When the main chain's endpoints are all limited, the run
stops: `<time> stop rate-limited: no main-chain host left that is not limited`. A limited or stopped read is a failed
read, never "no code", none found or an empty list.

**A host that cannot serve the reading (9 Dec).** Dropped, not limited: written once, `<time> dropped <host>
<why>`, listed in summary.json `dropped_hosts`, not asked again in that process, and never counted by the run's
rate-limit rule. Two cases. No HTTP answer at all `net.DOWN_AFTER` (3) times in a row: a refused or reset connection,
a TLS failure, a name that does not resolve, a timeout (an HTTP status, 403 included, is an answer and resets the
count). Or a method not served: a whole reply (an HTTP 200 body included) or one item's error whose text says
"method ... not available"; a real limit is checked first, and a revert-shaped error never drops a host. A failed
request names the exception's class and its reason's class, never the reason's text: `host: URLError (SSLError)`.
A whole reply -32044 "Too many requests in a batch. Max allowed: N" to a request of more than N calls is the host's
batch cap, not a limit: the call is asked again in requests of at most N, and later requests that start at that host
are split to fit (`rpc.BATCH_MAX`, for that process).
The driver r2run.py holds its own asks (`net.hold`): when none of them gets an HTTP answer from any host, the
misses count for no host and drop none.

**Old state (X-CANARY, round 2).** A host that no longer holds block N's state can answer well-formed defaults ("0x"
code, "0x0" nonce, a zero slot, an empty call). Before the first row, scan.py asks the first hosts of two different
operators for block N's header and three reads of Ethereum's deposit contract
(0x00000000219ab540356cbb839cbe05303d7705fa) at N: its code, its balance and its deposit_count (slot 0x20). An
operator is a host's registrable domain (`rpc.operator`, its last two labels: the 17 endpoints in rpc.py make 9).
The relays in `rpc.RELAYS` (llamarpc.com, 1rpc.io) never count as one of the two. The two hashes and the three answers
must be equal (compared in lower case), usable, and the code not empty; else the run is refused (exit 1). Those
answers are the canary. Every later main-chain request carries the three canary items first, in the same batch, with
ids none of ours uses, and never more than 40 items in all, so the ceilings count as before. A canary answer that is
present and not the reference throws the batch away and drops the host: written once, `<time> dropped <host> <why>`,
listed in summary.json's `dropped_hosts` with its reason (never in `limited_hosts`), and not asked again. A canary
item missing from the answer, or an error, is no answer: the batch goes to the next host and nothing is dropped. A
null answer to a canary item is present and wrong: the host is dropped. With
no main-chain host left the run stops: `<time> stop canary: no main-chain host left that is not dropped or limited`.
The block hash two operators gave is also compared with the header the run uses, after it is read, from the hosts or
from the fixtures. A row whose target has no code at block N is failed, "could not be checked: no code at block N" (a
self-destructed target too), never a one-key row. A replay sends nothing and checks no canary; with `--replay` and
`--record` the canary is picked before the first read the fixtures lack, and a failed pick stops the run.

**What the canary does not vouch for.** The other items of its request: it assumes one back end answers one HTTP
request, so a host that answers the canary from a back end with the state and the rest from one without is not
caught (pinned by a test named for this limit). BNB at its pinned block carries no canary; the evidence chains carry
their own (below). Log history. Two operators can also share one back end: drpc.org, and any shared back end
behind the other operators, stay a stated residual.

**`--operators a,b`** (scan.py): only hosts of those operators are asked, on every chain, in the order given. A name
that matches no host, a relay, or a choice that leaves any chain in rpc.py with no host is refused (exit 2) before
anything is sent; every choice therefore needs an operator for polygon (drpc.org or tenderly.co). `--operators` with
`--values` or `--logs blockscout` is refused the same way: those reach hosts outside the set.

**Grouped reads (X-BATCH).** Discovery asks, as one request of up to 37 reads plus the canary, the reads its code is
about to make anyway: every pattern's next read (each pattern is run against the reads already held and stops at the
first it lacks; those are fetched together, round after round), each power-test function's first template from every
sender and the contrast, and every sweep selector outside the dictionary. The reads, results and records are the same
as read one by one; a grouped request that fails or is refused is dropped whole and the reads are made one by one as
before. A grouped answer that the one-by-one check refuses (a slot that is not one 32-byte word) is neither recorded
nor kept: that read is made alone. A replay without `--record` groups nothing; with `--record` the canary is picked before the first grouped
request, as before the first single read. When a run aborts partway through a contract (a host fails or the run
stops), reads grouped for it and not yet used are still recorded in `calls.jsonl`: they are true reads made, and no
result changes. A row's command records hold only the reads that row asked (ROW-INDEP).

**Rows (ROW-INDEP).** Each row is discovered alone, with its own candidates and graph, so its result, graph,
evidence and annotations are those of a run of that row alone; only the read cache is shared, so a read one row
made is not sent again for another, and a run of n rows sends at most what the n rows sent alone. The rpc log
backend's span budget is per row too. An unexpected error in one row fails that row only ("discovery failed:" and
the error's class); a stop still ends the whole run. Each row reads each evidence chain's newest block itself, at its
first read there (F2b), so a row reads in the run as it reads alone at that block, with one exception: an evidence
host dropped in an earlier row is not asked again (doubt only, never a better answer).
Pattern 26 gates `mint` on T when `isMinter(address)` gives no clean false and T's own code holds its selector, or
the code that serves T holds it: a clone's target (EIP-1167, EIP-7511), else the implementation in the first set
proxy slot (the one the sweep uses), both found by reads of T alone. A slot or code answer that is null or
malformed, or T's code that delegates with no logic found (a beacon proxy among them: the beacon is not followed),
leaves T not resolved; in a run the null or malformed answer is an endpoint fault (ruling 23): `read-failed`. Only one
hop is searched: a second hop (a logic with no code, a clone, an EIP-7702 delegation, short delegating code, or T
itself) gives no gate and leaves T not resolved (`unknown-interface`), as the sweep marks it too.

**Evidence chains (F2, F2b).** Under control-1 each evidence chain's newest block is read once per run, before the
first row, for the canary's floor (tape chain `<chain>#head`); then each row that reads the chain reads its newest
block n again at its first read there, and then the header of block n - 2 (`scan.ROW_LAG`; F2b review F1: one
load-balanced backend a block behind the one that gave the head still holds it), both on tape chain `<chain>#row`
with the row id after the read's params; that row's reads on the chain are at n - 2 (F2b, review 09 finding 1: a
host keeping about 100 recent states loses one block pinned for a whole group within seconds to minutes). The
`eth_getBlockByNumber latest` lines are the only `latest` lines a recording holds; one read has one answer, and the
replay takes each row's numbers from that row's own lines. An evidence chain's `chains_read` entry gives the block
the row read at (`block`) and its time (`read_utc`), from that block's own header, and its evidence records name that
block (`cast code|nonce ... -B N`, `cast block N`), not `latest`. A failed or malformed head read, a head older than
the main block's time, or no main-block time at all, leaves that chain unread: every account the run reads there is
`read-failed`. For a row: a failed or malformed newest block or read-block header, a read block whose time is before
the main block's, or a read block below the floor's block, makes that row's accounts there `read-failed`; the same
second as the main block passes, here and for the floor's block. The next row reads its own. **A dropped evidence
host is lost for every later row of the reading**: a host whose canary answer fails (low, malformed, an error, none)
is not asked again in that reading, so a later row may end `read-failed` that alone would have been read. A read at the number that fails on every
host (a host with short history answers an error and the next host is asked) makes that account `read-failed`.
Neither is ever not-seen, and no row fails for it. A fixture set holding any other read at `latest`, or a head line
under the chain's own name (one head per run, F2), is refused ("record again"); one recorded before the read-block
header (F2b's first form) lacks its `#row` header lines and stops at that missing read.
**Evidence-chain canary (F2).** The same mechanism as the main chain's (rpc.Rpc `canary`, one extra item in every
request, a host whose answer fails is dropped and asked no more), with a floor in place of a reference: right after
the head N, block N-2 (`ROW_LAG` below, so every row's read block is at or above it) is read with its transactions
(`eth_getBlockByNumber N-2 true`), and if it holds no ordinary signed transaction (types 0x0 to 0x4; system, deposit
and other types are skipped), blocks N-3 down to N-12, but none whose
time is before the main block's (F2b, review 09 finding 3: the floor proves state at its own block; the pick stops
there, doubt). The first such transaction's sender is recovered from its signature (its signed encoding must hash to
its `hash`), and "that sender's nonce at the row's block is at least its nonce + 1" (a nonce never falls) rides in
every request to the chain except the header reads (each newest block, each read block's header, the end check),
which go without it. Every canary
answer is compared to the floor only, never to an earlier answer. A host that answers below it, malformed, with an error or not at all is dropped
(evidence hosts are each one chain's). No host left: the read fails, and its account is `read-failed`. A block not
read or malformed, no such transaction within the bound, an error in the pick, or no canary at all (a chain client
that cannot carry one, a replay without the block lines): the chain is in doubt for the run, never unchecked. The
block reads and every canary answer are recorded (a passing one as the host gave it, any other as an `error` line;
two answers that differ only in hex case are one); a replay picks the same transaction
from them and sends nothing. summary.json `evidence_canary` gives per chain `block` (the floor's block), `source` (its look-back
depth below N, 2 or more), `checks` (canary answers judged), `dropped` (hosts dropped), `doubt` (why the chain is in
doubt), `full_tx_block` (a block with its transactions was served; null: never asked), `end_readable` (one read, after
the last row, of the header of the OLDEST block any row read at on that chain, the one most likely gone, gave the hash
that row read; recorded and replayed; null: not asked: no row read there, the chain is in doubt, the reading
stopped, too few requests or too little time were left for the read with every retry it may make, or a replay's
recording lacks the read) and `rows_in_doubt` (rows in doubt because of that chain). It is a report: r2.py does not
read it, the driver r2run.py prints and journals
it, and `checks` is 0 in a replay. When a chain in doubt makes every account read-failed, the run prints, and
results.md holds, "all N rows in doubt: evidence chain X had no usable host". Cost per reading: per evidence chain 1 head read and 1 to
11 block reads with transactions (large replies) and 1 header read at the end, plus (F2b) for each row that reads that
chain 2 reads: its newest block and the header of the block it reads at (4 chains). A failed read is asked again, up
to twice per host, so these are counts of reads, not a bound on requests; the canary adds an item, not a request. Not vouched for: that each
evidence host serves blocks with their transactions was not measured here; a host that does not leaves that chain in
doubt. On a fast chain a row whose reads there outlast a short-history host's window (arbitrum blocks are about 0.25 s
apart) can fail the canary at its block: that host is dropped for the rest of the reading, and every later row reads
only the hosts left, or none (`read-failed`).

**What the run reports.** scan.py ends the run on a stop: no row in progress is listed as scanned, summary.json is
still written, and the exit code is 1 (also when the stop hits the block-header read, which is otherwise exit 3).
The exception is a stop before the block is pinned (a run without `--block`, on its first reads): then no
summary.json is written, and the run ends with the error and exit 1. summary.json carries `http_requests` (per
host), `http_total`, `ceilings`, `stopped` (null or the reason) and `limited_hosts`. probe.py prints the same as one
`http requests: {...}` line at the end. In probe.py a rate-limit answer is its own class, `limited`, which never
equals an expectation; that host is not asked again. probe.py exits 1 after a stop or when any endpoint was limited.

**There is no resume.** A stopped run is a partial result: the rows listed as scanned stand, the rest were not read.
A later attempt is a new run. So it is for the driver r2run.py: its groups not reached count as could not
be checked, and when it ends without its end-of-run block check, `r2run.py end` makes that check later and
reads no row. The driver does wait, without reading, while no host of either operator set gives any HTTP
answer to its newest-block ask, and goes on when a host answers.
A run recorded with `--record DIR` that stops ends its `calls.jsonl` with one line
`{"stop": "<reason>"}`, also when the stop came in `--values` or `--bundles`. The reads the stop refused were never
sent and are not in the recording (only reads that failed at the hosts are `error` lines). Its `--replay` stops at the
same point: the first read the recording lacks. It exits 1, and summary.json says `"stopped": "replayed: <reason>"`.
A stop in discovery replays with the same rows as scanned (none). A stop in `--values` or `--bundles` is not met by a
replay's reads, so the replay stops right after discovery, before any row: no row, where a bundles stop had kept its
rows. Never more rows than the recorded run. A stop line that is not the last line, or a second one, refuses the
recording when it is loaded. A recording that is damaged (a read missing) and also ends in a stop replays as a stop
at the missing read, not as "missing reads". A reader without this rule refuses the stop line as "not a fixture
line", so a stopped recording is never read as complete. format.json is unchanged.

## The endpoint check (probe.py)

endpoints.json for the check, from rpc.py's Ethereum list (run from the project folder; it refuses to overwrite):

    python3 exposure-scanner/endpoints.py --out endpoints.json

The calls are exposure-scanner/probe_calls.json. Each revert call carries its `source` and its `data_rule`.

## How each route is covered

- **Python reads:** all of them go through `net.py`.
- **`cast`:** no module in this folder runs it. `cast` opens its own sockets, may send several requests per call
  and retry on its own, and its 429 never reaches net.py, so the ceiling could not bound it; the project's tools that
  run it (not in this release) refuse every endpoint that is not this machine, live reads on or off.
- **Test runs:** `PYTHONPATH=tools/nonet` blocks Python sockets to anything but this machine. Tests reach `net.py`
  only through a fake handler marked `no_socket = True`, and those requests are logged too, to a temporary file.

## Still outside

- **Non-Python tools other than `cast`:** forge, openssl and anvil are not logged. anvil stays on loopback.

## Known limits

- **No canary on the other chains (X-CANARY, out of scope).** See "What the canary does not vouch for" above.
- probe.py's old-state rows read the deposit contract's code, balance and deposit_count at one absolute block for
  every endpoint (the first endpoint's latest - 2000). An endpoint serves old state when its code is not empty and its
  three answers equal those of endpoints of two operators, relays not counted (an endpoint that ignores the block tag
  answers newer values). probe.py exits 1 when fewer than two operators serve it.

- With `--logs rpc` a StarkWare governor's upgrade delay always reads 0, as a floor (ACC-FIX F-3): logs over rpc are
  never complete, so they cannot show that no implementation is queued.
- One `no_socket` test handler lets every https host through to that handler; a test that wraps the real urlopen
  in such a handler is stopped only by the test runner's socket block (tools/nonet). (X2, accepted)
- Every URL, `cast` endpoints included, is checked by `net.check_url`: https, or http to loopback only, and no
  backslash, `@`, whitespace, control or non-ASCII character anywhere, so two parsers cannot disagree on its host.
