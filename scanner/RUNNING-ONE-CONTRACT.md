# Running it on one contract

How to scan one contract on Ethereum with this folder, and how to read what it writes.

**How these commands were checked.** Every command below was run, in the order given, by a script that an AI agent
wrote for this guide and that is not part of this folder. It ran them in a copy of this folder against made-up
contracts served by local fake nodes, the same kind the tests use, and never against a real host. The one command
marked "not run" says why. None of these commands has been run against a real node as written. The run driver, which
runs this same scanner, has been run through real nodes for pilots (`KNOWN-ISSUES.md` section 1). The figures quoted
below come from the offline run.

A scan with `--live` sends read requests to public nodes. Run it at your own risk and within their terms.

## The commands

From a clean checkout (Python 3; the scanner uses its standard library only, and it was run only on Python 3.14.7):

1. `git clone https://github.com/Post-Quantum-Society-PQS/pqs-open` (not run: it fetches the repository over the
   network.)
2. `cd pqs-open/scanner`
3. `mkdir one`
4. `echo 0xYOUR_CONTRACT > one/list.txt`, with your contract's address in place of `0xYOUR_CONTRACT`. The mixed-case
   checksum is not checked, so copy the address exactly.
5. `python3 exposure-scanner/r2.py rows one/list.txt one/rows.json` makes the row file: one row, `r001`, whose target
   is `eip155:1:` and the address in lower case. It prints `wrote 1 rows`.
6. `python3 exposure-scanner/scan.py one/rows.json --out one/run1 --records one/records --logs rpc --live one/requests.log --max-requests 1000 --max-per-host 1000`
   scans it through public nodes.

The run asks a host for its newest block, then reads the contract and everything that controls it at that block.
`--logs rpc` also reads event logs, as the project's own runs do: holders of roles are looked for there, and each is
then confirmed at the block. Without it, routes through roles stay "not resolved"; with it, a role list is still
never shown complete (`KNOWN-ISSUES.md` section 6). `--out`
must name a new or empty folder: each run is written into its own. The exit code is 0 when the contract was scanned
and 1 when it failed or the run stopped; `results.md` gives the reason. If no host of `ethereum` or `bnb` answers when
the run asks for that chain's newest block, it writes no run folder and no record and exits with code 3; its last line
says so, and the hosts it tried are in the request log. Without `--live LOG`, live reads are off: no host is asked,
and it prints one line, which says how to turn them on.

## With your own node

A node address that carries a key goes in a private endpoints file, never on the command line. Write
`one/endpoints.txt` with a text editor, so the key does not reach your shell history, one line per chain:

`ethereum https://YOUR-NODE/YOUR-KEY`

The chain names are `ethereum` and `bnb` (where keys are also looked up) and `base`, `arbitrum`, `optimism` and
`polygon` (read for signs that a key has been used). Each URL must start with `https://`, and one host may serve one
chain only. Then:

7. `python3 exposure-scanner/scan.py one/rows.json --out one/run2 --records one/records --logs rpc --live one/requests.log --max-requests 1000 --max-per-host 1000 --endpoints one/endpoints.txt`

Your URL is asked first for its chain; the public hosts stay in the list after it, and chains without a line of yours
are read through public hosts only. What the scanner writes holds your node's host name, never its URL: every part of
the URL's path and every query value of 8 or more characters is replaced by `[key]` wherever it would appear. A key
shorter than 8 characters is not hidden. In the offline run, the made-up key appeared in no file the run wrote and
in nothing it printed, and the made-up host appeared in the request log.

## Where things land

- `one/run1/results.md`: two lines for the contract (below). `cat one/run1/results.md` shows it.
- `one/run1/results/r001.json`: the figure behind each line, for each of the eleven powers.
  `python3 -m json.tool one/run1/results/r001.json` shows it.
- `one/run1/evidence/r001.json`: every read the result rests on, written as a command line of the `cast` tool
  (`cast call`, `cast code`, `cast nonce` and others) with its block number and the output it got, so the reads can
  be made again against a node of your own at that block.
- `one/run1/graphs/r001.json`: the control graph the routes run through; `summary.json`: the block, the requests
  sent per host, and the state of each chain read.
- `one/records/r001.json`: the contract's record. Each run adds a version to it: the block, the run folder's name
  and the state `scanned` or `failed`. Without `--records` the record goes to `index/records/` inside this folder.
- `one/requests.log`: every request, written before it is sent, with its host and method but not its parameters.

## Reading the result

`results.md` gives two lines: the full-power line (the power among acts-as, upgrade, move-funds, mint and
grant-roles that comes first by the rulebook's order) and the limited-power line (among pause, freeze, veto,
rate-limit, parameter and other-limited). Each line ends in one of these forms:

- `1 key`, `N keys`: the route found with the fewest keys needs that many keys to act, with no delay.
- `N keys after H h`: the route also waits H hours before it acts. `(at least)` after it means the delay read is a
  floor.
- `at most N keys; not resolved: …`: a route with N keys was found, and some routes could not be followed to the
  end, for the reasons listed; one of those might need fewer keys or less delay.
- `not resolved: …`: no route could be followed to the end. The reasons say why, such as
  `members-not-enumerable` (a list of holders that public reads cannot show complete) or `read-failed`.
- `token vote`, `hash-based signatures (T of N)`, `no route found`: a route that needs a token vote, one that needs
  hash-based signatures, or none at all.

In `results/r001.json`, each power's entry gives `keys` and `key_ids` (the keys of that route), `delay_seconds`,
`route_edges` (the steps of the route, by their ids in `graphs/r001.json`) and how many of the route's keys have
shown their public key: `visible` (the key's address has sent a transaction or made an EIP-7702 delegation on a
chain read), `probably_visible` (inferred: an owner of a multisig wallet that has executed transactions) and `not_seen`.

Two lines can appear above the contract's lines:

- `all 1 rows in doubt: evidence chain eip155:10 had no usable host`: a chain read for signs of key use gave no usable
  answer, so the keys' state could not be read and the result says `read-failed`. Run again later, or give that chain
  a node of your own.
- `- failed: could not be checked: no code at block …`: the contract had no code at the block read (a host without
  that block's state answers so, and a contract that destroyed itself too). Other failures name their own reason.

One run is one reading. The project's published count needs two readings that agree (`docs/release/`), so a single
run is not a figure of that count. What a figure cannot show, and what "could not be checked" covers in the count,
are in `KNOWN-ISSUES.md`, sections 6 and 5.

## What it costs

The code sets no number of requests per contract. It reads the contract and every contract and key it finds that
can control it, up to 8 steps deep, and looks up each key on the other chains named above. Each request carries at
most 40 reads, fewer when a host has asked for smaller batches. In the offline run, the made-up contracts took
88 requests in all for a contract owned by one key (at most 47 to one host) and 164 for one owned by a 2-of-3
multisig wallet (at most 113 to one host). A real contract with more behind it takes more.

`--live` needs both ceilings: `--max-requests N`, the requests in all, and `--max-per-host N`, the requests to any
one host. `--max-seconds S` adds a time bound. When one is reached, no further request is sent, the run stops, and
the contract is not scanned. In the offline run with `--max-requests 20`, `results.md` began
`Run failed: run stopped, no row written: request ceiling reached at` and the name of the host, and the contract's
line read `not-reached`; the exit code was 1. Run again into a new folder with higher ceilings. Public nodes often refuse or limit reads; `KNOWN-ISSUES.md` section 3 says
what they could not carry.
