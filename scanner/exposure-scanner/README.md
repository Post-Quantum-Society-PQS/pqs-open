# exposure-scanner

Works out who can control a contract on Ethereum, through which route, how many elliptic-curve keys that takes, after
what delay, and whether those keys have already shown their public key on a chain. Python 3, standard library only.
It reads public chain state only: `rpc.py` sends only the read methods in its `ALLOWED`. Reads from any host other
than this machine are off unless a command is given `--live LOG` (see `LIVE-READS.md`).

## Modules

- `scan.py`: the command-line scanner. Reads a row list at one block and writes results, graphs, evidence and a
  summary. `--rules control-0` is the older shallow scan; `--rules control-1` (the default) is the route scan. Its
  flags include `--block`, `--logs`, `--record`, `--replay`, `--operators`, `--live` and the request ceilings.
- `classify.py`: the older shallow classifier (`control-0`), kept unchanged; also Keccak-256 and the exposure test.
- `rules.py`: the two rules versions, `control-0` and `control-1`.
- `discover.py`: walks up from each row's target, running the pattern packs, the power test and the sweep, and builds
  the row's graph.
- `patterns/`: the pattern packs, one module per family of contract forms (proxies, multisig wallets, timelocks,
  governance and others); each recognises its forms by reads and emits nodes and edges.
- `powertest.py`: decides whether an address holds a power by a read-only simulated call from it and from a contrast
  sender.
- `sweep.py`: tries known function selectors on a contract to find gated powers and roles.
- `routes.py`: the `control-1` route rules: from a graph, the routes to each power with their keys, delays and doubt.
- `graph.py`: graph documents, their checks, canonical JSON, evidence and row records; reads the `control-1` rule
  lists.
- `accounts.py`: account classes and the chains read for them.
- `logsource.py`: event logs over JSON-RPC or a block explorer, with a record of which block ranges were answered.
- `sigrecover.py`: recovers the sender of a signed transaction from its signature, and the nonce it proves.
- `ecrecover.py`: secp256k1 public-key recovery for Ethereum signatures.
- `keyless.py`: addresses that can never sign (zero, burn and precompile addresses).
- `overrides.py`: hand-written per-row overrides, which may only add doubt or an asserted edge.
- `rpc.py`: the JSON-RPC client: endpoint list, fallback, batching, operators, the old-state check.
- `net.py`: the one network path: https only (http to this machine only), no redirects, timeouts, request ceilings,
  rate-limit handling and the request log.
- `r2.py`: release two, offline over files: makes the row file, compares runs, checks that two readings agree, and
  sums a driver run into totals.
- `r2run.py`: the release-two driver: reads rows in groups, two readings per group, replays and checks each, and
  journals every step; `r2run.py size` derives the full run's figures from a pilot; `r2run.py end` makes the
  end-of-run block check of a run whose driver ended without it.
- `probe.py`: checks which public endpoints answer in a form the scanner can use; `endpoints.py` writes its endpoint
  file from `rpc.py`'s Ethereum list; `probe_calls.json` holds its calls.
- `value.py`: token supply and balances behind each entry, with a dated price snapshot (`--values` only).
- `btc.py`: whether listed Bitcoin addresses have shown a public key.
- `other_chains.py`: a measurement over a stored scan: code and nonce of its plain accounts on other EVM chains.
- `fakenet.py`: test support only: routes `net.py` to a test's fake.
- `guards.json`: the list of recognised wallet guards (empty).
- `x01-requests/`: what each work package asked to have added to the rule lists.
- `test_*.py`: this folder's offline tests.

## Tests

No test reads a chain: chains are fakes or recorded fixtures. From the repository root:

    python3 -m unittest discover -s tests
    cd exposure-scanner && python3 -m unittest

`tools/nonet` blocks network access for a test run: with it on the path, a Python process can open sockets and look
up names for this machine only.

    PYTHONPATH=tools/nonet python3 -B -m unittest discover -s tests

## Record locks

`scan.py --rules control-1` locks each row's record while it writes it. A command killed hard (SIGKILL, power cut)
leaves `<records>/<row-id>.lock` behind in the `--records` folder; it stays until removed by hand after checking that
no command is running. The defaults of `--records` and `--overrides` are folders this release does not include, so
give your own.
