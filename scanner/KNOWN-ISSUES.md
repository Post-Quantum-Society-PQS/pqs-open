# Known issues and limits

Unaudited research code, not for use with funds or admin rights. Everything below was found or stated by the
project's own AI agents; no person and no outside auditor has checked it.

## 1. No reading, no figure

- **No full reading has been run** with this scanner, and no figure from it is published. The method note and the
  run plan in `docs/release/` describe a count of 500 contracts that has not happened. Every figure in them is a
  placeholder, `{LIKE_THIS}`.
- Live reads made with it so far: short trials on public nodes, to learn whether the run could work, and pilot runs
  of the run driver on 10 contracts, through public nodes and through keyed nodes of two operators. No count over a
  list has been made. Their results are not in this folder and are not published. What they showed about the nodes
  is in section 3.
- **The method note's publication rules were amended after pilot output for 10 contracts had been seen.** The note
  lists every change of substance in its last section, "Amendments since the first freeze". Its frozen hash is in
  `docs/release/release-two-method.frozen.sha256`, which ships here; `shasum -a 256 -c` on it prints OK.

## 2. The check at the end of a run

Three limits. None changes what a reading reads or writes.

- **A failed part at the end voids that part's groups.** At the end of a run, each group's block hash is asked
  again, of both readings' hosts, in parts of 40 blocks. If one part gets no answer, the groups in it count as
  "could not be checked"; groups in parts that answered keep their check. This fails toward doubt, never toward a
  better figure.
- **A smaller batch size voids a whole part.** When a host has named a smaller batch size, a part of 40 is split
  further, and one unanswered piece voids the whole part.
- **A driver killed outright loses groups.** When the driver's process is killed (SIGKILL, a crash, power lost), the
  groups not reached count as could not be checked, and so does the group it was reading, which is never read again;
  `r2run.py end` still makes the end-of-run check of the groups read before it. Continuing such a run where it
  stopped was scoped and not built. The operator's stop, a closed terminal, the rate-limit rules and a lost
  connection lose no group read before them: the driver stops or pauses, and the end check is made then or later. A
  connection lost while a group is read fails or voids that group.

## 3. What the nodes tried could not carry

The first six items are what the trials on public JSON-RPC nodes showed. The last two follow from changes made after
the pilots through keyed nodes.

- **Two readings need four operators on Ethereum that answer everything.** Before its first row, each reading asks
  hosts of two different operators for the group's block header and for three check reads, and refuses to start
  unless both answer the same. Two readings ask disjoint sets, so a run needs four Ethereum operators that answer the
  header, the check reads, batched calls and old-history log reads. Too few public operators did that from the
  machine the trials ran on for a dependable cross-check.
- **Some nodes refuse unregistered callers.** They answer some methods (often `eth_getLogs`, sometimes `eth_call`)
  with "not available" for callers without an account. The scanner now drops such a host for the rest of the reading
  at the first refusal, instead of asking it again.
- **Some nodes rate-limit inside an ordinary answer.** The limit comes as an HTTP 200 reply with an error text, not
  as status 429. The scanner reads it as a limit. The request log keeps only the first 80 characters of the text, so
  a long reason can be cut short there.
- **Batch caps.** The scanner sends up to 40 calls per request. Some nodes allow fewer. When a node names its cap
  in its error, the scanner keeps that cap for the host and asks again in smaller requests. A node that refuses a
  batch without naming a cap fails that request, and the scanner asks the next host.
- **Hosts that never answer.** A host that gives no HTTP answer three requests in a row is dropped for the rest of
  the reading. The log keeps the class of the error (for example a TLS error), not the full text. Something between
  the reader and a node, such as a network filter, can answer in the node's place; the scanner then sees a failing
  host, not the node. Under `--rules control-0`, the older rules, a scan that no host answers still ends in a
  Python error (`rpc.RpcError: all endpoints failed`) instead of control-1's closing line and exit code 3.
- **Pace.** At the pace public nodes allowed, only small groups fit the time a group may take, and a full count of
  500 contracts is not practical. The run plan expects nodes with an access key; such nodes have since carried the
  pilots of section 1.
- **Log reads sent together.** Once a host has accepted a block range for event-log reads, the rest of a log query
  is sent at once, at most 40 ranges a request; when the accepted range is small there are many ranges, and if one
  of those requests fails, all of them are lost and the ranges are read again one per request.
- **Halt texts differ by node client.** When a call meets an invalid opcode, each node client words the error its
  own way. The scanner reads it as a failed call with no data only when the code and text are exactly one of the two
  seen so far, from two node clients (`rpc.HALTS`; counted in summary.json `halts_as_reverts`). A third client's
  text is read as no answer. The call is then asked again of every host of that reading, which costs requests and
  time. If no host gives a listed text, it is a failed read where the other reading may have a halt, so the contract
  can end "could not be checked".

## 4. A relay cannot be detected

The two readings count as independent because they ask different operators, and the scanner tells operators apart
by host name only. Two relays known to pass requests on to other operators' nodes are never counted as one of the
two operators. A provider that relays to another operator's nodes under its own name, or two names run by one
operator, cannot be detected. Two "independent" readings can then rest on the same backend. Nothing in the run
checks for that.

The three check reads that ride first in every main-chain request vouch only for themselves. They assume that one
backend answers one HTTP request. A host that answers them from a backend with the old state and the rest of the
same request from one without it is not caught (a test pins this limit). Event-log history is not covered by them
either (`exposure-scanner/LIVE-READS.md`, "What the canary does not vouch for").

## 5. What "could not be checked" covers

A contract of the list is shown as "could not be checked", and not counted, when:

- the two readings differed in anything but how many keys were seen (the same number of different keys counts as a
  difference);
- either reading failed on that contract, or the contract had no code at the group's block;
- its group failed: a reading was refused at start, stopped (old-state check failed, every main-chain host dropped
  or limited, a ceiling or the time bound reached) or could not be compared, or the driver was killed while
  reading it;
- its group was voided: the group's block hash changed, or no answer came, when it was asked again after the group
  or at the end of the run, or the end-of-run check was never made (`r2run.py end` makes a missing one later);
- its group was not reached: the run ended first (three rate-limit stops from one host, no driver host left, a
  ceiling or time window, a replay that did not reproduce its reading, a request log that did not match its count, a
  scanner file that changed, the driver killed, or the operator stopping the run).

Contracts that could not be checked are mostly those with deep control, so the counted ones lean to simple
contracts. The method note, sections 2, 6 and 7, has the full rules.

## 6. What a figure cannot show

From the method note, section 7, in short. Every figure is a floor:

- a power granted in an outside contract that the target does not point to is not seen;
- with plain RPC logs no role list can be shown complete, so routes through roles may have holders not listed;
- a key's use that sits in a wallet of another contract on the list is not seen from this contract;
- a mint check behind a proxy is searched one step deep only;
- every entry of one kind of contract registry is read as able to act as the contract, and the lowest of several
  threshold getters is taken (both add doubt, not exposure);
- exposure is read after the group's block, so a key that signed after it counts as exposed;
- balances are not read, so no ETH or dollar total is given;
- some contracts can only end in "a route may exist, but none could be stated": a contract whose controller none of
  the scanner's patterns reads is put in "no route found" only when the absence of every controller is proven, and
  that is never proven for a minimal proxy (EIP-1167), whatever code it points to. Among them are a multisig wallet
  that offers no list of its signers, any minimal proxy whose controller no pattern reads, and a contract whose
  owner is held in a variable no function returns. A minimal proxy whose controller a pattern reads gets its route
  as any other contract does. The totals count the minimal proxies in that line; the other kinds are not told apart;
- a key whose public key shows only in a multisig wallet's signatures is not looked for. A key counts as exposed when
  its address has sent a transaction or made an EIP-7702 delegation. An owner of a multisig wallet who only signs
  inside the wallet's own transactions never does either. Code that recovered a multisig wallet's signer keys from
  its past signatures was never called by a scan and is not in this release, so the counts of exposed keys are
  floors.

The rulebook's own limits apply too (`../control-spec/README.md`, "What it does not do"): Solana and Tron route rules,
analysed guards, vote delays, pending gate changes and delegated code are out of scope, and with its empty code lists
every node whose kind needs code identity is "not resolved".

- **Powers that rest on a proof.** Not in the method note. A power held by a contract of no recognised kind (not a
  wallet, timelock, gate, vote or module), such as a rollup's or a bridge's contract that acts once a proof checks
  out, is followed only to that contract's own controllers: when none is found and the absence of every controller
  is not proven, it is "not resolved" (`unknown-interface`), and the power's result is "not resolved", or "at most"
  beside a route with keys. Only accounts' keys are counted; the scanner never checks what such a contract verifies
  and reads nothing about which curve a proof system uses.
- **Two hand-made tables in `sweep.py`.** `SAFE_PUBLISHED` lists the code hashes of one multisig wallet family's
  published deployments; its comment says an AI model copied the values from the public records and no person has
  checked them.
  `OWNERLESS` holds one code hash that the scanner treats as having no privileged path. That entry rests on two
  analyses by AI agents, stored in the project's `index/` folder (not released), and on the reading of the AI agent
  leading the work. No person has checked either table.
- **A minimal proxy's selector list is the proxy's own.** For a minimal proxy (EIP-1167) the controller reads go to
  the proxy and run its target's code, which is right. But the sweep, which lists a contract's functions, reads the
  proxy's own 45 bytes, not the target's code: `discover.py` takes the sweep's code from the standard proxy slots
  only, and those are empty for a minimal proxy. So the `selectors` annotation of such a contract is not a list of
  its functions. No figure moves the wrong way: a sweep of a minimal proxy is always incomplete, which already puts
  the contract in doubt.

## 7. Parts that need folders not in this release

- **Override files cannot be used here.** An override is a correction to one row, kept as a file. When a
  row has one, `scan.py` needs `index/cmd.py` to read it, and that file is not in this package. The scanner then
  fails that row and goes on with the others. A run of the tests' made-up two-row setup, one row with a well-formed
  override file and the other with none, printed:

      FAILED r1: override refused: index/cmd.py is not in this folder, so overrides cannot be used
      block 1000: 1 rows scanned, 1 failed; wrote run

  It exited with code 1 and wrote a record for the other row only. The run driver points the scanner at an
  override folder that does not exist, so a two-reading count never reads one.
- **Other `index/` paths `scan.py` names by default.** Row records go to `index/records/` and overrides are read
  from `index/overrides/`, both under the folder holding `exposure-scanner/`, unless `--records` and `--overrides`
  say otherwise. A plain `scan.py` run therefore creates `index/records/` inside `scanner/`; the run driver always
  passes both options with folders in its own run folder. `--bundles` needs `index/bundles.py`, which is not here:
  the scanner prints `--bundles: index/bundles.py (R04) is not built yet` and exits with code 2.
- **The checks that re-run the scanner's evidence are not here.** They live in `index/rerun.py`. Nine tests that
  use them, or `index/cmd.py`, or recorded fixtures under `index/internal/`, skip in this folder with the reason
  shown: three in `test_S12b.py`, two in `test_S03b.py`, one each in `test_S12a.py`, `test_XNET3.py`,
  `test_X0203_tester.py` and `test_ROWINDEP_tester.py`. In the project, where `index/` is present, they run. Twenty other test files of the
  project need `index/`, `tracker/`, `statement/` or `attestation/` and are left out.

## 8. The test guard

`tools/nonet/` blocks network access from Python in a test run. It does not cover Python started with `-I`, `-s`,
`-E` or `-S` (no user site, so the guard is not loaded), direct use of `_socket` or `ctypes`, or programs that are
not Python. The run driver starts its readings with `-E -s`: under the guard, the tests run the driver's readings in
the test process instead.

## 9. What was not checked

- The tests ran on macOS with Python 3.14.7 only. No other system or Python version was tried.
- **One test errored once, and why is not known.** In one full run of the project's tests on a loaded machine,
  `tests/test_GROUPS_tester.py`, `SumT.test_a_verdict_that_is_not_exactly_read_never_counts`, sub-case `v=''`,
  ended in an error. The error text was not kept. It passed in every run since: four runs of its file and one full
  run of the suite.
- **The rulebook is reached through a symbolic link**, `spec/control` → `../../control-spec`. A checkout without
  symbolic links, such as Windows without git's `core.symlinks`, cannot find the rulebook, and the scanner and the
  tests fail. The fix is to enable symbolic links and check out again, or to copy `control-spec/` to
  `scanner/spec/control/`. No checkout on Windows was tried.
- No live read was made to build this folder. That the scanner reads a real chain correctly has been seen only in
  the trials and pilots of section 1; they are not published, and this folder rests no claim on them.
- In the run driver's report, an evidence chain whose `full_tx_block` is null prints "not reported", where
  `exposure-scanner/LIVE-READS.md` says null means never asked.
- **Wallets that keep their signers in a lookup table are not read.** A pattern that proves each signer with the
  wallet's own `isSigner` check, takes candidates from the wallet's transaction logs, and takes the threshold from
  reviewed source per code hash was scoped and not built.
- **The sweep does not follow a minimal proxy to its target's code.** The one-line change in `discover.py` that
  would make it do so was scoped and not made. Traced only for the "no route found" path, where it would change no
  figure: absence is never proven for a minimal proxy. What it would change where the sweep of the target's code
  finds a gated power was not traced.
- Tests that need folders not in this release were left out (README, "Running the tests").
- The packaging was checked by AI models only: the file list, the leak scans and the wording.

## 10. For an outside audit

Worth an outside reviewer's time, most important first:

1. The rules that keep a figure a floor: that no path in `discover.py`, the pattern packs, `routes.py` and `r2.py`
   turns a failed or missing read into a favourable answer (fewer keys, longer delay, no doubt).
2. `r2.py agree` and `sum`: that a contract counts only on both readings' word, and that every way a group can fail
   ends in "could not be checked".
3. The old-state check and the block checks in `rpc.py` and `r2run.py`: that a host answering for an old or
   different block is caught.
4. The guards on live reads in `net.py` and `rpc.py`: read-only methods only, the ceilings, and that no access key
   reaches a log.
5. The accepted-list checks in `r2run.py` and `r2.py`.
6. The pattern packs against the contract sources they cite.

## 11. A keyed node address in the driver's journal

Up to commit dc6ba60, `r2run.py` run with `--endpoints` wrote each endpoint's full address, key included, into the
`hosts` field of `journal.jsonl`'s first line, the plan line. Every other file a run writes names the host only.
Later versions write the host only there too. If you ran the driver with `--endpoints`, replace the key in that line
with `[key]`; leave the entry itself, because `r2run.py size` counts the entries. Totals made from the journal before
that change name its old hash (`journal_sha256`); make them again with `r2.py sum`. If the journal was shared or
copied anywhere, treat the key as exposed and get a new one from your node provider.
