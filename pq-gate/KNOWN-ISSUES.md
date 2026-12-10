# Known issues

**Unaudited research code. Test networks only. Not for use with funds or admin rights, and not for real funds before
an outside audit.**

Everything below comes from an internal review of the gate, its tools and the LMS verifier done on 8 December 2026
by the project's own AI agents: for each finding a finder, an independent reproducer and, for each fix, a builder,
a tester and a reviewer, all separate AI agents, with an AI agent leading the review. It was a review, not an audit.
No person and no audit firm has looked at this code. The labels in brackets (F2-1, RV3-1, …) are the review's own.

"Fixed" below means changed in this code and tested by those agents. It does not mean checked by anyone outside the
project.

## 1. Open findings

No finding was rated High or Critical.

| Label | Severity | What it is | What could go wrong | Status |
|---|---|---|---|---|
| T3-new | Low | `pqsign` checks a proof of possession carried inside an `addSigner` or `replaceSignerKey` call for its leaf number only, not for its signature. | A proof the gate will refuse with `InvalidSignature` is still signed: k signers each use up one leaf on an action that then fails on chain. No funds move and nothing is signed that the signer was not shown. | **Open, not fixed.** The AI agent leading the review recorded it on 8 December 2026 without a fix, for the reasons in the previous column. |
| N1 | Low (the design text claims more than the code does) | The gate's address commits to its settings and salt, not to the signers' proofs of possession. | Whoever deploys a predicted gate first chooses, among the proofs a key holder has released, each slot's starting leaf. A proof in a key's last 32 leaves is refused, so a gate cannot be born locked, but the choice of starting leaf remains with the deployer. Committing the proofs would change the address each time a key holder makes a new proof before deployment. | **Open design question** for an outside audit (section 7, question 3). The maintainer has not decided it. |
| NEW-1 | Info | In `keydir.py`, `_stop` can roll back a state file that was already renamed into place. | With a software key no signature is produced. On the hardware-module path (designed, never run against a real module) it would restore an older leaf counter after the module had used its leaf. | **Open.** |
| RV6-A13 | Info | A deeply nested tail in a key folder's journal makes `keydir.py` raise `RecursionError`. | Nothing is signed, but the key is not durably stopped either: the next run meets the same tail again. | **Open.** |
| GD-F2 | Info | `decode.py` cannot decode the ABI type `string`. | No gate function takes a `string`; a call to another contract with a `string` argument is shown undecoded. | **Recorded, not fixed.** |
| DEC-1 | Info | `decode.py`'s table of gate functions lacks the `pqNonce()` view. | A call to `pqNonce()` is shown as an unknown selector. | **Open.** |
| RG-1 | Info | A demo script of the project lists the error `WrongSignatureCount()` without its `uint256` argument, so that entry never matches. | The script is not in this release; nothing here is affected. Listed so the finding is not left out. | **Open** (outside this release). |
| 7702 | Info | An account with an EIP-7702 delegation to an address that holds no code reads as having code. | A call with data to such an account passes the gate's no-code check (F2-1 below) and runs nothing, while the action's nonce and leaves are used. | **Stated, not fixed.** |

## 2. Fixed findings, and what they leave

| Label | Severity | What it was | Fix | What is left |
|---|---|---|---|---|
| F3-1 | Medium | The tools' PQ-only path did not match the contract: it signed in the last 16 leaves (which the contract refuses for that path), read `nonce()` where `executePqOnly` checks `pqNonce`, kept one counter for both kinds of message, and its prompt for operation 2 was wrong. It did not fail closed. | The tools refuse a PQ-only operation in the last 16 leaves, check it against `pqNonce`, keep the counters apart, and the prompt was corrected. | Every `sign`, actions included, now reads `pqNonce()` and stops if it cannot; a gate without that view (built before it existed) can no longer be signed for. Not built: see section 4. |
| F2-2 | Medium | The chain accepted a proof of possession at any leaf, so a key could be installed with no usable leaves, and one executed `replaceSignerKey` could lock an n-of-n gate for good. | The contract refuses a proof at q ≥ 2^h − 32 (`ReservedLeaf`); the tools refuse it too. | A proof at 2^h − 33 installs a key that can sign only key-management and PQ-only messages; one key-management `replaceSignerKey` repairs it (tested). |
| F2-1 | Low | A call to an address with no code succeeded and ran nothing, using the action's nonce and leaves (a mistyped target, a contract not yet deployed on this chain, one that has self-destructed). | The contract refuses a call with data to an address with no code (`NoCodeAtTarget(i)`), and the whole action reverts with no nonce or leaf used; `pqsign show` warns for each target with no code. | A call with data to a precompile, or an on-chain memo to a plain address, is refused (no gate use is known). A value-only call to a plain address still works. EIP-7702 case above. The `show` warning can be wrong by the time the action runs: it warns falsely for a target that an earlier call of the same action deploys, and does not see a target that self-destructs after `show`. `sign` prints no target-code lines. |
| GD-F1 | Low | The tools' list of key-management calls lacked `cancelClassicalChange()`, so `pqsign` refused, in a key's last 32 leaves, a call the contract accepts. | Added; the list is tied to the contract's source by `test_keyonly_drift.py`. | |
| RV2-2 | Low | `gatemsg.py` loaded a proof of possession the contract refuses. | Refused when loaded. | |
| RV3-1 | Low | A proof of possession carried inside an `addSigner` or `replaceSignerKey` call was not checked before signing. | Refused before any leaf is used. | Checked for its leaf number only (T3-new above). |
| F3-2 | Low | A journal line cut just before its newline stopped the key for good (a liveness fault: nothing was signed twice). | Repaired only when it is byte-equal to the state file's own last line; a failed repair stops the key durably. | A restored old `state.json` whose journal is cut one byte before its line end now signs, as the same folder with that byte present already did; restoring a key folder is still the leaf-reuse case of section 3. |
| FLK-1 | Low (test fault) | A key-folder test failed about once in 200 runs, and always when the temporary folder's name held "0x"; the code itself refused correctly every time. | The path is taken out of the message before the check. | |
| F3-3 | Low (test gap) | Three planted faults in the leaf-state code (no fsync; a chain one ahead accepted; journal ahead off by one) survived the tests. | `pqgate/test_keydir_audit.py`. | |
| F2-3 | Low (test gap) | No test sent `execute` with the gate itself as the phase-1 sender. | `test/audit/B2_PopLeaf.t.sol`. | |
| F2-4 | Info (test gap) | No test sent value through a call. | `test/audit/B2_PopLeaf.t.sol`; `test/audit/B4_GateGaps.t.sol` (value above the gate's balance). | |

## 3. Limits the design states

These are not faults to rediscover; an outside audit should confirm them and look for others.

1. **A hostile classical approver can freeze the right for good in phase 1:** it refuses to send `execute` and
   cancels every PQ-only removal.
2. **The hatch needs no LMS signature:** the classical approver alone takes the whole right after `hatchDelay`
   (at least 7 days) unless k signers veto each proposal in time.
3. **A restored or copied software key folder can reuse a leaf.** An operating rule and the check against the
   gate's own counter guard against it; no code makes it impossible. A leaf used for two messages lets others forge.
4. **Software keys sit on an ordinary computer.** The hardware-module path has an interface and no adapter, and was
   never run against a real module.
5. **No upgrade, no pause, no owner.** A fault in a deployed gate is fixed only by moving the right to a new gate.
6. **Losing more than n − k keys in PQ-only mode locks the right for good.**
7. **Leaf reuse across chains is prevented only by the tools**: a key folder is bound to one chain and one gate. On
   chain, one key can be installed on two chains at leaf 0.

## 4. Designed but not built

- `pqsign endpoints set` (writing the two chain endpoints) and the coordinator tool `pqcollect`.
- The design's exception to the one-message-per-counter rule "both endpoints show the earlier bundle voided".
- Deadlines of at most 24 hours for a key-management bundle in the last 16 leaves and for a PQ-only operation
  (`R-LEAF-T` items 6 and 8).
- **Open design question, not built:** a second, offline copy of each key seed with its own journal, used only in
  the last 16 leaves (`R-LEAF-T` item 2). Two holders of one seed is the leaf-reuse case the key-state design exists
  to prevent; whether the copy's journal rule closes it is for the outside audit.
- An adapter for a hardware signing module.

## 5. The verifier the gate uses

The gate calls `LMS.sol` from `../lms-verifier`, which has its own `README.md` and `SECURITY.md`. Its internal review
found no Critical, High, Medium or Low finding and two Info items:

- **V1-1 (Info, stated):** if the precompile at address `0x02` returns 32 bytes that are not SHA-256, the library
  cannot tell. A caller can add a known-answer check at deployment.
- **V1-2 (Info, fails closed):** a message placed in memory at an unallocated free pointer, or with a length word
  larger than its allocation, is hashed wrongly; the honest signature is then rejected.

Only two of the 20 LMS parameter sets (H5/W8 and H10/W4) are pinned by an outside source, the RFC's own vectors. The
gate also accepts H15/W4 and H20/W4; those rest on implementations written in this project.

## 6. The live proof

`liveproof/` adds two contracts, `LmsVerifier` and `LiveProofWallet`, that the internal review above did not cover.
Its own limits, from its build and an independent AI review of it:

- **Storage that comes back older than it was** (a crash before the browser wrote to disk, a restored profile, a
  copied record) can make the page offer a used leaf again. The comparison with the gate's counter catches it for
  every leaf that reached a block, and for no other. This is why the browser key is a demo key. Its secret sits in
  the browser's storage in plain text, where any script on the same origin can read it.
- **A crash never reusing a leaf depends on the browser writing to disk** (review item F8). The wording was fixed;
  the risk stays.
- **A declined or failed send still costs one leaf** (review item F7). Fixed for set-up, not for a send.
- **The proof rests on the visitor's wallet**: every line of it except the in-page signature check reads what that
  wallet's node reports. The block explorer link is the second source.
- **With no classical approver, anyone can copy a pending action and send it first.** It is the same action, so
  nothing is redirected; the visitor's own transaction then fails and the page says so.
- **A visitor needs a browser wallet with test ETH.** There is no faucet and no relayer.
- **Web Locks are required**, so the page opens no key on plain http outside localhost.
- **`LiveProofWallet` refuses chain id 1 only**; it cannot tell other chains apart. The page and the deployment
  script accept Sepolia and a local chain only; another test network needs its chain id added in two places.
- **`web/abi.js` encodes a sparse array wrongly without an error.** No caller builds one.
- **Deployment on Sepolia took about seven times the local gas**: 41,094,019 against 5,798,689 on the local chain.
  What is measured: the extra is about 1,400 gas per byte of deployed code. Sepolia runs a rule set newer than
  Osaka: its node lists builder deposit and exit system contracts, which the Osaka rules do not have
  (`liveproof/DEPLOY.md`, "What gets deployed"). Which rule of that set changes the gas was not established. The
  set-up transaction also cost more there (1,082,877 against 407,017 locally); one gate transaction cost 275,497
  against 267,874. The factory deployment used 33,158,793 gas, more than the 16,777,216 per-transaction cap of the
  Osaka rules, and was included.
- **The local end-to-end run uses the Osaka rules**, so its gas figures are not Sepolia's.
- **Not tried with a browser wallet.** On Sepolia the page's own modules were driven from Node; the page itself has
  not been used with a real browser wallet.
- **Not done:** source verification on a block explorer, and Safari, Firefox or a phone.

## 7. What an outside audit should cover

### 7.1 Scope

First scope, Solidity (solc 0.8.38, optimizer 10,000 runs, EVM version `osaka`):

| File | SHA-256 (first 12) | Lines | Code lines | What it is |
|---|---|---|---|---|
| `../lms-verifier/src/LMS.sol` | 377c3d3a92f3 | 208 | 163 | RFC 8554 LMS verification (Algorithm 6a with 4b), SHA-256 precompile, all 20 parameter sets; four assembly blocks |
| `src/PQGate.sol` | 5d321e0f6e73 | 645 | 397 | `PQGate` (logic behind EIP-1167 clones) and `PQGateFactory` (CREATE2); three assembly blocks |
| `src/IPQGate.sol` | b7e0e94bfcfc | 179 | 115 | types, events, errors, interfaces |
| `../lms-verifier/src/LMSReference.sol` | 303faa448126 | 135 | 99 | readable twin of the verifier, used only by tests |
| `src/LmsVerifier.sol` | f7d5f0dcd816 | 29 | 13 | live proof: external wrapper around `LMS.sol` (not in the internal review) |
| `src/LiveProofWallet.sol` | c9d1fdba61f4 | 57 | 30 | live proof: demo wallet (not in the internal review) |

Second scope, the signing tools (Python 3, standard library only). They hold the one-time key state: a fault here,
one leaf signing two messages, is as bad as a fault on chain.

| File | SHA-256 (first 12) | Lines | Code lines | What it is |
|---|---|---|---|---|
| `pqgate/keydir.py` | 2d8f83ac1562 | 638 | 550 | key folder: lock, state file, journal, leaf allocation, crash recovery |
| `pqgate/pqsign.py` | ad4df89b96ce | 849 | 719 | commands: keygen, bind, pop, show, sign, status, retire, restart, check-consumed, keybook |
| `pqgate/gatemsg.py` | b40f03e5caf0 | 761 | 579 | the exact bytes signed; file formats; the shared chain reader |
| `pqgate/decode.py` | e0866522d4f3 | 566 | 488 | what the signer is shown before signing |
| `pqgate/gateaddr.py` | e374811201fb | 208 | 164 | gate address prediction, the pinned factory build, the existing-gate check |
| `signer/leg2.py` | c76b32e67431 | 109 | 80 | LMS signing core |
| `signer/store.py` | 6c7bd28feb58 | 25 | 19 | durable private writes |
| `signer/keccak.py` | de4082a1ce23 | 75 | 62 | Keccak-256 |
| `signer/vaultaddr.py` | cd14d0f87ce3 | 25 | 16 | address maths |

Lines by `wc -l`; code lines without comments and blank lines (Python: without blank lines and lines starting with
`#`; docstrings counted). The internal review read these files before this release changed their licence lines,
comments and import paths, the pinned hash in `gateaddr.py`, added an "unaudited" line to the five tools, and, in `signer/`, removed the functions and imports
that only an earlier vault prototype of the project used. No other line of code changed.

Tests that come with it: every `.sol` file under `test/`, the `test_*.py` files of `pqgate/`, and `liveproof/tests/`
and `liveproof/e2e/`.

### 7.2 Entry points

| Function | Who may call | What it needs | Effect |
|---|---|---|---|
| `initialize(init, pops)` | the factory only, once per clone | a valid proof of possession per key | installs keys, threshold, delays, classical approver |
| `execute(action, sigs)` | the classical approver while one is set; anyone once it is 0 | k LMS signatures from distinct active slots over `actionMessage` | uses the nonce and the leaves, then makes up to 16 calls as the gate; a call with data to an address with no code reverts the whole action (`NoCodeAtTarget(i)`) |
| `executePqOnly(op, pqNonce, deadline, sigs)` | anyone, only while a classical approver is set | k LMS signatures over `pqOnlyMessage` | operation 1 schedules removal of the classical approver; operation 2 vetoes a pending hatch |
| `addSigner`, `replaceSignerKey`, `removeSigner`, `setThreshold`, `scheduleClassicalChange`, `cancelHatch` | the gate itself (inside `execute` or an executed hatch) | | key and threshold management |
| `cancelClassicalChange()` | the classical approver, or the gate itself | a pending change | drops the pending change, a PQ-only removal included |
| `applyClassicalChange()` | anyone | a pending change that is ready and not older than 30 days | sets the new classical approver; 0 ends the hatch for good |
| `hatchPropose(calls)` | the classical approver, if `hatchDelay` is not 0 and not in the veto cooldown | | starts the hatch clock |
| `hatchExecute(calls)` | the classical approver | hatch ready, not stale, same calls | makes the calls as the gate with no LMS signature (same per-call checks as `execute`) |
| views: `actionMessage`, `pqOnlyMessage`, `popMessage`, `signer`, `leavesLeft`, `pending`, `hatch`, public getters | anyone | | |

`PQGateFactory`: `deploy(init, salt, pops)` (anyone; a CREATE2 clone at an address that commits to `init` and `salt`,
initialised in the same transaction), `predict(init, salt)`, `LOGIC()`. `LMS` (internal library):
`parsePublicKey(pk)`, `candidateRoot(id, lmsType, otsType, message, sig)`, `otsParams`, `height`; callers compare the
returned root with their stored root themselves.

The tools: `pqsign` commands `keygen`, `bind`, `pop`, `show`, `sign`, `status`, `retire`, `restart`,
`check-consumed`, `keybook add/show`, each run by a signer on their own machine. Inputs an attacker may control:
request files, the replies of the two chain endpoints, existing output files, and the key folder's contents after a
restore or a copy.

### 7.3 Questions an outside audit must still answer

1. **Agreement with outside RFC 8554 vectors** for the sets the gate accepts beyond H10/W4 (H15/W4, H20/W4),
   and the other parameter sets of the verifier (section 5).
2. **The assembly in `LMS.sol`** (four blocks): memory use, the scratch area, behaviour under other compiler
   versions and a via-IR build (not built internally). Deployed bytecode against source was not checked.
3. **N1:** should the gate address commit to the proofs of possession (section 1)?
4. **The no-code check (F2-1):** its place in `_makeCalls` (after the `minGas` check, before the call) and what it
   refuses; the EIP-7702 case it does not close.
5. **The one-time key state in the tools** under conditions not tested here: real power loss (only injected faults
   were tested), network file systems, two machines holding copies of one key folder, and the hardware-module path.
6. **The tools' PQ-only path (F3-1) as built**, in particular the choice that every `sign` reads `pqNonce()` and
   stops if it cannot; and the open design question of the offline seed copy (section 4).
7. **Leaf reuse across chains** (section 3, item 7).
8. **Whether the limits in section 3 are the only ones**, in particular in phase 1 and for the hatch.
9. **Gas and denial of service** at worst-case H20 signatures with 16 signers and 16 calls, and on L2 chains (not
   looked at). The review measured only H10 keys: 16 signers and 16 calls took 3,416,994 gas in execution, about
   4.1 million with the calldata floor, on the build of 8 December 2026, before this release's licence and comment
   changes; not measured again since.
10. **The open findings of section 1.**

### 7.4 What the internal review reports as sound

These are the AI agents' claims with the evidence they name; the evidence files of the review are not in this
release, and an outside audit should treat each line as a claim to check, not a result.

- **Verifier:** no wrong accept and no wrong reject on any input tried, against a separate RFC 8554 implementation
  in Python written for the review (RFC Appendix F "4/4 LMS signatures verify"; 70 signatures over all 20 sets;
  every byte flipped on the RFC cases, 9,633 rejected; 5,095 sampled changes, all rejected ("rejected" counts every
  non-accept, an out-of-gas revert included); all 380 cross-set pairs). No second
  encoding of a signature found by reading. 10 of 10 planted faults caught by the tests.
- **Gate:** distinct tags per message kind, with chain id and gate address in every message (a proof or bundle for
  chain 1 is refused on chain 10); messages re-encoded from decoded values, and no non-canonical calldata layout
  found by reading that verifies one action and runs another (no test pins this); a leaf below the counter refused
  before any LMS work, the counter written before the calls; an elliptic-curve key alone reaches only the hatch and
  `cancelClassicalChange` (by reading); no `delegatecall` or `selfdestruct` in `PQGate.sol`; a second `initialize`,
  or one not from the factory, reverts; copying a pending `execute` or `executePqOnly` gives the same effect or a
  full revert with nothing used (by reading; replay is pinned by a test, front-running by none).
- **Tools:** no leaf found signing two messages after an injected crash (99 single-fault and 2,752 double-fault
  scenarios; the harness does catch reuse when the write-ahead step is removed); the journal newline repair (195
  scenarios of failing file-system calls); the PQ-only path (14 of 14 planted faults caught); the signed bytes agree
  with 200 recorded `cast abi-encode` vectors; the key-only selector list, the leaf limits, the tree heights and a few
  other constants that the tools copy from the contract are tied to the contract source by `test_keyonly_drift.py`
  (the other copies are listed in section 8).

## 8. Not checked

- Deployed bytecode against source, beyond one comparison: on Sepolia the verifier is byte-equal to a local build of
  the deployed commit, and the factory, the gate logic and the demo wallet are the same length and differ only in
  60, 176 and 54 bytes, the addresses built into them. A via-IR build.
- 18 of the 20 LMS parameter sets against an outside source; full trees for H15 and above (sparse trees only); a
  real H20 key (the H20 tool tests use a mocked tree; the H15 tests use real leaves only near the top).
- Every byte of every Winternitz chain value and path node for all 20 sets (one sampled byte per element; every byte
  for the RFC cases).
- Real power loss, network file systems, the hardware-module path, two machines with one key folder.
- `gateaddr.check_existing` against real endpoints; L2 chains.
- Gas at worst-case H20 signatures; call targets that swallow a starved inner call (only `minGas` covers it).
- How `decode.py` and `check-consumed` handle the calldata of a non-canonical submission.
- The live proof's contracts were not part of the internal review. Its page was checked in one browser engine only,
  and its narrow-width, dark-mode and in-page roll-back checks were done before the last code changes.
- Other copies of contract rules in the tools (the clone bytes, the factory hash, the message tags, `_GATE_SELF`,
  `_SLOT`, `_SIG_LENGTHS`, the `GateDeployed` event topic) agree with the contract by reading only; no test ties them.
  `MAX_DEADLINE_AHEAD` and `decode.MAX_DEPTH` have no counterpart in the contract. The tags in `signer/` were not
  compared. `test_keyonly_drift.py` pins the body of `_keyOnly` only; a helper it called would be outside the pin
  (it calls none).
- A call to a target that has self-destructed: no test.
- `test_world_writable_key_folder_refused` failed under one planted fault of the tools' fault-injection run; the
  cause was not looked into.
- The verifier's differential tests need a raised `--gas-limit` and do not run under a plain `forge test`; chains
  without the Cancun opcodes or without SHA-256 at address `0x02`, beyond the existing `Sha256Failed` tests; Q values
  with long runs of zero digits beyond 20,000 tries.
