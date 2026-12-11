# PQ gate: a hash-based signature check in front of a contract's admin right

**Licence:** everything in this folder is under Apache-2.0 (`LICENSE`), except the RFC 8554 values named in
`THIRD-PARTY.md`. Files that carry an SPDX line say `Apache-2.0`; the others are covered by this statement.

**Unaudited research code. Test networks only. Not for use with funds or admin rights, and not for real funds before
an outside audit.** Produced with AI models; no person has checked it (see "How this was made").

## What it is

`src/PQGate.sol` is a contract that holds one admin right (for example the role that can upgrade or pause another
contract) and makes calls with it only after k of its n registered keys have signed the exact action with LMS, the
hash-based signature scheme of RFC 8554 (SHA-256, Winternitz width 4, tree heights 10, 15 or 20). Each gate is an
EIP-1167 clone of one logic contract. `PQGateFactory` makes the clones with CREATE2 and is itself deployed through
the keyless deterministic deployer, so the same build has the same factory address on every chain that has that
deployer.

- **Phase 1, with a classical approver.** While an ordinary address (for example an existing multisig) is set as
  the classical approver, only that address can send `execute`, so an action needs both the k LMS signatures and
  that address. k signers can schedule its removal (`executePqOnly`, operation 1). Once it is removed, phase 1 ends
  for good and anyone can send a signed action.
- **The hatch.** While a classical approver is set and `hatchDelay` is not zero, that approver alone can propose
  calls and make them after the delay (at least 7 days) with no LMS signature, unless k signers veto each proposal
  (`executePqOnly`, operation 2). It is a stated limit, see `KNOWN-ISSUES.md`.
- **One-time leaves.** Each LMS signature uses one leaf of the signer's key. The gate keeps a counter per signer slot
  that only grows, so no leaf is accepted twice. The last 32 leaves of every key are held back: an ordinary action
  cannot use them, the two operations above can use the first 16 of them, and the last 16 are left for
  key-management actions alone (adding, replacing or removing a key, changing k, cancelling a classical change).
- **No upgrade, no pause, no owner.** A gate cannot be changed after deployment; a fault is fixed only by moving
  the right to a new gate.

`pqgate/` holds the signer's tools, Python 3 standard library only: `pqsign.py` (key generation, proofs of
possession, showing and signing an action), `keydir.py` (the key folder: lock, state file, journal, leaf
allocation, crash recovery), `gatemsg.py` (the exact bytes the gate checks, file formats, a read-only chain
reader), `decode.py` (what a signer is shown before signing) and `gateaddr.py` (gate address prediction and the
pinned factory build). `signer/` holds the LMS signing code, durable file writes, Keccak-256 and address maths they
use.

`liveproof/` is a page module and a deployment kit: a visitor makes a demo LMS key in the browser, puts a gate in
front of a small test wallet, sends one transaction that the gate lets through only after checking the LMS
signature on chain, and sees the proof. See `liveproof/README.md` and `liveproof/DEPLOY.md`. The live proof is
deployed on the Sepolia test network only (addresses in `liveproof/DEPLOY.md`, "Deployed on Sepolia"); nothing from
this folder is deployed on any other network. It is unaudited and for test networks only: never for real funds or
admin rights.

## What it is not

- **Not audited.** The only review so far was done by the project's own AI agents. `KNOWN-ISSUES.md` lists every
  finding still open, every limit the design states, what was not checked, and what an outside audit should cover.
- **Not for funds or admin rights, and not for any network where ether has value.** The live proof's page and
  deployment script refuse every chain but Sepolia and a local test chain.
- **Not a protection of a whole system.** A gate puts the LMS check in front of the one right it holds. Any other
  key or path that can use the same right is untouched.
- **Not a claim that elliptic-curve signatures are broken.** As of 10 December 2026 the project knows of no public
  evidence that they are.
- **Not hardware-backed.** The tools keep software keys on an ordinary computer; the browser key of the live proof
  is a demo key in the browser's storage.

## The folder layout it needs

The gate uses the LMS verifier published next to it in this repository, `../lms-verifier/src/LMS.sol`, and the
test helpers and RFC 8554 vectors of that folder (`remappings.txt`). There is one copy of the verifier in the
repository, so the gate always runs the verifier that `lms-verifier/` documents and tests. Build and test from
`pq-gate/` in a checkout of the whole repository: `pq-gate/` alone does not build.

## Running the tests

Needs Foundry (`forge`, `cast`, `anvil`) with solc 0.8.38 already installed (`foundry.toml` pins it; `--offline`
keeps `forge` from downloading anything), Python 3 and Node. Nothing else is installed. Every command runs from
`pq-gate/`.

```bash
forge build --offline
```

```bash
forge test --offline
```

```bash
python3 -B -m unittest discover -s pqgate -p 'test_*.py'
```

```bash
python3 -B script/gate_keys.py --check test/fixtures/gate-keys.json
```

```bash
node --test liveproof/tests/unit.test.mjs
```

```bash
node --test liveproof/tests/store.test.mjs
```

```bash
python3 -B liveproof/tests/cross.py 120
```

```bash
python3 -B liveproof/tools/gen_selectors.py --check
```

```bash
sh liveproof/e2e/run.sh
```

- `foundry.toml` raises the test gas limit because some tests build LMS key trees inside the EVM; the Solidity
  suite takes a few minutes.
- Some Python tests read `out/PQGate.sol/PQGateFactory.json` and compare it with the pinned hash below; run
  `forge build` first, or they are skipped. `PQGATE_ANVIL=1` also runs the test that deploys the factory on a local
  anvil chain.
- `gate_keys.py --check` regenerates the 20 test keys of `test/fixtures/gate-keys.json` and compares them byte for
  byte.
- `liveproof/e2e/run.sh` builds, starts anvil on 127.0.0.1, deploys, drives the page's own modules through every
  step, and stops anvil. It works in a scratch folder (`$TMPDIR/pq-gate-liveproof`, or `LIVEPROOF_SCRATCH`).

Results on this folder on 2026-12-09 (macOS 27.2, forge 1.8.7 with solc 0.8.38, Python 3.14.7, Node 26.12.1),
in the order above, `forge test` with `--threads 2`; each line as the command printed it, every command exited 0:

```
Ran 8 test suites in 142.59s (184.56s CPU time): 126 tests passed, 0 failed, 0 skipped (126 total tests)
Ran 410 tests in 243.203s  OK   (pqgate, with PQGATE_ANVIL=1)
gate-keys: identical
unit.test.mjs:  tests 19 pass 19 fail 0
store.test.mjs: tests 12 pass 12 fail 0
cross-check: ALL PASS
selectors.js: identical to a fresh generation
end-to-end: 59 passed, 0 failed
```

## The pinned factory build

`pqgate/gateaddr.py` pins keccak-256 of `PQGateFactory`'s creation code as this folder builds it (solc 0.8.38,
optimizer 10,000 runs, EVM version `osaka`):

```
0xe7fec815cbdc74674566789d4dcb54d1b0d708e008beb5ba0416a36065e19249
```

The factory this build makes through the deterministic deployer is at `0x003da44200866affce839c750616e2a436cb9938`;
the gate logic it creates is at `0x470d2e76febb31818de7fada07cc52336ff0100a`.

The tools and the deployment script refuse any other build. Any change to a file under `src/`, a comment or a
licence line included, changes the bytecode's metadata and so this hash and both addresses.

## Labels in the code

Comments and test names use labels from documents of the project that are not published here:

- `R-INI-x`, `R-KEY-x`, `R-EXE-x`, `R-MGT-x`, `R-PQO-x`, `R-CLS-x`, `R-HAT-x`, `R-ST-x`, `R-LEAF-T` and section
  numbers such as `§6.0`: rules and sections of the gate's design document.
- `GV-nn`: the work package that built a file; `AT-nn`: an acceptance test of the design document.
- Finding and agent labels such as `F2-1`, `RV3-1`, `T3-1`, `B5` or `M6`: findings of the AI-led internal review and
  the AI agents that found, built, tested or reviewed them. `KNOWN-ISSUES.md` states every finding in plain words.
- "Review ruling", "(ruling 19:52)", "(tests owed)", "Review Focus n", "plan Qn", "control-spec": decisions,
  owed tests, focus points and questions of that review and of the project's other design documents.

The labels are kept so that the code matches the review record. Where a comment gives only a label, the code next to
it and the tests that use the label are what this release states about that rule.

## Files

| Path | What |
|---|---|
| `src/PQGate.sol` | the gate's logic and `PQGateFactory` |
| `src/IPQGate.sol` | types, events, errors and interfaces |
| `src/LmsVerifier.sol` | a thin external wrapper around `LMS.sol` for the live proof's page |
| `src/LiveProofWallet.sol` | the live proof's demo wallet: holds test ether per gate |
| `test/` | Solidity tests, an invariant test, the review's tests (`test/audit/`), helpers (`test/utils/`) |
| `test/fixtures/gate-keys.json` | 20 LMS test keys; their secrets are public (`THIRD-PARTY.md`) |
| `script/gate_keys.py` | makes and checks `gate-keys.json` |
| `pqgate/` | the signing tools and their tests |
| `signer/` | LMS signing, durable writes, Keccak-256, address maths |
| `liveproof/` | the browser module, its tests, the local end-to-end run and the deployment kit |
| `foundry.toml`, `remappings.txt` | build settings |
| `KNOWN-ISSUES.md` | open findings, stated limits, what was not checked, what an outside audit should cover |
| `THIRD-PARTY.md` | third-party values and their licences; the test key material |
| `SECURITY.md`, `CONTRIBUTING.md` | how to report a security problem; how to propose a change |
| `LICENSE` | Licence |
| `MANIFEST.sha256` | SHA-256 of every other file |

## Questions

**Is elliptic-curve cryptography broken?** As of 10 December 2026 the project knows of no public evidence that it is:
no recovered key and no forged signature has been shown in public. On 2 December 2026 US agencies said that American
companies working on advanced AI had disclosed discoveries that affect the security of some cryptography currently in
use, and that these are no immediate and widespread threat; on 5 December two AI labs said they had found such
weaknesses. None of these statements named an algorithm. An NSA advisory from the same week, as other pages quote it,
tells operators of national security systems to check for algorithms outside its approved suite and lists among them
elliptic curves other than P-384 and P-521; as quoted, it does not say that any algorithm is broken. The project has
not read the advisory itself. On 6 December the Ethereum Foundation said that one curve, BN254, which is used for
proofs and not for account signatures, should be treated as insecure. Sources:
https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities ,
https://www.anthropic.com/news/joint-statement-cryptography ,
https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html (quotes the
advisory), https://blog.ethereum.org/2026/12/06/bn254-security-warning . A hash-based signature rests on the hash
function and on the signer never reusing a leaf, so it is a different kind of check from an elliptic-curve one.

**Can I put this in front of my contract?** Not with funds or admin rights at stake: it is unaudited research code.
Questions are welcome on the repository's issues page, https://github.com/Post-Quantum-Society-PQS/pqs-open/issues.

## How this was made

The contracts, the tools, the tests, the live proof and these texts were produced with AI models, directed and
published by the maintainer. The internal review was done by separate AI agents (finders, reproducers, builders,
testers, reviewers) and an AI agent leading it. No person has checked the code, the tests or the texts, and there
has been no outside audit.

## Who publishes this

Published in the repository https://github.com/Post-Quantum-Society-PQS/pqs-open by Post Quantum Society (PQS), an
open source project maintained by Ilan Rakhmanov.

Post Quantum Society (PQS) has no token, no sale and no airdrop; anything that claims otherwise is not from it.
