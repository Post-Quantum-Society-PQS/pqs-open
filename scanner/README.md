**Licences:** the code, the tests and their data files under Apache-2.0 (`LICENSE`; every Python file says so in
an SPDX line); the Markdown texts under CC BY 4.0 (`LICENSE-docs`, which lists them).

# Exposure scanner

**Unaudited research code, not for use with funds or admin rights. No full reading has been run with it, and no
figure from it is published.** Produced with AI models; no person has checked it (see "How this was made").

## What it is

The scanner reads public chain state through public JSON-RPC nodes and works out, for one smart contract, who can
use each of its admin powers (upgrade, mint, move funds, pause, and so on): which contracts and keys stand in the
way, how many elliptic-curve keys a route needs, after what delay, and whether those keys' public keys have
appeared on chain. It builds the contract's control graph and applies `control-1`, the rulebook published next to it
in `../control-spec/`.

On top of that, it counts over a list of contracts, without naming any contract in the result:

- `r2run.py`, the run driver, reads the list in small groups. Each group is read twice at the same block, by two
  readings that ask two separate sets of data providers. Each reading is then replayed offline from its own
  recording and compared with it.
- `r2.py sum` totals the run. A contract counts only when both readings agree. Every other contract is shown as
  "could not be checked", never dropped.
- `docs/release/release-two-method.md` is the method note for one such count: the top 500 Ethereum contract
  accounts by ETH balance. It states the sampling rule, how a row is read, the tables, the stop rules and what the
  figures cannot show. `docs/release/first-live-run-plan.md` is the run plan. In both, every figure is a placeholder.
  The count of 500 has not been made, and no figure from the pilot reads is published. The list of 500 is not in this folder: section 1 of
  the method note gives the rule to build it.

## What it is not

- **Not audited.** The only reviews were done by the project's own AI agents. `KNOWN-ISSUES.md` lists what is
  still open, what the nodes it was tried on could not carry, and what an outside audit should cover.
- **Not a result.** This folder holds no reading, no list of contracts and no figure about any contract.
- **Not a rating of any contract or project.** A figure from it is a floor: routes found by these rules, at one
  block. A contract can have routes the scanner does not see (`KNOWN-ISSUES.md`).
- **Not a claim that elliptic-curve signatures are broken.** As of 10 December 2026 the project knows of no public
  evidence that they are. The scanner shows where a public key is already on chain and how many such keys stand in
  front of a power; that holds whether or not such a break is real.

## Layout

The folder keeps the layout of the project it was written in, so every path in the code and the tests holds as
written, and no file's bytes differ from the project's:

- `exposure-scanner/` is the scanner itself, with its own tests;
- `tests/` holds the project's tests of the scanner and the run driver;
- `tools/` holds the no-network guard for test runs and the run driver's list of accepted files;
- `docs/release/` holds the method note, the record of its frozen hash, and the run plan of the two-reading count.

`spec/control` is a symbolic link to `../../control-spec`, the published rulebook next to this folder
("The rulebook", below).

| Path | What |
|---|---|
| `exposure-scanner/` | the scanner, its pattern packs (`patterns/`), its own tests, the requests it filed against the rulebook (`x01-requests/`), its notes `README.md` and `LIVE-READS.md` |
| `tests/` | the project's tests of the scanner and the run driver, with their data |
| `tools/nonet/` | the no-network guard for test runs |
| `tools/accepted.sha256` | the list of files the run driver checks before it reads and the totals check before they add up |
| `docs/release/` | the method note, the record of its frozen hash, and the run plan |
| `spec/control` | a link to `../../control-spec`, the published rulebook (see below) |
| `RUNNING-ONE-CONTRACT.md` | the commands to scan one contract, and how to read the result |
| `KNOWN-ISSUES.md` | the limits, those met on the nodes tried among them, what was not checked, what an outside audit should cover |
| `THIRD-PARTY.md` | third-party values and the public addresses the code uses as fixed points |
| `SECURITY.md`, `CONTRIBUTING.md` | how to report a security problem; how to propose a change |
| `LICENSE`, `LICENSE-docs` | licences |
| `MANIFEST.sha256` | SHA-256 of every other file |

`exposure-scanner/README.md` lists the scanner's modules; `LIVE-READS.md` describes the guards on live reads. This
README and `KNOWN-ISSUES.md` say what holds for this folder as a whole.

### The rulebook

The scanner reads `control-1` from `spec/control/`. Here that path is a link to the published `../control-spec/`,
so the scanner and the tests use exactly the rulebook that folder documents, and there is no second copy. The
project's own copy of the rulebook differs from the published one only in wording: release one rewrote its notes,
sources and comments for publication. Of the six files the scanner loads, five are byte-identical, and the sixth,
`probes.json`, differs in 21 `note` texts that no scanner code reads. The published `check.py` also refuses to write
through a link, and its tests have one more case. The tests below were run against the published rulebook.

The link needs a checkout that keeps symbolic links (the default on macOS and Linux). Without one (for example
Windows without git's `core.symlinks`), the scanner cannot find its rulebook: enable symbolic links and check out
again, or copy `control-spec/` to `scanner/spec/control/`.

### The accepted list

Before a run, `r2run.py` checks every file the list names and refuses to start if one differs. It also refuses if
any file under `exposure-scanner/` is not listed. `r2.py sum` repeats the check before it adds up, so a run is only
ever totalled with the code it was read with. `tools/accepted.sha256` here is the project's list cut to the files
in this folder, with the rulebook's eight lines carrying the published rulebook's hashes.

## Running the tests

Python 3, standard library only; nothing is installed. Every command runs from `scanner/` in a checkout of the whole
repository. No test reads a chain: chains are fakes made in the tests, and the guard below refuses any connection
from Python to anything but this machine.

```bash
export PYTHONPATH="$PWD/tools/nonet"
```

```bash
python3 -B tools/nonet/test_nonet.py
```

```bash
python3 -B -m unittest discover -s tests -p 'test_*.py'
```

```bash
cd exposure-scanner && python3 -B -m unittest discover -s . -p 'test_*.py'
```

```bash
shasum -a 256 -c tools/accepted.sha256
```

`tests/` took 30 to 38 minutes on the machine it was written on. It is not to be run in parallel with other heavy jobs on
a small machine.

On macOS with Python 3.14.7, in a checkout of the repository with this folder added, the runs ended as below. They
were made on this folder before this README was given their figures; apart from this README and `MANIFEST.sha256`,
which lists its hash, every file is the same.

- `tools/nonet/test_nonet.py`: the guard reports itself active;
- `tests/`: `Ran 1447 tests in 2555.808s`, `OK (skipped=9)`;
- `exposure-scanner/`: `Ran 428 tests in 47.633s`, `OK`;
- `shasum -c` of `tools/accepted.sha256`, `docs/release/release-two-method.frozen.sha256` and `MANIFEST.sha256`:
  every line `OK`.

The nine skipped tests need parts of the project's `index/` folder, which is not released, and say so when they
skip (`-v` shows the reasons). `KNOWN-ISSUES.md` §7 says what that means for a user. Lines such as
`FAILED r2: OSError: disk full` and `clean_tree: FAILED` in the output are printed by the code under test, on
purpose; the result line is what counts.

## Live reads

No command sends a request to a host other than this machine unless it is given `--live LOG`. Each request is then
written to LOG before it is sent, with its host and method but never its parameters. Ceilings on the requests per
host and in all stop the process. `rpc.py` sends only the read-only methods in its `ALLOWED`. An address that
carries an access key goes in a private endpoints file and never reaches a log or an error message.
`exposure-scanner/LIVE-READS.md` describes the guards in full. Nothing in this folder was run live to make it.

## Labels in the code

Comments, docstrings and test names use labels from documents of the project that are not published here:

- `CS` and a section number: `control-1`'s spec text, published as `../control-spec/control-spec.md`.
- "index design", `R-DISC-n`, `R-SIG-n`, `R-LOG-n` and the like, pattern numbers ("pattern 26"): rules and
  sections of the project's design for the scanner, not published.
- Package labels such as `S03b`, `S12a`, `X-01`, `X-CANARY`, `ROW-INDEP`, `F2-c` and `ACC-FIX`: the work package that
  built or fixed a file. Rulings, findings and rounds ("ruling 3", "review F5", "tester T1", "round 2"): decisions
  and findings of the project's AI-led reviews.

- People and roles: "the lead" (as in "the lead's ruling" in seven values of `x01-requests/`, and `"by": "lead"` and
  "read by the lead" in a table of `sweep.py`) is the AI agent that led the project's work, not a person. "Analyst", "builder", "tester", "reviewer" and "critic" are AI
  agents too. "The owner" is the maintainer.

- Line references: 25 comments cite a line of another file (`file.py:N`), one of them in `index/`, which is not
  released. Line numbers may have moved since a comment was written; the function named next to them is the guide.

The labels are kept so the code matches the project's records. Where a comment gives only a label, the code next to
it and the tests that use it are what this release states about that rule.

## Questions

**Is elliptic-curve cryptography broken?** As of 10 December 2026 the project knows of no public evidence that it is: no
recovered key and no forged signature has been shown in public. On 2 December 2026 US agencies said that American
companies working on advanced AI had disclosed discoveries that affect the security of some cryptography currently in
use, and that these are no immediate and widespread threat; on 5 December two AI labs said they had found such
weaknesses. None of these statements named an algorithm. An NSA advisory from the same week, as other pages quote it,
tells operators of national security systems to check for algorithms outside its approved suite and lists among them
elliptic curves other than P-384 and P-521; as quoted, it does not say that any algorithm is broken. The project has not
read the advisory itself. On 6 December the Ethereum Foundation said that one curve, BN254, which is used for proofs and
not for account signatures, should be treated as insecure. Sources:
https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities ,
https://www.anthropic.com/news/joint-statement-cryptography ,
https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html (quotes the
advisory), https://blog.ethereum.org/2026/12/06/bn254-security-warning . The scanner counts keys whose public key is on
chain; it makes no claim about when or whether they could be broken.

**Can I run it on my contract?** Yes, with `--live`, against public nodes, at your own risk and within their terms.
`RUNNING-ONE-CONTRACT.md` gives the commands, from a clean checkout, and how to read the result. Read
`KNOWN-ISSUES.md` first: a figure from it is a floor, and public nodes often refuse or limit the reads it needs.
Questions are welcome on the repository's issues page, https://github.com/Post-Quantum-Society-PQS/pqs-open/issues.

## How this was made

The scanner, the run driver, the tests, the method note, the run plan and these texts were produced with AI models,
directed and published by the maintainer. The project's reviews were done by separate AI agents (builders, testers,
reviewers) and an AI agent leading them. Every check this folder reports was run by an AI model or by the project's
code, not by a person. No person has checked the code, the tests or the texts, and there has been no outside audit.

## Who publishes this

Published in the repository https://github.com/Post-Quantum-Society-PQS/pqs-open by Post Quantum Society (PQS), an
open source project maintained by Ilan Rakhmanov.

Post Quantum Society (PQS) has no token, no sale and no airdrop; anything that claims otherwise is not from it.
