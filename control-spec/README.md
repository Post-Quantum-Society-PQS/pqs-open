**Licences:** `check.py`, `test_check.py`, the JSON lists and `cases/` under Apache-2.0 (`LICENSE`); `control-spec.md`, `README.md` and `PROVENANCE.md` under CC BY 4.0 (`LICENSE-docs`).

# Control spec `control-1`

`control-1` is a rulebook for one question: for each admin power of a smart contract (upgrade, mint, move funds, pause, and so on), what is the fewest number of keys, and the shortest delay, that stand between anyone and that power. It describes a contract's control as a graph of nodes (accounts, multisigs, timelocks, votes, modules) and edges (who can use which power), and gives the rules that count keys and delay along each route. It comes with 44 cases anyone can rerun (the expected results of the first 41 worked by hand twice, by separate AI workers, apart from the later `marked` field), a checker for the shapes and stated rules, and tests for the checker.

## Files

| File | What it is |
|---|---|
| `control-spec.md` | The spec text. Where a data file and the spec differ, the spec wins |
| `vocabulary.json` | Schema: node kinds, fields, powers, evidence kinds, reason codes, rules |
| `slots.json` | Storage slots that name a controller (3) |
| `probes.json` | Power dictionary and probe list (126 items) |
| `registry-links.json` | Registry links (2) |
| `modules.json`, `gates.json` | Module catalogue and gate list (both empty in `control-1`) |
| `node-reads.json` | How each node kind and flavour is recognised and read |
| `cases/case-NN.json` | 44 cases, 108 runs |
| `check.py` | The checker |
| `test_check.py` | Tests for the checker (61) |
| `PROVENANCE.md` | Where each list's entries come from |
| `LICENSE`, `LICENSE-docs` | Licences |
| `SECURITY.md`, `CONTRIBUTING.md` | How to report a security problem; how to propose a change |
| `MANIFEST.sha256` | SHA-256 of every other file |

Interface families are named after the public open-source contracts they read (for example the timelock flavour `compound` or the multisig flavour `bitgo`). These are names of interfaces, not findings about any deployment.

## How to run the checker and tests

Stdlib Python only. No packages to install. Run on Python 3.14.7. From this folder:

```
python3 check.py lists      # checks the lists; prints nothing and exits 0 when clean
python3 check.py cases      # checks every case file; prints nothing and exits 0 when clean
python3 -m unittest discover -s . -p "test_*.py"
```

On a run on Python 3.14.7 the tests printed `Ran 61 tests` and `OK`, and both checker commands printed nothing and exited 0.

`check.py` has two more commands. `python3 check.py strip OUT_DIR` copies the cases with every expected result emptied, so someone can work them afresh. `python3 check.py compare WORKED_DIR` prints one line per field where a worked copy differs. `strip` refuses an `OUT_DIR` inside this folder.

## What it does not do

- No person has checked the expected results. How they were worked and checked is in "How this was made" below. Neither implementation of the route rules is in this folder.
- The checker checks shapes and the stated rules. It never computes a route result.
- It reads no chain. Nothing in this folder makes a network request.
- It makes no claim about any real contract. Case addresses are made up (`0x…0001` and so on).
- It has had no outside review.
- Out of scope for this version: Solana and Tron route rules, analysed guards, vote delays, pending gate changes, and delegated code. The module and gate catalogues are empty. See `control-spec.md` section 7.
- The code lists of `node-reads.json` are empty in `control-1`. Every node whose flavour needs code identity (every multisig, timelock and quorum flavour, among others) is therefore "not resolved" (`unknown-interface`; `rule-not-established` for the `bitgo` multisig), and every figure through one reads "at most". With these empty code lists the rulebook says nothing about a real contract; a result about one needs filled and reviewed code lists.

## How this was made

The rulebook, the checker, its tests, the data files, the cases and these texts were produced with AI models, directed and published by the maintainer. "By hand" in this folder means that an AI worker (an AI model given that one task) worked each run step by step from the rulebook text and wrote the working down; no route code was given to it to run.

- The expected results of cases 1 to 41 were worked by hand twice and agree: once by the AI workers that wrote the case files, and once by three other AI workers that saw the rulebook without its case list and the case files with every expected result and note emptied.
- The `marked` field and the expected results of cases 42 to 44 were computed by two implementations of the route rules, which agree; the second was written by a separate AI worker from the rulebook text, the vocabulary and the case files with their expected results, without the other one's code. Case 42 was also worked through by an AI reviewer that had seen the case notes, which hold the case-file working. Cases 43 and 44 were also worked by hand once, by an AI worker that saw neither their entries in the rulebook nor their expected results.
- No person has checked the workings, the code or the tests, and there has been no outside audit.

The details and dates are in `PROVENANCE.md`.

## Prior work

As of December 2026 the project found no published rulebook that, for each admin power, counts the fewest keys (through nested multisigs) and the shortest delay over all routes. Two works cover part of the ground:

- The public L2BEAT repository holds open, machine-readable rules (a logic program under the MIT licence) that trace each permission through a control graph to its final actors and sum the delays along each route. They take no minimum over keys or delay: they report every route with its summed delay, and they treat a multisig with a threshold above one as a single actor.
- The Google Quantum AI paper by Babbush and others (arXiv 2603.28846, section V.2) covers Ethereum only. Among the contracts with the largest ETH balances, it flags those whose event logs show admin events. It does not count multisig thresholds, delays or per-key exposure.

Neither counts the fewest keys and the shortest delay for each power.

## Questions

**Is elliptic-curve cryptography broken?** As of 10 December 2026 the project knows of no public evidence that it is: no recovered key and no forged signature has been shown in public. On 2 December 2026 US agencies said that American companies working on advanced AI had disclosed discoveries that affect the security of some cryptography currently in use, and that these are no immediate and widespread threat; on 5 December two AI labs said they had found such weaknesses. None of these statements named an algorithm. An NSA advisory from the same week, as other pages quote it, tells operators of national security systems to check for algorithms outside its approved suite and lists among them elliptic curves other than P-384 and P-521; as quoted, it does not say that any algorithm is broken. The project has not read the advisory itself. On 6 December the Ethereum Foundation said that one curve, BN254, which is used for proofs and not for account signatures, should be treated as insecure. Sources: https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities , https://www.anthropic.com/news/joint-statement-cryptography , https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html (quotes the advisory), https://blog.ethereum.org/2026/12/06/bn254-security-warning . This rulebook does not depend on the answer: it counts the keys and the delay that stand in front of each admin power, which is worth knowing either way.

**Why are no projects named?** The rulebook and its cases make no claim about any real contract or holder, and the case addresses are made up. A result about a real deployment needs reviewed code lists and a check by people; until then it could be wrong, and a wrong public claim about a named project can hurt that project and its users. Interface families carry the names of the open-source contracts they read, which is not a finding about any deployment.

**Can you check my contract?** Not with this release alone: its code lists are empty, so every route through a multisig, timelock or vote of a real contract reads "at most" or "not resolved". To ask about a review of your contract's routes, open an issue at https://github.com/Post-Quantum-Society-PQS/pqs-open/issues.

## Who publishes this

Published in the repository https://github.com/Post-Quantum-Society-PQS/pqs-open by Post Quantum Society (PQS), an open source project maintained by Ilan Rakhmanov.

Post Quantum Society (PQS) has no token, no sale and no airdrop; anything that claims otherwise is not from it.
