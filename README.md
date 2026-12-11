**Licences:** each folder has its own licence files, and its README says which files each covers: code and test cases under Apache-2.0, texts under CC BY 4.0 (in `lms-verifier/` and `pq-gate/`, the texts too are under Apache-2.0). At this top level, `README.md` and `SECURITY.md` are under CC BY 4.0 (`LICENSE-docs`); `LICENSE` is the Apache-2.0 text.

# Post Quantum Society (PQS): open releases

Material for builders and auditors, in five folders. Each has its own README, licence files, `SECURITY.md`, `CONTRIBUTING.md` and `MANIFEST.sha256`. The first three stand on their own (release one); `pq-gate/` (release two) builds against `lms-verifier/` next to it; `scanner/` (release three) reads its rulebook from `control-spec/` next to it, through a symbolic link.

| Folder | What it is for | Who it is for |
|---|---|---|
| `control-spec/` | `control-1`, a rulebook that gives, for each admin power of a smart contract (upgrade, mint, move funds, pause, and so on), the fewest keys and the shortest delay that stand between anyone and that power. With 44 cases anyone can rerun, a checker and tests for the checker. | Auditors who review who controls a contract, and builders who design that control. |
| `lms-verifier/` | A Solidity verifier for LMS hash-based signatures (RFC 8554), with tests and gas figures. Unaudited research code, not for use with funds or admin rights. | Builders who want to check LMS signatures on an EVM chain, and auditors who review such code. |
| `statement-format/` | A draft format, for comment, in which a holder states which addresses it holds, how much is behind keys whose public key has appeared on chain, who can act on its contracts and how it migrated, signed by a holder officer and an auditor. No verifier for it is released. | Holders and auditors who would write or check such a statement, and builders of tools that would read one. |
| `pq-gate/` | A contract that makes calls with one admin right only after k of n LMS hash-based signatures, its signing tools and a test-network live proof. Unaudited research code, not for use with funds or admin rights. | Builders and auditors of contracts with admin rights. |
| `scanner/` | The exposure scanner: it reads public chain state and works out, for one smart contract, who can use each admin power, through which route, how many elliptic-curve keys that takes, after what delay, and whether those keys' public keys have appeared on chain, by the rules of `control-1`. With a driver that counts over a list of contracts in two readings, and the method note and run plan of such a count. Pilot runs of 10 contracts have been made with it; no count over a list has been made and no figure from it is published. Unaudited research code. | Auditors who review who controls a contract, and builders of tools that read it. |

## Checking the files

`shasum -a 256 -c MANIFEST.sha256` at this top level checks every file in the repository. Each folder's own `MANIFEST.sha256` checks that folder.

## Security and questions

Report a security problem privately through the repository's Security tab: "Report a vulnerability" (https://github.com/Post-Quantum-Society-PQS/pqs-open/security/advisories/new). See `SECURITY.md`. Questions and comments are welcome on the issues page, https://github.com/Post-Quantum-Society-PQS/pqs-open/issues.

## How this was made

Everything here (the rulebook, the verifier, the format draft, the gate, the scanner, the code, the tests, the cases and these texts) was produced with AI models, directed and published by the maintainer. Every check a folder reports was done by an AI model (an AI worker given that one task, or the AI session leading the work) or by the project's code, not by a person. No person has checked the workings, the code or the tests, and there has been no outside audit. Where copyright exists in this material, it is licensed as `LICENSE` and `LICENSE-docs` state; the project claims no more than the law gives to work made this way.

## Who publishes this

Published in the repository https://github.com/Post-Quantum-Society-PQS/pqs-open by Post Quantum Society (PQS), an open source project maintained by Ilan Rakhmanov.

Post Quantum Society (PQS) has no token, no sale and no airdrop; anything that claims otherwise is not from it.
