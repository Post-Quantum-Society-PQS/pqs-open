**DRAFT for comment, part of release one. Not a standard.**

# Contributing

Comments on this draft and proposed changes are welcome on the repository's issues page, https://github.com/Post-Quantum-Society-PQS/pqs-open/issues.

## What a change needs

- A change to a reason code changes `SPEC.md` §6.17 and `spec/codes.json` together; `python3 -m unittest spec.test_codes -v` passes (see `README.md`).
- A change to a rule says which claim it touches and gives the smallest statement that the old and new text treat differently.
- Examples use made-up holders and addresses; the only real values are the public token contracts of `spec/tickers.json`, each with its source.

## Sign-off

Every commit carries a `Signed-off-by: Your Name <email>` line (`git commit -s` adds it). By signing off you certify the Developer Certificate of Origin, version 1.1 (https://developercertificate.org/), for your contribution: in short, that you wrote it or have the right to submit it under this project's licence. Your contribution is licensed under the licence that `README.md` states for the file you change.
