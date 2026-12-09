# Contributing

Comments and proposed changes are welcome on the repository's issues page,
https://github.com/Post-Quantum-Society-PQS/pqs-open/issues.

## What a change needs

- Every command under "Running the tests" in `README.md` passes, from `pq-gate/` in a checkout of the whole
  repository.
- A change to `src/` comes with a test that fails before it and passes after it. It changes the factory's creation
  code, so it also updates `FACTORY_CREATION_CODE_HASH` in `pqgate/gateaddr.py` from a fresh `forge build`, and every
  address and gas figure in `README.md` and `liveproof/DEPLOY.md` from a run's own output.
- A change to a rule that the tools copy from the contract keeps `pqgate/test_keyonly_drift.py` passing.
- A change to the gate's messages or calldata keeps `liveproof/web/` in step: `liveproof/tests/cross.py` and
  `liveproof/tools/gen_selectors.py --check` pass.
- New test keys are made for the test and say so; never commit a seed or private key that was ever used for
  anything else.
- A change that fixes or adds a known issue updates `KNOWN-ISSUES.md`.

## Sign-off

Every commit carries a `Signed-off-by: Your Name <email>` line (`git commit -s` adds it). By signing off you certify
the Developer Certificate of Origin, version 1.1 (https://developercertificate.org/), for your contribution: in short,
that you wrote it or have the right to submit it under this project's licence. Your contribution is licensed under
the licence that `README.md` states for the file you change.
