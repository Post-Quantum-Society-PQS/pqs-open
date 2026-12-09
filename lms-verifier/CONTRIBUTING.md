# Contributing

Comments and proposed changes are welcome on the repository's issues page, https://github.com/Post-Quantum-Society-PQS/pqs-open/issues.

## What a change needs

- `forge build --offline` and `forge test --offline -vv` pass (see `README.md`).
- A change to `src/LMS.sol` comes with a test that fails before it and passes after it, and keeps `src/LMSReference.sol` and the fuzz test that compares the two in step.
- `test/utils/Rfc8554Vectors.sol` holds the RFC 8554 values exactly; do not change them.
- New test keys are made for the test and hold no secret material; never commit a seed or private key.
- If the change alters gas, `MEASUREMENTS.md` is updated from a run's own output.

## Sign-off

Every commit carries a `Signed-off-by: Your Name <email>` line (`git commit -s` adds it). By signing off you certify the Developer Certificate of Origin, version 1.1 (https://developercertificate.org/), for your contribution: in short, that you wrote it or have the right to submit it under this project's licence. Your contribution is licensed under the licence that `README.md` states for the file you change.
