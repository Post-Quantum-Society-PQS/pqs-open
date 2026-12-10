# Contributing

Comments and proposed changes are welcome on the repository's issues page,
https://github.com/Post-Quantum-Society-PQS/pqs-open/issues.

## What a change needs

- Every command under "Running the tests" in `README.md` passes, from `scanner/` in a checkout of the whole
  repository.
- A change to the scanner comes with a test that fails before it and passes after it, and the test reads no chain:
  chains are fakes made in the test, host names are made up (`.example`), addresses are made up.
- A change to a file under `exposure-scanner/` updates its line in `tools/accepted.sha256` (`shasum -a 256`), or
  the run driver refuses to start.
- A change to the route rules belongs in `../control-spec/`, not here.
- No real contract address, holder name, node host name with an access key, or reading result goes into a test or a
  text.
- A change that fixes or adds a known issue updates `KNOWN-ISSUES.md`.

## Sign-off

Every commit carries a `Signed-off-by: Your Name <email>` line (`git commit -s` adds it). By signing off you certify
the Developer Certificate of Origin, version 1.1 (https://developercertificate.org/), for your contribution: in short,
that you wrote it or have the right to submit it under this project's licence. Your contribution is licensed under
the licence that `README.md` states for the file you change.
