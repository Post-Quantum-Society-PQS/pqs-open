# Contributing

Comments and proposed changes are welcome on the repository's issues page, https://github.com/Post-Quantum-Society-PQS/pqs-open/issues.

## What a change needs

- A change to a rule (sections 1 to 5 of `control-spec.md`) comes with a case that the old text gets wrong and the new text gets right, and a step-by-step working of that case from the rulebook text that shows it, saying whether a person or an AI model did the working.
- A new case uses made-up addresses (`0x…0001` and so on) and names no real project, contract or address holder.
- A new list entry names the public source its interface was read from.
- Where a rule could be read two ways, it takes the reading with more doubt: a result never reads better than the truth.
- The three commands under "How to run the checker and tests" in `README.md` pass.

## Sign-off

Every commit carries a `Signed-off-by: Your Name <email>` line (`git commit -s` adds it). By signing off you certify the Developer Certificate of Origin, version 1.1 (https://developercertificate.org/), for your contribution: in short, that you wrote it or have the right to submit it under this project's licence. Your contribution is licensed under the licence that `README.md` states for the file you change.
