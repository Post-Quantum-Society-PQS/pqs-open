# Security

This is unaudited research code, not for use with funds or admin rights. `KNOWN-ISSUES.md` lists the findings that
are already known; there is no need to report those again, but a new way to exploit one is welcome.

## What to report

Report privately:

- a way to make a gate run calls without k valid LMS signatures from distinct active signer slots over the exact
  action, other than the hatch the design states;
- a way to make a gate accept a leaf it has already accepted, or a signature over a different message, chain or gate;
- a way to change a gate's keys, threshold or classical approver outside the paths `KNOWN-ISSUES.md` lists;
- a way to make `pqgate/` or the live proof's browser signer sign two messages with one leaf, or sign something other
  than what the signer was shown;
- a way to make `PQGateFactory` put a gate at an address that does not commit to its settings and salt.

The LMS verifier itself is in `../lms-verifier`; report a problem in it as that folder's `SECURITY.md` says.

## How to report

Report it privately through the repository's Security tab: "Report a vulnerability"
(https://github.com/Post-Quantum-Society-PQS/pqs-open/security/advisories/new). Do not open a public issue for it.
Give the commit, what you did, what you expected and what happened; a failing Foundry or Python test is the most
useful form. Please wait for a reply before you describe the problem in public.

Never send private keys, seeds or recovery phrases, yours or anyone's. This project will never ask for them.
