#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A fake `cast` for the toy universe (S15). Made-up answers only; it reads no network and no environment.

Called with cast's argv. `--version` prints the string stored under "version" in tests/toy/cast-answers.json.
Any other argv is looked up exactly in that file's "answers", after undoing the runner's substitution: the value of
`-r` must be one of the file's toy endpoint URLs and is looked up as `$RPC_<chain id>`. An argument that still
starts with `$` (never substituted) or an argv not stored exits 1 with an error that is not a revert.

A stored answer is either {"argv", "output"} (printed with a newline, exit 0) or {"argv", "revert": {"form",
"data"}} (an execution-reverted node error, exit 1). The forms are written below and nowhere else.
"""
import json
import os
import sys

ANSWERS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "toy", "cast-answers.json")

# ---- cast's output forms: the ONLY place the fake writes them. They follow what the project's cast-output
# reader accepts for the pinned version table as it stands (R01 rulings 3, 5, 11): the node-error prefix after
# "Error: ", one of the two execution-reverted forms, revert data as `data: "0x…"` on the same last line. All
# unconfirmed; R08 owns the real text and changes it here.
NODE_ERROR = "Error: server returned an error response: "
REVERT_FORMS = {"code-3": "error code 3: execution reverted",
                "code-32000": "error code -32000: execution reverted"}
REVERT_DATA = ', data: "%s"'
NO_ANSWER = "Error: toy cast: no answer stored for this argv"


def main(args):
    with open(ANSWERS, encoding="utf-8") as fh:
        doc = json.load(fh)
    if args == ["--version"]:
        sys.stdout.write(doc["version"] + "\n")
        return 0
    if args and not any(a.startswith("$") for a in args):
        urls = {url: "$RPC_" + chain.split(":", 1)[1] for chain, url in doc["endpoints"].items()}
        key = ["cast"] + [urls.get(a, "\x00") if i and args[i - 1] == "-r" else a for i, a in enumerate(args)]
        for a in doc["answers"]:
            if a["argv"] != key:
                continue
            if "revert" in a:
                data = a["revert"]["data"]
                sys.stderr.write(NODE_ERROR + REVERT_FORMS[a["revert"]["form"]] + (REVERT_DATA % data if data else "")
                                 + "\n")
                return 1
            sys.stdout.write(a["output"] + "\n")
            return 0
    sys.stderr.write(NO_ANSWER + "\n")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
