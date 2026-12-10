# SPDX-License-Identifier: Apache-2.0
"""Write the endpoints.json probe.py reads, from rpc.py's Ethereum list (nothing typed twice); never overwrites.

    python3 exposure-scanner/endpoints.py --out $RUN/endpoints.json

Exit codes: 0 written; 2 refused (the file exists or cannot be written), nothing written.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rpc  # noqa: E402


def endpoints():
    chain_id, _, urls = rpc.CHAINS["ethereum"]
    return {"eip155:%d" % chain_id: list(urls)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    try:
        with open(a.out, "x", encoding="utf-8") as f:      # "x": an existing file is never replaced
            f.write(json.dumps(endpoints(), indent=1) + "\n")
    except FileExistsError:
        print("refused: %s exists; nothing is overwritten" % a.out, file=sys.stderr)
        return 2
    except OSError as exc:
        print("refused: cannot write %s (%s)" % (a.out, type(exc).__name__), file=sys.stderr)
        return 2
    print("wrote %s" % a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
