#!/bin/sh
# Build the gate, its factory and the two live-proof contracts (all in src/), with forge's out/ and cache/ in a
# scratch folder, so nothing is written into pq-gate/. Unaudited research code, test networks only.
#   sh liveproof/tools/build.sh            prints the artifact directory on its last line
# LIVEPROOF_BUILD names the scratch folder (default: a new temporary one). Needs ../lms-verifier next to pq-gate/.
set -eu
export FOUNDRY_OFFLINE=true
G=$(cd "$(dirname "$0")/../.." && pwd)
B=${LIVEPROOF_BUILD:-$(mktemp -d)}
mkdir -p "$B"
(cd "$G" && forge build --offline --threads 2 --out "$B/out" --cache-path "$B/cache" src >&2)
python3 -B "$G/liveproof/tools/artifacts.py" check "$B/out" >&2
echo "$B/out"
