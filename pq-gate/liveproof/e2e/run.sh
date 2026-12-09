#!/bin/sh
# The local end-to-end run, from a clean start. Unaudited research code, test networks only.
#   sh liveproof/e2e/run.sh                  build, start anvil, deploy, run e2e.mjs, stop anvil. Exit 0 only if all pass.
#   sh liveproof/e2e/run.sh serve [PORT]     same deployment, then leave the chain and the page running on
#                                            http://127.0.0.1:PORT/?config=local (default 8787) until interrupted.
#                                            The page is served from a scratch copy of web/: restart after editing.
# Everything is on 127.0.0.1; nothing here can reach a public network: the driver, the deployment script and
# every cast they start run under a sandbox profile that allows the local chain's port only.
# Scratch: $TMPDIR/pq-gate-liveproof/e2e (override LIVEPROOF_SCRATCH), emptied at the start of every run.
set -u
export FOUNDRY_OFFLINE=true
HERE=$(cd "$(dirname "$0")" && pwd)
LP=$(dirname "$HERE")
S=${LIVEPROOF_SCRATCH:-${TMPDIR:-/tmp}/pq-gate-liveproof}/e2e
MODE=${1:-test}
WEBPORT=${2:-8787}
APID=
WPID=

cleanup() {
    for p in $WPID $APID; do
        kill "$p" 2>/dev/null
        wait "$p" 2>/dev/null
        kill -0 "$p" 2>/dev/null && echo "MISMATCH: pid $p could not be stopped"
    done
    [ -n "$APID" ] && echo "anvil (pid $APID) stopped"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

rm -rf "$S"
mkdir -p "$S" || exit 1
date -u "+started %Y-%m-%dT%H:%M:%SZ"

OUT=$(LIVEPROOF_BUILD=$S/build sh "$LP/tools/build.sh" | tail -1) || exit 1
[ -d "$OUT" ] || { echo "build failed"; exit 1; }

PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])') || exit 1
anvil --host 127.0.0.1 --port "$PORT" --chain-id 31337 --hardfork osaka --config-out "$S/anvil.json" >"$S/anvil.out" 2>&1 &
APID=$!
echo "anvil started: pid $APID, 127.0.0.1:$PORT, chain id 31337, hardfork osaka"
i=0
until [ -s "$S/anvil.json" ] && cast chain-id --rpc-url "http://127.0.0.1:$PORT" >/dev/null 2>&1; do
    kill -0 "$APID" 2>/dev/null || { echo "anvil exited early:"; cat "$S/anvil.out"; exit 1; }
    i=$((i + 1))
    [ "$i" -gt 300 ] && { echo "anvil not ready after 300 polls"; exit 1; }
    sleep 0.2
done
# The deployment signs the way DEPLOY.md says to: `cast` with an encrypted keystore. Here the keystore
# holds anvil's first development key, which is public knowledge and worthless; it lives in the scratch folder only.
DEVKEY=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["private_keys"][0])' "$S/anvil.json") || exit 1
printf 'local-anvil-only' >"$S/keystore-password"
cast wallet import liveproof-local-anvil --keystore-dir "$S/keystore" --private-key "$DEVKEY" \
    --unsafe-password "$(cat "$S/keystore-password")" >/dev/null || { echo "keystore import failed"; exit 1; }

# All network denied except the local chain's port. (macOS only; elsewhere the run is not sandboxed and says so.)
PROFILE=
if [ -x /usr/bin/sandbox-exec ]; then
    PROFILE="(version 1)(allow default)(deny network*)(allow network* (remote ip \"localhost:$PORT\"))"
    echo "driver and deployment run under sandbox-exec: network denied except localhost:$PORT"
else
    echo "no sandbox-exec on this system: the driver is not sandboxed (it still talks to 127.0.0.1 only)"
fi
net() {
    if [ -n "$PROFILE" ]; then /usr/bin/sandbox-exec -p "$PROFILE" "$@"; else "$@"; fi
}

net python3 -B "$LP/tools/deploy.py" --rpc-url "http://127.0.0.1:$PORT" --chain-id 31337 --network "local anvil" \
    --explorer none --dev-rpc --artifacts "$OUT" --out "$S/config.local.json" -- --keystore "$S/keystore/liveproof-local-anvil" --password-file "$S/keystore-password" \
    >"$S/deploy.json" || { echo "deployment failed"; exit 1; }

if [ "$MODE" = serve ]; then
    # A copy of web/ with the local chain's settings next to it: nothing is written into the project.
    cp -R "$LP/web" "$S/web" && cp "$S/config.local.json" "$S/web/config.local.json" || exit 1
    python3 -B -m http.server "$WEBPORT" --bind 127.0.0.1 --directory "$S/web" >"$S/web.out" 2>&1 &
    WPID=$!
    echo "page: http://127.0.0.1:$WEBPORT/?config=local   (chain on 127.0.0.1:$PORT; stop with Ctrl-C)"
    wait "$WPID"
    exit 0
fi

net node "$HERE/e2e.mjs" "$S/config.local.json" "$S/deploy.json" "$S/result.json"
RC=$?
date -u "+finished %Y-%m-%dT%H:%M:%SZ"
exit $RC
