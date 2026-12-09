#!/usr/bin/env python3
"""Deploy the live-proof contracts to ONE chain and write the page's settings file.
UNAUDITED RESEARCH CODE. TEST NETWORKS ONLY: refuses every chain id outside TEST_CHAINS. Read liveproof/DEPLOY.md first.

  python3 -B liveproof/tools/deploy.py --rpc-url URL --chain-id N --network NAME --explorer URL|none \
      --artifacts OUT --out CONFIG.json [--dev-rpc] -- <cast wallet options>

  OUT       the artifact directory liveproof/tools/build.sh printed
  after --  how `cast send` signs, passed through untouched, e.g.  --account pqs-testnet-deployer
            (a keystore made with `cast wallet import`; cast asks for its password for each of the
            three transactions unless --password-file is given)

What it sends, in this order, each only after the checks before it passed:
  1. PQGateFactory, through the keyless deterministic deployer 0x4e59b448…956C with the salt
     "pq-gate/factory/v1" (its constructor creates the PQGate logic). Skipped if the factory is already there.
  2. LmsVerifier (plain CREATE).
  3. LiveProofWallet(factory) (plain CREATE).
Checks: the RPC's chain id is the one given and a known test network; the deterministic deployer's code is the known one; the
factory's creation code is the build pqgate/gateaddr.py pins; after each step the code is on chain and
the contracts point at each other (factory.LOGIC(), wallet.FACTORY()).
It reads no key and stores none: signing is `cast`'s, with the options after `--`. Standard library only.
"""
import argparse
import json
import os
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import artifacts  # noqa: E402

ENV = dict(os.environ, FOUNDRY_OFFLINE="true")   # cast looks nothing up on outside services
TEST_CHAINS = {11155111, 31337}   # Sepolia, a local anvil; the same list as in web/liveproof.js


def die(msg):
    sys.exit("REFUSED: " + msg)


def cast(*args, prompts=False):
    # prompts=True: cast's own messages (a keystore password prompt, its errors) go straight to the terminal
    p = subprocess.run(["cast", *args], stdout=subprocess.PIPE, stderr=None if prompts else subprocess.PIPE, text=True, env=ENV)
    if p.returncode:
        die(f"cast {args[0]} failed" + ("" if prompts else ": " + p.stderr.strip()[:600]))
    return p.stdout.strip()


def main():
    argv = sys.argv[1:]
    if "--" not in argv:
        sys.exit(__doc__)
    cut = argv.index("--")
    wallet_opts = argv[cut + 1:]
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc-url", required=True)
    ap.add_argument("--chain-id", type=int, required=True)
    ap.add_argument("--network", required=True, help='the name the page shows, e.g. "Sepolia"')
    ap.add_argument("--explorer", required=True, help='https address of a block explorer, or "none"')
    ap.add_argument("--artifacts", required=True)
    ap.add_argument("--out", required=True, help="where the settings file is written (copy it to liveproof/web/config.json)")
    ap.add_argument("--dev-rpc", action="store_true", help="local anvil only: let the page use the node's own account")
    a = ap.parse_args(argv[:cut])
    if not wallet_opts:
        die("give cast's wallet options after --")
    if a.chain_id not in TEST_CHAINS:
        die(f"chain id {a.chain_id} is not a test network this script knows. These contracts are unaudited and for test networks only")
    if a.dev_rpc and a.chain_id != 31337:
        die("--dev-rpc is for a local anvil (chain id 31337) only")
    if os.path.exists(a.out):
        die(f"{a.out} exists; move it away first (nothing was sent)")
    rpc = ["--rpc-url", a.rpc_url]

    got = int(cast("chain-id", *rpc))
    if got != a.chain_id:
        die(f"the RPC is chain {got}, not {a.chain_id}; nothing was sent")
    plan = artifacts.plan(a.artifacts)   # refuses a factory build that is not the pinned one
    if cast("code", plan["deployer"], *rpc).lower() != plan["deployerRuntimeCode"].lower():
        die(f"the keyless deterministic deployer {plan['deployer']} is not on this chain with its known code; nothing was sent")

    gas = {}

    def send(what, *args):
        r = json.loads(cast("send", *rpc, "--json", *wallet_opts, *args, prompts=True))
        if int(r["status"], 16) != 1:
            die(f"{what}: transaction {r['transactionHash']} was reverted")
        gas[what] = int(r["gasUsed"], 16)
        print(f"{what}: transaction {r['transactionHash']}, gas used {gas[what]}", file=sys.stderr)
        return r

    factory, logic = plan["factory"], plan["logic"]
    if cast("code", factory, *rpc) == "0x":
        send("factory (with the gate logic)", plan["deployer"], plan["factoryDeployCalldata"])
    else:
        print(f"factory {factory} is already on this chain; not sent again", file=sys.stderr)
    if cast("code", factory, *rpc) == "0x" or cast("code", logic, *rpc) == "0x":
        die("the factory or its logic is not on chain after the deployment")
    if cast("call", factory, "LOGIC()(address)", *rpc).lower() != logic:
        die("factory.LOGIC() is not the predicted logic address")

    verifier = send("verifier", "--create", plan["verifierCreationCode"])["contractAddress"].lower()
    wallet = send("demo wallet", "--create", plan["walletCreationCode"])["contractAddress"].lower()
    if cast("code", verifier, *rpc) == "0x" or cast("code", wallet, *rpc) == "0x":
        die("the verifier or the wallet is not on chain after the deployment")
    if cast("call", wallet, "FACTORY()(address)", *rpc).lower() != factory:
        die("wallet.FACTORY() is not the factory")

    config = {"note": "Unaudited, test network only. Written by liveproof/tools/deploy.py.",
              "version": "pqs-liveproof/config/1", "network": a.network, "chainId": a.chain_id,
              "explorer": None if a.explorer == "none" else a.explorer, "factory": factory, "wallet": wallet,
              "verifier": verifier}
    if a.dev_rpc:
        config["devRpc"] = a.rpc_url
    with open(a.out, "x") as f:
        json.dump(config, f, indent=2)
        f.write("\n")
    print(json.dumps({"config": config, "logic": logic, "gasUsed": gas}, indent=1))


if __name__ == "__main__":
    main()
