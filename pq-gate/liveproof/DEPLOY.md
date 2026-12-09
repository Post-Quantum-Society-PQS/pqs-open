# Deploying the live proof to a public test network

**Unaudited, test network only.** Produced with AI models; no person has checked it. The script and the page
refuse every chain id but Sepolia (11155111) and a local test chain (31337).

**This has not been run against a public network.** Everything below was run against a local anvil chain only,
with the same script and the same way of signing (an encrypted `cast` keystore).

## What gets deployed

Three transactions, in this order. Gas is from the receipts of the local end-to-end run of
2026-12-09 16:06:29 UTC on this folder (anvil, hardfork osaka, solc 0.8.38, optimizer 10,000 runs). Another build of
`src/` gives slightly different figures.

| # | Contract | How | Gas used |
|---|---|---|---|
| 1 | `PQGateFactory` (its constructor also creates the `PQGate` logic) | through the keyless deterministic deployer `0x4e59b44847b379578588920cA78FbF26c0B4956C`, salt `pq-gate/factory/v1` | 4,644,031 |
| 2 | `LmsVerifier` | plain create | 607,659 |
| 3 | `LiveProofWallet(factory)` | plain create | 546,999 |
| | **Total** | | **5,798,689** |

The factory's address is the same on every chain that has the deterministic deployer:
`0x003da44200866affce839c750616e2a436cb9938`, and the gate logic it creates is `0x470d2e76febb31818de7fada07cc52336ff0100a`. If the factory
is already there the script skips step 1. The script refuses any factory build whose creation-code hash is not
the one `pqgate/gateaddr.py` pins (`0xe7fec815…9249`).

## What one visitor costs

From the same local run. These vary from one transaction to the next, because the cost of checking a hash-based
signature depends on the digits of the message hash (how far each hash chain still has to run).

| Transaction | Runs | Lowest | Median | Highest |
|---|---|---|---|---|
| Set-up: gate + proof of possession + deposit (`wallet.open`) | 10 | 384,771 | 406,981 | 425,604 |
| One transaction through the gate (`gate.execute`, one LMS signature, `wallet.send`) | 22 | 252,970 | 264,073 | 282,720 |

Single figures from the same run: a gate transaction that pays a never-used address 291,640; set-up without a
deposit 368,657; without the demo wallet, set-up 367,261 and an empty call through the gate 257,605.

A rerun writes its own figures to `result.json` in its scratch folder.

## Scheme parameters and the gas limit

The gate accepts LM-OTS with Winternitz width 4 only, and LMS tree heights 10, 15 or 20. The page uses
**height 10, width 4** (`LMS_SHA256_M32_H10`, `LMOTS_SHA256_N32_W4`): 1,024 leaves, 2,508-byte signatures.

- Room to spare: the highest gate transaction measured is 291,640 gas. The per-transaction cap on a network
  running the Osaka rules (EIP-7825) is 16,777,216 gas; that transaction is 1.7 % of it. The largest transaction
  of all, the factory deployment, is 4,644,031 gas, 27.7 % of the cap. The local chain's block gas limit in
  the run was 30,000,000.
- The cost of checking a signature depends on the digits of the message hash. A transaction at twice the highest
  measured figure would still be 3.5 % of the cap.
- Why not a taller tree: height 15 would add five 32-byte path nodes per signature but 32 times the key-generation
  work in the browser. Height 10 took 416 ms in Node in this run. 992 usable signatures is far more than a demo
  key needs.

Read the network's real block gas limit before deploying (first commands below).

## What the network must have

- The Osaka rules (the Fusaka upgrade). The contracts are compiled for `evm_version = "osaka"`.
- The keyless deterministic deployer at `0x4e59b44847b379578588920cA78FbF26c0B4956C`. The script checks its code
  and stops if it is not the known one.

## Sepolia, as read before this release

On 9 December 2026 at 14:46:54 UTC, an AI agent of the project read one public Sepolia node in one read-only batch
(block 12302843):

- chain id 11155111;
- block gas limit 200,000,000;
- the deterministic deployer at `0x4e59b448…956C` has code (69 bytes);
- base fee about 0.00007 gwei;
- an `eth_call` running the CLZ opcode (`0x1e`) through a code override returned 256, so the Osaka rules were
  active there.

That read looked at the factory address of an earlier build, not at `0x003da44200866affce839c750616e2a436cb9938`. One node at one moment: the first
commands below read the network again before anything is sent.

## What the deployer key needs

- A **throwaway key that holds test ETH on that network and nothing else, anywhere**. It never touches a chat, a
  file in this repository, or a command line; it goes into an encrypted `cast` keystore, typed in your own terminal.
- Enough test ETH for 5,798,689 gas plus your own trial of the page (about 0.7 million gas more):

  | Gas price | Deployment | With one trial |
  |---|---|---|
  | 1 gwei | 0.0058 ETH | 0.0065 ETH |
  | 10 gwei | 0.058 ETH | 0.065 ETH |
  | 50 gwei | 0.29 ETH | 0.32 ETH |

  At the base fee read on Sepolia (about 0.00007 gwei, see above) the whole deployment costs well under
  0.00001 test ETH. The table is for a busier moment.

- No special role. None of the three contracts has an owner or an admin; the deployer has no power over them
  afterwards. The key can be thrown away after the deployment.

## The commands

All from `pq-gate/`, in a checkout of the whole repository (`../lms-verifier` must be next to it). `$RPC` is the test
network's RPC address; the examples use Sepolia (chain id 11155111). `$LIVEPROOF_BUILD` is a folder of your choice
outside the repository for the build and the settings file. `$EXPLORER` is the https address of a block explorer
for that network, or `none`.

1. Look at the network (reads only):

```bash
cast chain-id --rpc-url "$RPC"
```

```bash
cast block latest --field gasLimit --rpc-url "$RPC"
```

```bash
cast code 0x4e59b44847b379578588920cA78FbF26c0B4956C --rpc-url "$RPC"
```

2. Put the throwaway key in a keystore. Run this yourself, in your own terminal; it asks for the key and a
   password without showing them:

```bash
cast wallet import pqs-testnet-deployer --interactive
```

3. Build. Nothing is written into `pq-gate/`; the build goes to `$LIVEPROOF_BUILD/out`, and the script stops if
   the factory's creation-code hash is not the pinned one:

```bash
export LIVEPROOF_BUILD="$HOME/pq-gate-liveproof-build"
```

```bash
sh liveproof/tools/build.sh
```

4. Deploy. `cast` asks for the keystore password once per transaction (three times):

```bash
python3 -B liveproof/tools/deploy.py --rpc-url "$RPC" --chain-id 11155111 --network Sepolia --explorer "$EXPLORER" --artifacts "$LIVEPROOF_BUILD/out" --out "$LIVEPROOF_BUILD/config.sepolia.json" -- --account pqs-testnet-deployer
```

   Before it sends anything the script checks: the RPC's chain id is the one given and a test network it knows; the
   deterministic deployer's code; the factory build. After each transaction it checks that the code is on chain and
   that the contracts point at each other. It prints the three transaction hashes and the gas used, and writes the
   settings file. It will not overwrite an existing `--out` file. If it stops half way, run the same command again:
   the factory is skipped when it is already there; a verifier or wallet from the failed attempt is simply left
   unused.

5. Put the settings where the page reads them, and publish the page again:

```bash
cp "$LIVEPROOF_BUILD/config.sepolia.json" liveproof/web/config.json
```

6. Try it: open the page with a browser wallet on that network (a throwaway account with a little test ETH), make a
   key, create the test wallet, send one transaction through the gate, and read the proof. Then open the transaction
   on the block explorer and compare the `ActionExecuted` event with what the page shows.

## What the script does not do

- It does not verify the source code on the block explorer. That needs an account and an API key with the explorer.
- It does not run a relayer or a faucet. A visitor needs their own test ETH for gas.
- It does not deploy to any other network. Another test network needs its chain id added to `TEST_CHAINS` in
  `liveproof/tools/deploy.py` and in `liveproof/web/liveproof.js`.
- It was not tested against a public RPC. `cast` runs with `FOUNDRY_OFFLINE=true`, which did not stop it talking to
  the RPC address it was given locally; if a public RPC behaves differently, that is the first thing to look at.

## Taking it down

There is nothing to switch off: the contracts have no owner. To take the demo off a site, set `"factory": null` in
`liveproof/web/config.json` and publish the page again; it then shows the key step only. Test ether that visitors
left in the demo wallet stays booked under their gates; the wallet pays it out on a call from that gate and has no
other way out.
