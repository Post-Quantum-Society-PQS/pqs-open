# Deploying the live proof to a public test network

**Unaudited, test network only.** Produced with AI models; no person has checked it. The script and the page
refuse every chain id but Sepolia (11155111) and a local test chain (31337).

**It has been run once against a public network: Sepolia, on 10 December 2026** (see "Deployed on Sepolia"
below). Figures marked local are from a local anvil chain, with the same script and the same way of signing (an
encrypted `cast` keystore). Figures marked Sepolia are from that deployment's receipts.

## Deployed on Sepolia

Deployed on 10 December 2026, 00:06:30 to 00:07:16 UTC, from the public repository at commit `94b1f85`, with
`liveproof/tools/deploy.py` and an encrypted `cast` keystore. The deployer account
`0x8d380cbc3ec4f447d623555dd07307ca38317699` is a throwaway account for test networks.

| Contract | Address | Transaction | Block | Gas used |
|---|---|---|---|---|
| `PQGateFactory` | `0x003da44200866affce839c750616e2a436cb9938` | `0xe93ad4b13f435507f2265b5f4ae3844caa41a70124e3c4082c0601a4239908f0` | 12305457 | 33,158,793 |
| `PQGate` logic (created by the factory) | `0x470d2e76febb31818de7fada07cc52336ff0100a` | the same | 12305457 | |
| `LmsVerifier` | `0x5035f8a9f4dedd1423d281596d12e5ae15e96abf` | `0x8ab626d25f87f96a9422682aa9c8bb5bf4c55642c28db38ad553024032c87fca` | 12305458 | 4,199,465 |
| `LiveProofWallet` (the demo wallet) | `0x6705576ef9ec44bc551a92749a8ba6232093bdf2` | `0x80eee70b8998305ec709f630b62aa5f0a55c6d987820d6de0b413f726761265c` | 12305460 | 3,735,761 |

The factory and the gate logic are at the addresses predicted before deployment. The code on chain, compared with a
local build of the same commit: the verifier is byte-equal; the factory, the gate logic and the demo wallet are the
same length and differ only in 60, 176 and 54 bytes, the addresses built into them. The effective gas price paid was
64 to 65 wei. The block gas limit read before deployment was 200,000,000, and the node answered as `Geth/v1.17.9`.

`liveproof/web/config.json` points the page at these contracts. They are unaudited and for test networks only:
never send them real funds or give them admin rights.

**The page's own modules on Sepolia.** An AI agent of the project drove the modules the page uses from Node, not
from a browser wallet:

| Step | Transaction | Block | Gas used | Proof checks |
|---|---|---|---|---|
| Set-up with a deposit; created gate `0xc50ae0e425240e168981b6019fed5b121e6a9df3` | `0xd869b9ffa8c08f33721962b0592d4e24a2c85bef0b2e5717fd14ad9f0ce1a44e` | 12305472 | 1,082,877 | |
| A gate transaction paying an existing account | `0xfc80c57bd09a120602fd13ab97ff8b0438400caf95aa26f1d6fab159ef4eaf49` | 12305473 | 275,497 | 9 of 9 passed |
| A gate transaction paying an address never used before | `0x2ddfaaf8d5ebd842ef6eacf92286fc36c8436c0a3ee0d3ecae542a53a2e84036` | 12305475 | 465,733 | 9 of 9 passed |

On the local chain the same set-up took 407,017 gas, and a gate transaction paying an existing account 267,874. The page itself has not
been tried with a real browser wallet.

## What gets deployed

Three transactions, in this order. Local gas is from the receipts of the local end-to-end run of
2026-12-09 16:06:29 UTC on this folder (anvil, hardfork osaka, solc 0.8.38, optimizer 10,000 runs); another build of
`src/` gives slightly different figures. Sepolia gas is from the receipts of the deployment above.

| # | Contract | How | Gas used, local | Gas used, Sepolia |
|---|---|---|---|---|
| 1 | `PQGateFactory` (its constructor also creates the `PQGate` logic) | through the keyless deterministic deployer `0x4e59b44847b379578588920cA78FbF26c0B4956C`, salt `pq-gate/factory/v1` | 4,644,031 | 33,158,793 |
| 2 | `LmsVerifier` | plain create | 607,659 | 4,199,465 |
| 3 | `LiveProofWallet(factory)` | plain create | 546,999 | 3,735,761 |
| | **Total** | | **5,798,689** | **41,094,019** |

Sepolia used about seven times the local gas. What is measured: the extra is about 1,400 gas per byte of deployed
code. The local chain ran with hardfork osaka; Sepolia does not run the Osaka rules as they are. An AI agent of the
project read the Sepolia node's `eth_config` on 10 December 2026 at about 00:36 UTC:

- the current rule set has been active since timestamp 1791294816 (2026-10-06 13:53:36 UTC), fork id `0x6c1d9423`;
  no next rule set is scheduled;
- blob schedule: target 14, max 21;
- its system contracts include `BUILDER_DEPOSIT_CONTRACT_ADDRESS` and `BUILDER_EXIT_CONTRACT_ADDRESS`, beside the
  beacon roots, history storage, deposit, withdrawal request and consolidation request contracts;
- 18 precompiles, `P256VERIFY` among them.

The Osaka rules have no builder deposit or exit contract, so Sepolia runs a rule set newer than Osaka. That is why
the local figures and the Osaka per-transaction cap do not carry over to it. Which rule of the newer set changes the
gas was not established.

The factory's address is the same on every chain that has the deterministic deployer:
`0x003da44200866affce839c750616e2a436cb9938`, and the gate logic it creates is `0x470d2e76febb31818de7fada07cc52336ff0100a`. If the factory
is already there the script skips step 1. The script refuses any factory build whose creation-code hash is not
the one `pqgate/gateaddr.py` pins (`0xe7fec815…9249`).

## What one visitor costs

From the same local run; the Sepolia figures are in "Deployed on Sepolia" above. These vary from one transaction to the next, because the cost of checking a hash-based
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

- Room to spare, locally: the highest gate transaction measured is 291,640 gas. The per-transaction cap on a
  network running the Osaka rules (EIP-7825) is 16,777,216 gas; that transaction is 1.7 % of it. The largest
  transaction of all, the factory deployment, is 4,644,031 gas, 27.7 % of the cap. The local chain's block gas
  limit in the run was 30,000,000.
- On Sepolia the highest gate transaction measured is 465,733 gas, 2.8 % of that cap. The factory deployment
  used 33,158,793 gas, more than the cap, and was included in block 12305457. Sepolia runs a rule set newer than
  Osaka (see "What gets deployed"), so the Osaka cap does not carry over; which rule of the newer set changes the
  gas was not established.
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

## Sepolia, as read on 9 December 2026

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
- Enough test ETH for the deployment, 41,094,019 gas on Sepolia (5,798,689 on the local chain), plus your own
  trial of the page. One trial on Sepolia took 1,358,374 gas: 1,082,877 for the set-up and 275,497 for one gate
  transaction.

  | Gas price | Deployment | With one trial |
  |---|---|---|
  | 1 gwei | 0.041 ETH | 0.042 ETH |
  | 10 gwei | 0.41 ETH | 0.42 ETH |
  | 50 gwei | 2.05 ETH | 2.12 ETH |

  The deployment of 10 December 2026 paid an effective gas price of 64 to 65 wei, so it cost less than
  0.000000003 test ETH. The table is for a busier moment.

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
- It was run against a public RPC once, for the Sepolia deployment above. `cast` runs with
  `FOUNDRY_OFFLINE=true`, which did not stop it talking to the RPC address it was given.

## Taking it down

There is nothing to switch off: the contracts have no owner. To take the demo off a site, set `"factory": null` in
`liveproof/web/config.json` and publish the page again; it then shows the key step only. Test ether that visitors
left in the demo wallet stays booked under their gates; the wallet pays it out on a call from that gate and has no
other way out.
