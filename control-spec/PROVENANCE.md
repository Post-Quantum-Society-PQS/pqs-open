# Provenance of the lists and cases

This file says where the entries of each list come from, using only what the files themselves record. Where a file records no source, this file says "source not recorded". No source was added that the files do not name.

## How this was made

The lists, the cases and this file were produced with AI models, directed and published by the maintainer (see "How this was made" in `README.md`). Every working and check named below was done by an AI worker (an AI model given that one task), by the AI session leading the work, or by the project's code, none by a person. "By hand" in this folder means that an AI worker (an AI model given that one task) worked each run step by step from the rulebook text and wrote the working down; no route code was given to it to run.

## Labels that point to documents that are not released

Some `source` values and notes use short labels for earlier design documents of the project. Those documents are not part of this release. The labels are kept as they are, because `check.py` accepts exactly these `source` values (`SOURCES` in `check.py`).

| Label | What it points to |
|---|---|
| `statement-A` | Appendix A of an earlier statement design (not released) |
| `index-5.4`, `index-5.5` | Sections 5.4 and 5.5 of an earlier index design (not released) |
| `gate-and-vault-5.1` | Section 5.1 of a gate design (not released) |
| `index pattern N`, `index request Q-N`, `index ruling N` (in notes) | Items of the same index design (not released) |
| `SPEC …`, `G-…`, `E-…`, `B…`, `A…`, `C…`, `D-…` (in `node-reads.json` notes) | Section and check ids of the statement design and decision ids of the node-read list (not released) |
| `NR-N` (in `node-reads.json` code lists) | requests to fill a code list (not released) |
| `CS …`, `ruling N` | Sections and rulings of `control-spec.md` (in this folder) |

## `slots.json`

3 entries. Per entry: source not recorded. `control-spec.md` section 3 item 1 says the first content is the storage slots of the statement design's Appendix A. Each `slot` is recomputed from its name by `check.py`.

## `probes.json`

126 items. By `source`: `gate-and-vault-5.1` 4, `index-5.4` 4, `statement-A` 64; a public source URL: 54.

Where two inputs gave different powers for one item, `control-spec.md` section 3 item 2 says how it was settled. An item is entered from a public URL only after its interface was read there. The public URLs were read on 2026-12-07 (read-only). Each URL and the items it confirmed:

- https://raw.githubusercontent.com/circlefin/stablecoin-evm/master/contracts/v1.1/Rescuable.sol: `rescuer()`, `updateRescuer(address)`
- https://raw.githubusercontent.com/compound-finance/comet/main/contracts/CometWithExtendedAssetList.sol: `pauseGuardian()`
- https://raw.githubusercontent.com/compound-finance/compound-governance/main/contracts/CompoundGovernor.sol: `proposalGuardian()`
- https://raw.githubusercontent.com/zksync-association/zk-governance/master/l1-contracts/src/ProtocolUpgradeHandler.sol: `emergencyUpgradeBoard()`, `securityCouncil()`, `softFreeze()`
- https://raw.githubusercontent.com/matter-labs/era-contracts/main/l1-contracts/contracts/state-transition/chain-interfaces/IGetters.sol: `getChainTypeManager()`
- https://raw.githubusercontent.com/aragon/aragonOS/next/contracts/apps/AppStorage.sol: `kernel()`
- https://raw.githubusercontent.com/aave/gho-core/main/src/contracts/gho/GhoToken.sol: `getFacilitatorsList()`
- https://raw.githubusercontent.com/safe-global/safe-smart-account/v1.1.1/contracts/base/ModuleManager.sol: `getModules()`
- https://raw.githubusercontent.com/lidofinance/easy-track/master/contracts/TrustedCaller.sol: `trustedCaller()`
- https://raw.githubusercontent.com/lidofinance/gate-seals/main/contracts/GateSeal.vy: `get_sealing_committee()`
- https://raw.githubusercontent.com/lidofinance/dual-governance/main/contracts/EmergencyProtectedTimelock.sol: `getEmergencyGovernance()`
- https://raw.githubusercontent.com/aave/aave-v3-core/master/contracts/protocol/configuration/PoolAddressesProvider.sol: `getACLManager()`, `getPoolConfigurator()`, `getAddress(bytes32)`
- https://raw.githubusercontent.com/aragon/aragonOS/next/contracts/kernel/Kernel.sol: `acl()`, `APP_MANAGER_ROLE`, `setApp(bytes32,bytes32,address)`
- https://raw.githubusercontent.com/aragon/aragonOS/next/contracts/acl/ACL.sol: `getPermissionManager(address,bytes32)`, `hasPermission(address,address,bytes32)`
- https://raw.githubusercontent.com/lidofinance/core/master/contracts/0.8.9/WithdrawalQueue.sol: `PAUSE_ROLE`
- https://raw.githubusercontent.com/aragon/aragon-apps/master/apps/agent/contracts/Agent.sol: `EXECUTE_ROLE`, `RUN_SCRIPT_ROLE`, `execute(address,uint256,bytes)`
- https://raw.githubusercontent.com/aave/aave-v3-core/master/contracts/protocol/configuration/ACLManager.sol: `isEmergencyAdmin(address)`, `isPoolAdmin(address)`
- https://raw.githubusercontent.com/safe-global/safe-smart-account/v1.5.0/contracts/base/ModuleManager.sol: `module_manager.module_guard.address`
- https://raw.githubusercontent.com/safe-global/safe-smart-account/v1.5.0/contracts/base/FallbackManager.sol: `fallback_manager.handler.address`
- https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v4.9.6/contracts/proxy/utils/UUPSUpgradeable.sol: `upgradeTo(address)`, `upgradeToAndCall(address,bytes)`
- https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v4.9.6/contracts/proxy/transparent/ProxyAdmin.sol: `upgradeAndCall(address,address,bytes)`
- https://raw.githubusercontent.com/circlefin/stablecoin-evm/master/contracts/v1/FiatTokenV1.sol: `mint(address,uint256)`, `configureMinter(address,uint256)`, `updateMasterMinter(address)`
- https://raw.githubusercontent.com/circlefin/stablecoin-evm/master/contracts/v1/Pausable.sol: `pause()`, `updatePauser(address)`
- https://raw.githubusercontent.com/compound-finance/comet/main/contracts/CometMainInterface.sol: `pause(bool,bool,bool,bool,bool)`
- https://raw.githubusercontent.com/ethereum-optimism/optimism/op-contracts/v1.8.0/packages/contracts-bedrock/src/L1/SuperchainConfig.sol: `pause(string)`
- https://raw.githubusercontent.com/circlefin/stablecoin-evm/master/contracts/v1/Blacklistable.sol: `blacklist(address)`, `updateBlacklister(address)`
- https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v4.9.6/contracts/access/AccessControl.sol: `grantRole(bytes32,address)`
- https://raw.githubusercontent.com/starkware-libs/starkgate-contracts/v2.0.1/src/solidity/StarknetTokenBridge.sol: `enableWithdrawalLimit(address)`
- https://raw.githubusercontent.com/Layr-Labs/eigenlayer-contracts/main/src/contracts/permissions/PauserRegistry.sol: `setIsPauser(address,bool)`
- https://raw.githubusercontent.com/starkware-libs/starkgate-contracts/main/src/starkware/solidity/upgrade/Proxy.sol: `addImplementation(address,bytes,bool)`, `upgradeTo(address,bytes,bool)`
- https://raw.githubusercontent.com/ethereum-optimism/optimism/develop/packages/contracts-bedrock/src/L1/SuperchainConfig.sol: `pause(address)`
- https://raw.githubusercontent.com/paxosglobal/paxos-token-contracts/master/contracts/archive/PaxosTokenV1.sol: `setAssetProtectionRole(address)`, `setSupplyController(address)`, `increaseSupply(uint256)`, `freeze(address)`
- https://raw.githubusercontent.com/makerdao/dss/master/src/vat.sol: `rely(address)`, `cage()`

## `registry-links.json`

2 entries, each with a public source URL (read 2026-12-07):

- `superchainConfig()`: https://raw.githubusercontent.com/ethereum-optimism/optimism/op-contracts/v1.8.0/packages/contracts-bedrock/src/L1/SuperchainConfig.sol
- `pauserRegistry()`: https://raw.githubusercontent.com/Layr-Labs/eigenlayer-contracts/main/src/contracts/permissions/Pausable.sol

## `modules.json`, `gates.json`

Both empty in `control-1`. Nothing to source.

## `node-reads.json`

Node-read list v4, dated 2026-12-07 in its `proposal` field. Per flavour, its `source` field says (date read: not recorded):

- `account` / `eoa`: CS 1.1; SPEC 5.5.2 'Account nodes'; the project's scanner (not released)
- `account` / `delegated`: CS 1.1, ruling 24; https://eips.ethereum.org/EIPS/eip-7702
- `multisig` / `safe`: https://raw.githubusercontent.com/safe-global/safe-smart-account/<tag>/contracts/ (OwnerManager.sol, ModuleManager.sol, GuardManager.sol, FallbackManager.sol; tags v1.0.0 to v1.5.0) (as read by the project's scanner, not released)
- `multisig` / `legacy`: https://raw.githubusercontent.com/gnosis/MultiSigWallet/master/contracts/MultiSigWallet.sol and MultiSigWalletWithDailyLimit.sol (as read by the project's scanner, not released)
- `multisig` / `bitgo`: https://raw.githubusercontent.com/BitGo/eth-multisig-v2/master/contracts/WalletSimple.sol (as read by the project's scanner, not released)
- `timelock` / `oz`: https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v4.9.6/contracts/governance/TimelockController.sol and v5.1.0 (as read by the project's scanner, not released)
- `timelock` / `compound`: https://raw.githubusercontent.com/compound-finance/compound-protocol/master/contracts/Timelock.sol (as read by the project's scanner, not released)
- `timelock` / `delayed-executor`: https://raw.githubusercontent.com/matter-labs/era-contracts/main/l1-contracts/contracts/state-transition/validators/ValidatorTimelock.sol (as read by the project's scanner, not released)
- `timelock` / `dspause`: https://raw.githubusercontent.com/dapphub/ds-pause/master/src/pause.sol (as read by the project's scanner, not released)
- `timelock` / `emergency-protected`: https://raw.githubusercontent.com/lidofinance/dual-governance/main/contracts/EmergencyProtectedTimelock.sol (as read by the project's scanner, not released)
- `quorum` / `council-array`: https://raw.githubusercontent.com/zksync-association/zk-governance/master/l1-contracts/src/Multisig.sol and SecurityCouncil.sol (as read by the project's scanner, not released)
- `quorum` / `member-registry`: https://raw.githubusercontent.com/rocket-pool/rocketpool/master/contracts/contract/dao/node/RocketDAONodeTrusted.sol (as read by the project's scanner, not released)
- `token-vote` / `chief`: https://raw.githubusercontent.com/dapphub/ds-chief/master/src/chief.sol (as read by the project's scanner, not released)
- `token-vote` / `aragon-voting`: https://raw.githubusercontent.com/aragon/aragon-apps/master/apps/voting/contracts/Voting.sol (as read by the project's scanner, not released)
- `token-vote` / `governor`: OpenZeppelin v4.9.6 IGovernor.sol, GovernorVotes.sol; compound-protocol GovernorBravoInterfaces.sol (as read by the project's scanner, not released)
- `pq-gate` / `gate`: a gate design (not released) 5.1.3, 5.1.4; CS 3.5 (as corrected), 4.3
- `contract` / `plain`: EIP-1967, EIP-1822, EIP-1167, EIP-7511; OpenZeppelin v5.1.0 AccessControlEnumerable.sol, IAccessControl.sol (as read by the project's scanner, not released)
- `module` / `by-position`: CS 1.1, 1.4, 3.4
- `guard` / `by-position`: CS 1.1
- `program` / `solana`: CS 1.1, 4.3, 7

The code lists are all empty. Their `fill_from` fields say where they would be filled from; none was filled.

## `vocabulary.json`

Schema taken from `control-spec.md` sections 1 to 5 (the list notes say these files turn the spec into data). Per entry: source not recorded beyond the spec section it names.

## `cases/`

44 made-up graphs, one per case of `control-spec.md` section 8, with 108 runs. Addresses are synthetic (`0x…0001` and so on). The expected results of cases 1 to 41 (102 runs) were worked by hand twice, by separate AI workers, and compared on 7 December 2026: all agree (the comparison covered 1,538 fields, with 0 differences). One working was done by the AI workers that wrote the case files, the other by three other AI workers that saw the spec without the case list and the case files with every `expect` and every note emptied. The two workings themselves are not released. Case 42 and the `marked` field (section 4.6) were added on 8 December. Their expected values were computed by one implementation of the route rules, then matched on all 104 runs by a second implementation, written by a separate AI worker from the spec text, the vocabulary and the case files (expected results included), without the other one's code; case 42 was also worked through by an AI reviewer that had seen the case notes. Cases 43 and 44 (4 runs) were added later on 8 December to pin the `marked` rules. Their expected values were computed by one implementation and matched on all 4 runs by the second; they were then worked by hand once, by an AI worker that saw only the rulebook text without their two entries and the two graphs with titles and expected results removed: 64 fields compared, 0 differences.

Earlier checks, from the spec's own history before release: on 6 December the AI session leading the work wrote section 4 out as a throwaway script and ran it on cases 1 to 23, and all gave the stated results (the script is not kept). Cases 1 to 28 were then worked by hand by two AI reviewers, each alone from the spec only; one agreed on all 28 and the other on 27, the difference being case 27, which did not say which value of `count_default` it meant. The places where two implementers could diverge were settled in the spec, and cases 29 to 40 were added for the new rules and worked by both AI reviewers. Case 41 was added for the tie rule of section 4.6.
