// The local end-to-end run's driver (started by run.sh, against anvil on 127.0.0.1).
// It drives the SAME modules the page uses (web/liveproof.js, web/signer.js) through the dev provider.
//   node e2e.mjs <config.local.json> <deploy.json> <result.json>
// Prints one PASS/FAIL line per check; exit 0 only if all pass. Unaudited research code, test networks only.

import { readFileSync, writeFileSync, copyFileSync, mkdtempSync } from "node:fs";
import { randomBytes, randomInt } from "node:crypto";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { checkConfig, LiveProof, ChainError } from "../web/liveproof.js";
import { devProvider } from "../web/devprovider.js";
import { DemoSigner, StateError, DEFAULT_NAME, deriveKey, randomizer } from "../web/signer.js";
import { lmsTree, lmsSign, lmsVerify, lmsPublicKey } from "../web/lms.js";
import { hex, unhex, u32, concat, equal } from "../web/bytes.js";
import { abiEncode, readWord, readBytes, readAddress } from "../web/abi.js";
import * as gate from "../web/gate.js";
import { FileStorage } from "../tests/filestorage.mjs";

const [configPath, deployPath, resultPath] = process.argv.slice(2);
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const config = checkConfig(JSON.parse(readFileSync(configPath, "utf8")));
const deployed = JSON.parse(readFileSync(deployPath, "utf8"));
const provider = devProvider(config.devRpc);
const rpc = (method, params = []) => provider.request({ method, params });
const dir = mkdtempSync(join(tmpdir(), "pqs-liveproof-e2e-"));
const gas = { ...deployed.gasUsed };
const leavesUsed = [];
let failures = 0, passes = 0;

function ok(cond, text) {
  console.log((cond ? "PASS  " : "FAIL  ") + text);
  if (cond) passes++;
  else failures++;
  return Boolean(cond);
}

// The gate's answer to a call: "accepted", or the name of the error it reverted with.
async function answer(lp, to, calldata) {
  try {
    await lp.call(to, calldata, lp.account);
    return "accepted";
  } catch (e) {
    if (!(e instanceof ChainError)) throw e;
    return e.errorName || "reverted (" + e.message + ")";
  }
}

// Send a transaction that is expected to fail, with a fixed gas limit so the node mines it anyway.
async function minedAndReverted(lp, to, calldata) {
  const hash = await rpc("eth_sendTransaction", [{ from: lp.account, to, data: hex(calldata), gas: "0x4c4b40" }]);
  for (;;) {
    const r = await rpc("eth_getTransactionReceipt", [hash]);
    if (r) return BigInt(r.status) === 0n;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

const options = { pollMs: 20 };
const amount = 10n ** 14n, deposit = 10n ** 15n;

try {
  // ---------------------------------------------------------------- the deployed contracts
  const block = await rpc("eth_getBlockByNumber", ["latest", false]);
  console.log(`chain ${BigInt(await rpc("eth_chainId"))}, block gas limit ${BigInt(block.gasLimit)}`);
  ok(readAddress(unhex(await rpc("eth_call", [{ to: config.factory, data: gate.SEL.LOGIC }, "latest"])), 0) === deployed.logic,
    "the factory's LOGIC() is the predicted gate logic " + deployed.logic);

  // ---------------------------------------------------------------- 1. a key made by the browser signer
  const storage = new FileStorage(join(dir, "visitor.json"));
  let t = performance.now();
  let signer = await DemoSigner.create(storage, { locks: null });
  const keygenMs = Math.round(performance.now() - t);
  ok(signer.publicKey.length === 56 && signer.next() === 0, `key made with the JavaScript signer in ${keygenMs} ms (LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4)`);
  let lp = new LiveProof(provider, config, signer, options);
  const account = await lp.connect();

  // ---------------------------------------------------------------- 2. the visitor's gate and deposit, one transaction
  const setup = await lp.setup(deposit);
  leavesUsed.push(setup.leaf);
  gas["set-up: gate + key check + deposit (wallet.open)"] = Number(setup.gasUsed);
  const g = setup.gate;
  ok(!setup.existing && setup.leaf === 0, `gate ${g} created through the demo wallet; proof of possession used leaf 0; gas ${setup.gasUsed}`);
  const view = async (name) => unhex(await rpc("eth_call", [{ to: g, data: gate.SEL[name] }, "latest"]));
  ok(new TextDecoder().decode((await view("VERSION")).filter((x) => x)) === "pq-gate/1" && readWord(await view("threshold"), 0) === 1n &&
    readAddress(await view("classical"), 0) === gate.ZERO_ADDRESS, "the gate reports version pq-gate/1, threshold 1, no classical approver");
  const popView = readBytes(await lp.call(g, concat(unhex(gate.SEL.popMessage), abiEncode(["uint8", "bytes"], [0, signer.publicKey]))), 0);
  ok(equal(popView, gate.popMessage(config.chainId, g, 0, signer.publicKey)), "the gate's own popMessage view equals the bytes the JavaScript signer signed");
  ok((await lp.balance()) === deposit, `the demo wallet holds ${deposit} wei under the gate`);
  const again = await lp.setup(0n);
  ok(again.existing && again.gate === g && signer.next() === 1, "running set-up again adopts the existing gate and spends no leaf");

  // ---------------------------------------------------------------- 3. a page reload, then one gate transaction
  signer = await DemoSigner.open(storage, { locks: null });
  lp = new LiveProof(provider, config, signer, options);
  await lp.connect();
  ok(signer.next() === 1 && lp.gateAddress() === g, "after a reload the key, its counter (1) and the gate's address are still there");
  const before = BigInt(await rpc("eth_getBalance", [account, "latest"]));
  const proof = await lp.sendAction(account, amount);
  leavesUsed.push(proof.event.leaves[0]);
  gas["gate transaction: gate.execute, 1 LMS signature, wallet.send to an existing account"] = Number(proof.gasUsed);
  for (const c of proof.checks) ok(c.ok, `proof: ${c.name} [${c.detail}]`);
  ok(proof.ok && proof.checks.length === 9, `gate transaction ${proof.hash} in block ${proof.blockNumber}, gas ${proof.gasUsed}`);
  ok(proof.event.nonce === 0n && proof.event.leaves[0] === 1 && proof.event.slots[0] === 0, "the gate's ActionExecuted event: nonce 0, slot 0, leaf 1");
  ok((await lp.balance()) === deposit - amount, `the gate's balance in the demo wallet fell by ${amount} wei`);
  ok(BigInt(await rpc("eth_getBalance", [account, "latest"])) > before - 10n ** 16n, "the test ether came back to the paying account (less gas)");
  const last = lp.lastSigned();
  ok(last && last.hash === proof.hash && (await lp.prove(last.hash, last)).ok, "the proof can be rebuilt from storage alone (a reloaded page shows it again)");
  ok(!(await lp.prove(last.hash, { ...last, amountWei: amount + 1n })).ok && !(await lp.prove(last.hash, { ...last, to: "0x" + "11".repeat(20) })).ok,
    "the proof does not check out against another amount or another recipient than the one signed");

  // to a brand-new address: the amount arrives exactly
  const fresh = hex(randomBytes(20));
  const proof2 = await lp.sendAction(fresh, amount);
  leavesUsed.push(proof2.event.leaves[0]);
  gas["gate transaction to a never-used address"] = Number(proof2.gasUsed);
  ok(proof2.ok && BigInt(await rpc("eth_getBalance", [fresh, "latest"])) === amount, `a second gate transaction paid exactly ${amount} wei to a new address`);

  // ---------------------------------------------------------------- 4. tampered signatures and reused leaves
  const signed = await lp.signAction(account, amount); // a valid signature, not sent yet
  leavesUsed.push(signed.q);
  const calls = [{ target: config.wallet, value: 0n, data: gate.sendCalldata(account, amount), minGas: 100000n }];
  const withSig = (sig, cs = calls, nonce = signed.nonce) => gate.executeCalldata(nonce, signed.deadline, cs, [[0, sig]]);
  ok(equal(withSig(signed.sig), signed.calldata), "the test rebuilds the signed calldata byte for byte");
  const flip = (i) => { const s = signed.sig.slice(); s[i] ^= 0x01; return s; };
  const cases = [
    ["a flipped byte in the randomiser C", flip(20), "InvalidSignature"],
    ["a flipped byte in a one-time signature element y", flip(40 + 32 * 30 + 5), "InvalidSignature"],
    ["a flipped byte in the tree path", flip(2508 - 40), "InvalidSignature"],
    ["a flipped byte in the signature's OTS typecode", flip(7), "BadLmsSignature"],
    ["a flipped byte in the signature's LMS typecode", flip(40 + 32 * 67 + 3), "BadLmsSignature"],
    ["wrong length: one byte short", signed.sig.slice(0, -1), "BadLmsSignature"],
    ["wrong length: one path node short", signed.sig.slice(0, -32), "BadLmsSignature"],
    ["wrong length: empty", new Uint8Array(0), "BadLmsSignature"],
    ["an extra byte at the end", concat(signed.sig, new Uint8Array([0])), "BadLmsSignature"],
    ["wrong leaf: the same signature claiming the next unused leaf", concat(u32(signed.q + 1), signed.sig.slice(4)), "InvalidSignature"],
    ["wrong leaf: the same signature claiming a far leaf", concat(u32(900), signed.sig.slice(4)), "InvalidSignature"],
    ["wrong leaf: the same signature claiming a leaf already used", concat(u32(signed.q - 1), signed.sig.slice(4)), "LeafAlreadyUsed"],
    ["wrong leaf: a reserved leaf (1000)", concat(u32(1000), signed.sig.slice(4)), "ReservedLeaf"],
    ["wrong leaf: outside the tree (1024); the gate's leaf rule answers before the signature maths", concat(u32(1024), signed.sig.slice(4)), "ReservedLeaf"],
  ];
  for (const [name, sig, want] of cases) {
    const got = await answer(lp, g, withSig(sig));
    const js = lmsVerify(signer.publicKey, signed.message, sig);
    ok(got === want && js === false, `rejected by the contract (${got}) and by the JavaScript verifier: ${name}`);
  }
  const otherCalls = [{ ...calls[0], data: gate.sendCalldata(account, amount + 1n) }];
  ok((await answer(lp, g, withSig(signed.sig, otherCalls))) === "InvalidSignature" &&
    !lmsVerify(signer.publicKey, gate.actionMessage(config.chainId, g, gate.ZERO_ADDRESS, signed.nonce, signed.deadline, otherCalls), signed.sig),
    "rejected by the contract (InvalidSignature) and by the JavaScript verifier: a valid signature on a changed action (amount + 1)");
  ok((await answer(lp, g, withSig(signed.sig, calls, signed.nonce + 1n))) === "BadNonce", "rejected by the contract (BadNonce): the signed action under another nonce");

  // real transactions, mined and reverted; nothing moves
  const stateOf = async () => `${readWord(await view("nonce"), 0)}/${(await lp.gateSigner(g)).next}/${await lp.balance()}`;
  const state0 = await stateOf();
  ok(await minedAndReverted(lp, g, withSig(flip(40 + 32 * 30 + 5))), "a transaction with a tampered signature is mined and reverted");
  ok(await minedAndReverted(lp, g, withSig(concat(u32(signed.q - 1), signed.sig.slice(4)))), "a transaction claiming a used leaf is mined and reverted");
  ok((await stateOf()) === state0, "after both reverted transactions the gate's nonce, its leaf counter and the balance are unchanged");

  // the valid one still goes through, then cannot be replayed
  const hash3 = await lp.submit(signed);
  const proof3 = await lp.prove(hash3, signed);
  ok(proof3.ok, `the untampered signature is then accepted (transaction ${hash3}, leaf ${signed.q})`);
  ok((await answer(lp, g, signed.calldata)) === "BadNonce", "rejected by the contract (BadNonce): replaying the executed transaction's exact bytes");

  // a REUSED LEAF with a perfectly valid signature: sign a new action with the leaf just used, behind the store's back
  const secret = unhex(JSON.parse(storage.getItem(DEFAULT_NAME)).secret);
  const { seed, I } = deriveKey(secret);
  const T = await lmsTree(seed, I, 6, 3);
  const nonceNow = readWord(await view("nonce"), 0);
  const reuseMsg = gate.actionMessage(config.chainId, g, gate.ZERO_ADDRESS, nonceNow, signed.deadline, calls);
  const reuseSig = lmsSign(seed, I, signed.q, 6, 3, randomizer(seed, I, signed.q, reuseMsg), reuseMsg, T);
  const reuseCalldata = gate.executeCalldata(nonceNow, signed.deadline, calls, [[0, reuseSig]]);
  ok(lmsVerify(signer.publicKey, reuseMsg, reuseSig), "(a signature made with an already used leaf is mathematically valid: a verifier alone cannot see reuse)");
  ok((await answer(lp, g, reuseCalldata)) === "LeafAlreadyUsed", "rejected by the contract (LeafAlreadyUsed): a valid signature made with a reused leaf");
  ok(await minedAndReverted(lp, g, reuseCalldata), "the reused-leaf transaction is mined and reverted");
  ok(signer.next() > signed.q, `the JavaScript signer cannot produce that signature: its counter (${signer.next()}) is past leaf ${signed.q}`);

  // ---------------------------------------------------------------- 5. a rolled-back browser profile
  copyFileSync(join(dir, "visitor.json"), join(dir, "old.json"));
  const proof4 = await lp.sendAction(account, amount);
  leavesUsed.push(proof4.event.leaves[0]);
  copyFileSync(join(dir, "visitor.json"), join(dir, "new.json"));
  copyFileSync(join(dir, "old.json"), join(dir, "visitor.json")); // the profile is put back to before that transaction
  const stale = new LiveProof(provider, config, await DemoSigner.open(storage, { locks: null }), options);
  await stale.connect();
  let refusal = null;
  try { await stale.signAction(account, amount); } catch (e) { refusal = e; }
  ok(refusal instanceof StateError && JSON.parse(storage.getItem(DEFAULT_NAME)).next === proof4.event.leaves[0],
    "a reloaded page whose storage was rolled back refuses to sign: the gate's counter is ahead, and no leaf was spent");
  copyFileSync(join(dir, "new.json"), join(dir, "visitor.json"));

  // ---------------------------------------------------------------- 6. another visitor cannot move this balance
  const storageB = new FileStorage(join(dir, "visitor-b.json"));
  const lpB = new LiveProof(provider, config, await DemoSigner.create(storageB, { locks: null }), options);
  await lpB.connect();
  const setupB = await lpB.setup(0n);
  gas["set-up without a deposit (wallet.open, value 0)"] = Number(setupB.gasUsed);
  const balanceA = await lp.balance();
  let refusedB = null;
  try { await lpB.submit(await lpB.signAction(account, 1n)); } catch (e) { refusedB = e; }
  ok(setupB.gate !== g && refusedB instanceof ChainError && refusedB.errorName === "CallFailed" && (await lp.balance()) === balanceA,
    "a second visitor's gate cannot spend the first visitor's balance (CallFailed: its own balance is 0)");

  // Someone copies a pending set-up and creates the gate first: the visitor's own `open` still books the deposit.
  const lpF = new LiveProof(provider, config, await DemoSigner.create(new FileStorage(join(dir, "visitor-f.json")), { locks: null }), options);
  await lpF.connect();
  const gF = await lpF.predictGate();
  const popF = await lpF.signer.sign(gate.popMessage(config.chainId, gF, 0, lpF.signer.publicKey), lpF.usable);
  const args = [lpF.init(), new Uint8Array(32), [popF.sig]];
  await lpF.receipt(await lpF._send({ to: config.factory, data: hex(gate.deployCalldata(...args)) }));
  await lpF.receipt(await lpF._send({ to: config.wallet, data: hex(gate.openCalldata(...args)), value: "0x" + deposit.toString(16) }));
  await lpF.setup();
  ok((await lpF.balance()) === deposit && (await lpF.gateSigner(gF)).next === 1,
    "a set-up that was front-run (the gate created first by someone else) still books the deposit under the visitor's gate");

  // ---------------------------------------------------------------- 7. 100 random messages against the verifier contract
  const k = deriveKey(new Uint8Array(randomBytes(32)));
  const Tk = await lmsTree(k.seed, k.I, 6, 3);
  const pk = lmsPublicKey(6, 3, k.I, Tk.slice(32, 64));
  const verifierSays = async (m, s) => {
    try { return readWord(await lp.call(config.verifier, gate.verifyCalldata(pk, m, s)), 0) === 1n; } catch (e) { if (e instanceof ChainError) return e.errorName; throw e; }
  };
  let accepted = 0, rejected = 0, agree = 0;
  for (let i = 0; i < 100; i++) { // one leaf per message: leaves 0..99 of a throwaway key
    const m = new Uint8Array(randomBytes(i < 3 ? i : randomInt(0, 600)));
    const s = lmsSign(k.seed, k.I, i, 6, 3, randomizer(k.seed, k.I, i, m), m, Tk);
    if ((await verifierSays(m, s)) === true && lmsVerify(pk, m, s)) accepted++;
    const bad = s.slice();
    const kind = i % 4;
    let t2 = bad;
    if (kind === 0) bad[randomInt(8, 2508)] ^= 1 << randomInt(0, 8);
    else if (kind === 1) t2 = bad.slice(0, -1);
    else if (kind === 2) t2 = concat(bad, new Uint8Array([0]));
    else bad.set(u32((i + 1 + randomInt(0, 900)) % 1024), 0);
    const chainSays = await verifierSays(m, t2);
    if (chainSays !== true) rejected++;
    if ((chainSays === true) === lmsVerify(pk, m, t2)) agree++;
  }
  ok(accepted === 100, `JavaScript signs 100 random messages (0 to 599 bytes), the verifier contract accepts: ${accepted}/100`);
  ok(rejected === 100 && agree === 100, `the same 100 tampered (flipped byte, one byte short, one byte longer, another leaf): the contract rejects ${rejected}/100, the JavaScript verifier agrees ${agree}/100`);
  const src = readFileSync(join(ROOT, "../lms-verifier/test/utils/Rfc8554Vectors.sol"), "utf8");
  const v = Object.fromEntries([...src.matchAll(/constant (CASE\d_\w+) =\s*hex"([0-9a-f]*)";/g)].map((m) => [m[1], unhex("0x" + m[2])]));
  let rfc = 0;
  for (const n of [1, 2]) {
    for (const [p, m, s] of [[v[`CASE${n}_PUB0`], v[`CASE${n}_PUB1`], v[`CASE${n}_SIG0`]], [v[`CASE${n}_PUB1`], v[`CASE${n}_MESSAGE`], v[`CASE${n}_SIG1`]]]) {
      rfc += readWord(await lp.call(config.verifier, gate.verifyCalldata(p, m, s)), 0) === 1n ? 1 : 0;
    }
  }
  ok(rfc === 4, `the deployed verifier contract accepts the four RFC 8554 Appendix F signatures: ${rfc}/4`);

  // ---------------------------------------------------------------- 8. without the demo wallet (factory.deploy direct)
  const bare = checkConfig({ ...JSON.parse(readFileSync(configPath, "utf8")), wallet: null });
  const lpC = new LiveProof(provider, bare, await DemoSigner.create(new FileStorage(join(dir, "visitor-c.json")), { locks: null }), options);
  await lpC.connect();
  const setupC = await lpC.setup();
  gas["set-up without the demo wallet (factory.deploy)"] = Number(setupC.gasUsed);
  const proofC = await lpC.sendAction(account);
  gas["gate transaction without the demo wallet (an empty call)"] = Number(proofC.gasUsed);
  ok(proofC.ok && proofC.checks.length === 8, "with no demo wallet configured the flow still works: gate from the factory, an empty call through the gate, proof complete");

  ok(new Set(leavesUsed).size === leavesUsed.length && String(leavesUsed) === "0,1,2,3,4", `the visitor's key used leaves ${leavesUsed.join(", ")}: each once, in order`);

  // ---------------------------------------------------------------- 9. how much the gas varies
  // The cost of checking a hash-based signature depends on the message's digits (how far each hash chain
  // still has to run), so it differs from one transaction to the next. Measure a spread, not one figure.
  const spread = (xs) => { xs.sort((x, y) => x - y); return { runs: xs.length, min: xs[0], median: xs[xs.length >> 1], max: xs[xs.length - 1] }; };
  const txGas = [Number(proof.gasUsed), Number(proof4.gasUsed)], setupGas = [Number(setup.gasUsed)];
  for (let i = 0; i < 20; i++) txGas.push(Number((await lp.sendAction(account, 1n)).gasUsed));
  for (let i = 0; i < 9; i++) {
    const v = new LiveProof(provider, config, await DemoSigner.create(new FileStorage(join(dir, `v${i}.json`)), { locks: null }), options);
    await v.connect();
    setupGas.push(Number((await v.setup(deposit)).gasUsed));
  }
  const gasSpread = { "gate transaction (wallet.send to an existing account)": spread(txGas), "set-up with a deposit (wallet.open)": spread(setupGas) };
  ok(signer.next() === 25 && (await lp.gateSigner(g)).next === 25, "after 20 more gate transactions the browser's counter and the gate's counter agree (25)");

  const limit = Number(BigInt(block.gasLimit));
  console.log("\ngas used (from the receipts of this run):");
  for (const [name, n] of Object.entries(gas)) console.log(`  ${String(n).padStart(9)}  ${name}`);
  for (const [name, x] of Object.entries(gasSpread)) console.log(`  ${name}: ${x.runs} runs, min ${x.min}, median ${x.median}, max ${x.max}`);
  writeFileSync(resultPath, JSON.stringify({ passes, failures, gas, gasSpread, keygenMs, blockGasLimit: limit, signatureBytes: 2508, publicKeyBytes: 56 }, null, 1) + "\n");
} catch (e) {
  failures++;
  console.log("FAIL  the run stopped on an unexpected error: " + (e && e.stack || e));
}
console.log(`\nend-to-end: ${passes} passed, ${failures} failed`);
process.exit(failures ? 1 : 0);
