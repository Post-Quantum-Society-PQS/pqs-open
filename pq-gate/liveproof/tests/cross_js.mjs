// The JavaScript half of the cross-check with the project's Python signer (driven by cross.py).
//   node cross_js.mjs sign <gate-keys.json> <count> <out.json>   JavaScript signs random messages
//   node cross_js.mjs check <in.json>                            JavaScript checks what Python made
// Test helper only. Unaudited research code, test networks only.
import { readFileSync, writeFileSync } from "node:fs";
import { randomBytes, randomInt } from "node:crypto";
import { hex, unhex } from "../web/bytes.js";
import { lmsTree, lmsSign, lmsVerify, lmsPublicKey } from "../web/lms.js";
import { deriveKey, randomizer, LMS_TYPE, OTS_TYPE } from "../web/signer.js";
import * as gate from "../web/gate.js";

const [mode, a, b, c] = process.argv.slice(2);
const trees = new Map();
async function keyOf(secretHex) { // everything from the 32-byte secret, as the browser signer does
  if (!trees.has(secretHex)) {
    const { seed, I } = deriveKey(unhex(secretHex));
    const T = await lmsTree(seed, I, LMS_TYPE, OTS_TYPE);
    trees.set(secretHex, { seed, I, T, publicKey: lmsPublicKey(LMS_TYPE, OTS_TYPE, I, T.slice(32, 64)) });
  }
  return trees.get(secretHex);
}
const sign = (k, q, message) => lmsSign(k.seed, k.I, q, LMS_TYPE, OTS_TYPE, randomizer(k.seed, k.I, q, message), message, k.T);

if (mode === "sign") {
  const keys = JSON.parse(readFileSync(a, "utf8")).keys.slice(0, 4);
  const cases = [];
  for (let n = 0; n < Number(b); n++) {
    const fx = keys[n % keys.length];
    const k = await keyOf(fx.secret);
    if (hex(k.publicKey) !== fx.publicKey) throw new Error("JavaScript key differs from the fixture's");
    const message = randomBytes(n < 4 ? n : randomInt(0, 400)); // lengths 0..3 first, then random
    const q = randomInt(0, 1024);
    cases.push({ key: fx.index, q, message: hex(message), sig: hex(sign(k, q, message)) });
  }
  writeFileSync(c, JSON.stringify(cases));
} else if (mode === "check") {
  const input = JSON.parse(readFileSync(a, "utf8"));
  const out = { accepted: 0, rejected: 0, wrong: [], resigned: 0, keysFromSecret: 0, abi: 0, abiWrong: [] };
  for (const [i, x] of input.signatures.entries()) {
    const ok = lmsVerify(unhex(x.publicKey), unhex(x.message), unhex(x.sig));
    if (ok !== x.expect) out.wrong.push(i);
    else if (ok) out.accepted++;
    else out.rejected++;
    if (x.secret) { // the same secret, leaf and message must give the very same signature bytes here
      const k = await keyOf(x.secret);
      if (hex(k.publicKey) !== x.publicKey) out.wrong.push("key " + i);
      else if (hex(sign(k, x.q, unhex(x.message))) !== x.sig) out.wrong.push("bytes " + i);
      else out.resigned++;
    }
  }
  out.keysFromSecret = trees.size;
  const calls = (cs) => cs.map((x) => ({ target: x.target, value: BigInt(x.value), data: unhex(x.data), minGas: BigInt(x.minGas) }));
  for (const [i, x] of input.abi.entries()) {
    const init = { classical: x.classical, threshold: x.threshold, dropDelay: x.dropDelay, hatchDelay: x.hatchDelay, lmsKeys: x.lmsKeys.map(unhex) };
    const salt = unhex(x.salt), pops = x.pops.map(unhex), cs = calls(x.calls);
    const sigs = x.sigs.map(([slot, s]) => [slot, unhex(s)]);
    const mine = {
      pop: gate.popMessage(BigInt(x.chainId), x.gate, x.slot, unhex(x.lmsKeys[0])),
      action: gate.actionMessage(BigInt(x.chainId), x.gate, x.classical, BigInt(x.nonce), BigInt(x.deadline), cs),
      execute: gate.executeCalldata(BigInt(x.nonce), BigInt(x.deadline), cs, sigs),
      deploy: gate.deployCalldata(init, salt, pops),
      open: gate.openCalldata(init, salt, pops),
      predict: gate.predictCalldata(init, salt),
      actionView: gate.actionMessageCalldata(BigInt(x.nonce), BigInt(x.deadline), cs),
    };
    const bad = Object.keys(mine).filter((k) => hex(mine[k]) !== x.expect[k]);
    if (bad.length) out.abiWrong.push([i, bad]);
    else out.abi += Object.keys(mine).length;
  }
  console.log(JSON.stringify(out));
} else {
  throw new Error("usage: cross_js.mjs sign|check …");
}
