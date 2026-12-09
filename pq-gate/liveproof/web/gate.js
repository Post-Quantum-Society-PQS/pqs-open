// The gate's messages and calldata, as src/PQGate.sol and pqgate/gatemsg.py
// build them. No dependencies beyond this folder. Unaudited research code, test networks only.

import { abiEncode, readBytes, readWord, readWords } from "./abi.js";
import { concat, hex, unhex, pad32 } from "./bytes.js";
import { SEL, TOPIC, ERRORS } from "./selectors.js";

const TAG_ACTION = pad32("pq-gate/action/v1");
const TAG_POP = pad32("pq-gate/signer-key/v1");
/** PQGate.RESERVED_LEAVES: the last leaves of a key sign key management only. */
export const RESERVED_LEAVES = 32;
/** PQGate.MIN_DROP_DELAY, the smallest dropDelay `initialize` accepts (3 days, in seconds). */
export const MIN_DROP_DELAY = 259200;
export const ZERO_ADDRESS = "0x" + "00".repeat(20);

const CALL = "(address,uint256,bytes,uint256)";
const ACTION = `(uint64,uint64,${CALL}[])`;
const SIGS = "(uint8,bytes)[]";
const INIT = "(address,uint8,uint32,uint32,bytes[])";

/** init: { classical, threshold, dropDelay, hatchDelay, lmsKeys: Uint8Array[] } */
const initTuple = (i) => [i.classical, i.threshold, i.dropDelay, i.hatchDelay, i.lmsKeys];
/** call: { target, value, data: Uint8Array, minGas } */
const callTuples = (calls) => calls.map((c) => [c.target, c.value, c.data, c.minGas]);
const withSelector = (name, types, values) => concat(unhex(SEL[name]), abiEncode(types, values));

/** PQGate.popMessage: what a new key signs to prove it can sign for `slot` of `gate`. */
export function popMessage(chainId, gate, slot, lmsKey) {
  return abiEncode(["bytes32", "uint256", "address", "uint8", "bytes"], [TAG_POP, chainId, gate, slot, lmsKey]);
}

/** PQGate.actionMessage: what every signer of `execute` signs, unhashed. */
export function actionMessage(chainId, gate, classical, nonce, deadline, calls) {
  return abiEncode(["bytes32", "uint256", "address", "address", "uint64", "uint64", CALL + "[]"],
    [TAG_ACTION, chainId, gate, classical, nonce, deadline, callTuples(calls)]);
}

export const predictCalldata = (init, salt) => withSelector("predict", [INIT, "bytes32"], [initTuple(init), salt]);
export const deployCalldata = (init, salt, pops) =>
  withSelector("deploy", [INIT, "bytes32", "bytes[]"], [initTuple(init), salt, pops]);
export const openCalldata = (init, salt, pops) =>
  withSelector("open", [INIT, "bytes32", "bytes[]"], [initTuple(init), salt, pops]);
/** sigs: [[slot, lmsSig], …] */
export const executeCalldata = (nonce, deadline, calls, sigs) =>
  withSelector("execute", [ACTION, SIGS], [[nonce, deadline, callTuples(calls)], sigs]);
export const actionMessageCalldata = (nonce, deadline, calls) =>
  withSelector("actionMessage", [ACTION], [[nonce, deadline, callTuples(calls)]]);
export const signerCalldata = (slot) => withSelector("signer", ["uint8"], [slot]);
export const sendCalldata = (to, amount) => withSelector("send", ["address", "uint256"], [to, amount]);
export const balanceOfCalldata = (who) => withSelector("balanceOf", ["address"], [who]);
export const verifyCalldata = (publicKey, message, sig) =>
  withSelector("verify", ["bytes", "bytes", "bytes"], [publicKey, message, sig]);
export const noArgs = (name) => unhex(SEL[name]);

/** PQGate.signer(slot) reply -> { active, lmsId, next, lmsType, otsType, root }. */
export function decodeSigner(data) {
  if (data.length !== 192) throw new TypeError("signer(): 192 bytes expected");
  const n = (i) => Number(readWord(data, 32 * i));
  return {
    active: readWord(data, 0) === 1n, lmsId: data.slice(32, 48), next: n(2), lmsType: n(3), otsType: n(4),
    root: data.slice(160, 192),
  };
}

/** ActionExecuted(uint64 indexed nonce, bytes32 fingerprint, uint8[] slots, uint32[] leaves), or null if `log` is another event. */
export function decodeActionExecuted(log) {
  if (!log || !Array.isArray(log.topics) || log.topics.length !== 2 || log.topics[0] !== TOPIC.ActionExecuted) return null;
  const data = unhex(log.data);
  return {
    nonce: BigInt(log.topics[1]), fingerprint: data.slice(0, 32),
    slots: readWords(data, 32).map(Number), leaves: readWords(data, 64).map(Number),
  };
}

/**
 * Name a revert from its data (bytes): { name: "LeafAlreadyUsed", text: "LeafAlreadyUsed(0, 2)" }.
 * `name` is null for a selector this page does not know. CallFailed carries the inner call's revert,
 * which is named too.
 */
export function decodeError(b) {
  const signature = b.length >= 4 ? ERRORS[hex(b.slice(0, 4))] : undefined;
  if (!signature) return { name: null, text: b.length ? "unknown error " + hex(b.slice(0, 68)) : "reverted without data" };
  const name = signature.slice(0, signature.indexOf("(")), body = b.slice(4);
  try {
    if (name === "Error") return { name, text: new TextDecoder().decode(readBytes(body, 0)) };
    if (name === "CallFailed") return { name, text: `CallFailed(call ${readWord(body, 0)}): ` + decodeError(readBytes(body, 32)).text };
    const args = [];
    for (let i = 0; i + 32 <= body.length; i += 32) args.push(readWord(body, i));
    return { name, text: `${name}(${args.join(", ")})` };
  } catch {
    return { name, text: signature };
  }
}

export { SEL, TOPIC };
