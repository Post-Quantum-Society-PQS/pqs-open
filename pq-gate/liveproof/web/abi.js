// Minimal Solidity ABI encoder (head/tail, as abi.encode) and a few readers for returned data.
// A port of pqgate/gatemsg.py's encoder; the tests compare the two byte for byte.
// No dependencies. Unaudited research code, test networks only.
//
// Types: uintN, address, bool, bytesN, bytes, T[], and tuples "(T1,T2,…)".
// Values: BigInt or a non-negative integer below 2^53 for uintN; a 0x + 40 hex string (or BigInt) for
// address; boolean; Uint8Array for bytes and bytesN (exact length); Array for T[] and tuples.

import { concat } from "./bytes.js";

function fail(what) {
  throw new TypeError("abi: " + what);
}

function parseType(t) {
  if (t.endsWith("[]")) return { kind: "array", of: parseType(t.slice(0, -2)) };
  if (t.startsWith("(") && t.endsWith(")")) {
    const parts = [];
    let depth = 0, start = 1;
    for (let i = 1; i < t.length - 1; i++) {
      if (t[i] === "(") depth++;
      else if (t[i] === ")") depth--;
      else if (t[i] === "," && depth === 0) { parts.push(t.slice(start, i)); start = i + 1; }
    }
    parts.push(t.slice(start, -1));
    return { kind: "tuple", of: parts.map(parseType) };
  }
  const m = /^(uint|bytes)([1-9][0-9]*)$/.exec(t);
  if (m && m[1] === "uint" && +m[2] % 8 === 0 && +m[2] <= 256) return { kind: "uint", bits: +m[2] };
  if (m && m[1] === "bytes" && +m[2] <= 32) return { kind: "bytesN", size: +m[2] };
  if (t === "address" || t === "bool" || t === "bytes") return { kind: t };
  return fail("unsupported type " + t);
}

function isDynamic(t) {
  return t.kind === "bytes" || t.kind === "array" || (t.kind === "tuple" && t.of.some(isDynamic));
}

function headSize(t) {
  return t.kind === "tuple" && !isDynamic(t) ? t.of.reduce((n, c) => n + headSize(c), 0) : 32;
}

function word(n) {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) { out[i] = Number(n & 0xffn); n >>= 8n; }
  return out;
}

function toBig(v, bits, what) {
  let n;
  if (typeof v === "bigint") n = v;
  else if (Number.isSafeInteger(v)) n = BigInt(v);
  else if (what === "address" && typeof v === "string" && /^0x[0-9a-fA-F]{40}$/.test(v)) n = BigInt(v);
  else return fail(`value does not fit ${what}`);
  if (n < 0n || n >> BigInt(bits) !== 0n) fail(`value out of range for ${what}`);
  return n;
}

function enc(t, v) {
  switch (t.kind) {
    case "uint": return word(toBig(v, t.bits, "uint" + t.bits));
    case "address": return word(toBig(v, 160, "address"));
    case "bool":
      if (typeof v !== "boolean") fail("bool expected");
      return word(v ? 1n : 0n);
    case "bytesN": {
      if (!(v instanceof Uint8Array) || v.length !== t.size) fail(`bytes${t.size} expected`);
      const out = new Uint8Array(32);
      out.set(v);
      return out;
    }
    case "bytes": {
      if (!(v instanceof Uint8Array)) fail("bytes expected");
      const body = new Uint8Array(Math.ceil(v.length / 32) * 32);
      body.set(v);
      return concat(word(BigInt(v.length)), body);
    }
    case "array":
      if (!Array.isArray(v)) fail("array expected");
      return concat(word(BigInt(v.length)), encTuple(v.map(() => t.of), v));
    default:
      return encTuple(t.of, v);
  }
}

function encTuple(types, values) {
  if (!Array.isArray(values) || values.length !== types.length) fail(`${types.length} values expected`);
  const heads = [], tails = [];
  let offset = types.reduce((n, t) => n + headSize(t), 0);
  types.forEach((t, i) => {
    const e = enc(t, values[i]);
    if (isDynamic(t)) {
      heads.push(word(BigInt(offset)));
      tails.push(e);
      offset += e.length;
    } else {
      heads.push(e);
    }
  });
  return concat(...heads, ...tails);
}

/** abi.encode(values…) for the given type strings. */
export function abiEncode(types, values) {
  return encTuple(types.map(parseType), values);
}

// ------------------------------------------------------------------ readers (strict: a short reply throws)

/** The 32-byte word at byte position `pos`, as a BigInt. */
export function readWord(data, pos) {
  if (!Number.isSafeInteger(pos) || pos < 0 || pos + 32 > data.length) fail("returned data is too short");
  let n = 0n;
  for (let i = 0; i < 32; i++) n = (n << 8n) | BigInt(data[pos + i]);
  return n;
}

function readOffset(data, pos, base) {
  const o = readWord(data, pos);
  if (o > BigInt(data.length)) fail("offset outside the returned data");
  return base + Number(o);
}

/** A dynamic `bytes` whose offset word is at `pos`; offsets count from `base`. */
export function readBytes(data, pos, base = 0) {
  const at = readOffset(data, pos, base);
  const len = readWord(data, at);
  if (len > BigInt(data.length) || at + 32 + Number(len) > data.length) fail("bytes run past the returned data");
  return data.slice(at + 32, at + 32 + Number(len));
}

/** A dynamic array of static words (uintN[]) whose offset word is at `pos`, as BigInts. */
export function readWords(data, pos, base = 0) {
  const at = readOffset(data, pos, base);
  const len = readWord(data, at);
  if (len > BigInt(data.length)) fail("array runs past the returned data");
  const out = [];
  for (let i = 0; i < Number(len); i++) out.push(readWord(data, at + 32 + 32 * i));
  return out;
}

/** The last 20 bytes of the word at `pos` as a lower-case 0x address; a dirty upper part throws. */
export function readAddress(data, pos) {
  const n = readWord(data, pos);
  if (n >> 160n !== 0n) fail("not an address word");
  return "0x" + n.toString(16).padStart(40, "0");
}
