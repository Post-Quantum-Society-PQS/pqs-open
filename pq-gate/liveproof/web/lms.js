// LMS hash-based signatures, RFC 8554, SHA-256 with n = m = 32: key generation, signing, verification.
// Single level (no HSS). Plain JavaScript, no dependencies.
// Unaudited research code, test networks only. Produced with AI models; no person has checked it.
//
// Byte layouts, all big-endian, as the RFC defines them:
//   public key  u32 lmsType | u32 otsType | I (16) | T[1] (32)                              56 bytes
//   signature   u32 q | u32 otsType | C (32) | y[0..p-1] (32 each) | u32 lmsType | path[0..h-1] (32 each)
//
// LMS IS STATEFUL: each leaf q may sign ONE message, ever. `lmsSign` signs with the leaf it is given
// and keeps no count. The counter lives in signer.js, which moves it before it calls `lmsSign`.

import { sha256, sha256Block } from "./sha256.js";
import { concat, equal, u32, readU32 } from "./bytes.js";

/** LM-OTS typecode -> w (bits per digit), p (chains), ls (checksum shift). RFC 8554 Table 1. */
export const OTS = Object.freeze({
  1: { w: 1, p: 265, ls: 7 }, 2: { w: 2, p: 133, ls: 6 }, 3: { w: 4, p: 67, ls: 4 }, 4: { w: 8, p: 34, ls: 0 },
});
/** LMS typecode -> tree height h. RFC 8554 Table 2. */
export const LMS_H = Object.freeze({ 5: 5, 6: 10, 7: 15, 8: 20, 9: 25 });

const D_PBLC = 0x80, D_MESG = 0x81, D_LEAF = 0x82, D_INTR = 0x83; // the u16 domain tags 0x8080 … 0x8383, by their byte

// H(I || u32(r) || u16(D) || parts…): every hash of RFC 8554 that is not a chain step has this shape.
const tagged = (I, r, d, ...parts) => sha256(concat(I, u32(r), [d, d], ...parts));

function need(ok, what) {
  if (!ok) throw new RangeError("lms: " + what);
}

function isBytes(b, n) {
  return b instanceof Uint8Array && (n === undefined || b.length === n);
}

/** Length in bytes of a signature for these typecodes. */
export function sigLength(lmsType, otsType) {
  return 44 + 32 * (OTS[otsType].p + LMS_H[lmsType]);
}

/**
 * The p digits of Q || Cksm(Q), w bits each, most significant first (RFC 8554 sections 3.1.3, 4.4, 4.5).
 * Q is 32 bytes. Returns a Uint8Array of p digits.
 */
export function coefs(Q, w, p, ls) {
  const mask = (1 << w) - 1, per = 8 / w;
  const S = new Uint8Array(34);
  S.set(Q);
  const coef = (i) => (S[(i * w) >> 3] >> (8 - w * (i % per) - w)) & mask;
  let sum = 0;
  for (let i = 0; i < 256 / w; i++) sum += mask - coef(i);
  const c = (sum << ls) & 0xffff;
  S[32] = c >> 8;
  S[33] = c & 255;
  const d = new Uint8Array(p);
  for (let i = 0; i < p; i++) d[i] = coef(i);
  return d;
}

// The 55-byte input of every LM-OTS chain step, I || u32(q) || u16(i) || u8(j) || tmp, already padded
// to one SHA-256 block: byte 55 = 0x80, bytes 62..63 = 440 (the length in bits).
function chainBlock(I, q) {
  const b = new Uint8Array(64);
  b.set(I, 0);
  b.set(u32(q), 16);
  b[55] = 0x80;
  b[62] = 0x01;
  b[63] = 0xb8;
  return b;
}

// tmp = H(I || q || i || j || tmp) for j = start .. end - 1, in place in the block (tmp is bytes 23..54).
function chain(b, i, start, end) {
  b[20] = i >> 8;
  b[21] = i & 255;
  for (let j = start; j < end; j++) {
    b[22] = j;
    sha256Block(b, b, 23);
  }
}

// RFC 8554 Appendix A: x_q[i] = H(I || u32(q) || u16(i) || u8(0xff) || SEED), left in the block's tmp.
function secretInto(b, i, seed) {
  b[20] = i >> 8;
  b[21] = i & 255;
  b[22] = 0xff;
  b.set(seed, 23);
  sha256Block(b, b, 23);
}

/** LM-OTS public key K of leaf q (RFC 8554 Algorithm 1), with the secrets of Appendix A. */
function otsPublic(seed, I, q, otsType) {
  const { w, p } = OTS[otsType];
  const b = chainBlock(I, q);
  const y = new Uint8Array(32 * p);
  for (let i = 0; i < p; i++) {
    secretInto(b, i, seed);
    chain(b, i, 0, (1 << w) - 1);
    y.set(b.subarray(23, 55), 32 * i);
  }
  return tagged(I, q, D_PBLC, y);
}

/**
 * The whole LMS tree: a Uint8Array of 2^(h+1) nodes of 32 bytes, node r at bytes [32r, 32r + 32).
 * T[1] is the root, T[2^h + q] the leaf q, T[0] is unused (zero). RFC 8554 section 5.3 numbering.
 * With `onProgress(done, total)` it yields to the event loop every 32 leaves so a page stays alive.
 * Heights above 15 are refused here: they are hours of work in a browser.
 */
export async function lmsTree(seed, I, lmsType, otsType, onProgress) {
  need(isBytes(seed, 32) && isBytes(I, 16), "seed must be 32 bytes and I 16 bytes");
  need(lmsType in LMS_H && otsType in OTS, "unknown typecode");
  const h = LMS_H[lmsType];
  need(h <= 15, "tree height above 15 is not built by this signer");
  const n = 1 << h;
  const T = new Uint8Array(64 * n);
  for (let q = 0; q < n; q++) {
    T.set(tagged(I, n + q, D_LEAF, otsPublic(seed, I, q, otsType)), 32 * (n + q));
    if (onProgress && (q & 31) === 31) {
      onProgress(q + 1, n);
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  }
  for (let r = n - 1; r >= 1; r--) {
    T.set(tagged(I, r, D_INTR, T.subarray(64 * r, 64 * r + 64)), 32 * r); // children 2r and 2r + 1 lie side by side
  }
  return T;
}

/** The 56-byte LMS public key. */
export function lmsPublicKey(lmsType, otsType, I, root) {
  need(isBytes(I, 16) && isBytes(root, 32), "I must be 16 bytes and the root 32 bytes");
  return concat(u32(lmsType), u32(otsType), I, root);
}

/** Split a 56-byte public key, or null if its length or a typecode is wrong. */
export function parsePublicKey(pk) {
  if (!isBytes(pk, 56)) return null;
  const lmsType = readU32(pk, 0), otsType = readU32(pk, 4);
  if (!(lmsType in LMS_H) || !(otsType in OTS)) return null;
  return { lmsType, otsType, I: pk.slice(8, 24), root: pk.slice(24, 56) };
}

/**
 * RFC 8554 Algorithm 5 (with Algorithm 3 inside): the signature of `message` with leaf q.
 * `C` is the 32-byte randomiser, `T` the tree from `lmsTree`. THE CALLER MUST NEVER PASS THE SAME q
 * TWICE FOR ONE KEY: this function does not count.
 */
export function lmsSign(seed, I, q, lmsType, otsType, C, message, T) {
  need(lmsType in LMS_H && otsType in OTS, "unknown typecode");
  const { w, p, ls } = OTS[otsType], h = LMS_H[lmsType], n = 2 ** h;
  need(isBytes(seed, 32) && isBytes(I, 16) && isBytes(C, 32) && isBytes(message), "bad seed, I, C or message");
  need(Number.isInteger(q) && q >= 0 && q < n, "leaf number outside the tree");
  need(isBytes(T, 64 * n), "the tree does not fit this key's height");
  const a = coefs(tagged(I, q, D_MESG, C, message), w, p, ls);
  const sig = new Uint8Array(sigLength(lmsType, otsType));
  sig.set(u32(q), 0);
  sig.set(u32(otsType), 4);
  sig.set(C, 8);
  const b = chainBlock(I, q);
  for (let i = 0; i < p; i++) {
    secretInto(b, i, seed);
    chain(b, i, 0, a[i]);
    sig.set(b.subarray(23, 55), 40 + 32 * i);
  }
  let off = 40 + 32 * p;
  sig.set(u32(lmsType), off);
  off += 4;
  for (let k = 0, r = n + q; k < h; k++, r = Math.floor(r / 2), off += 32) {
    const sibling = r % 2 ? r - 1 : r + 1;
    sig.set(T.subarray(32 * sibling, 32 * sibling + 32), off);
  }
  return sig;
}

/**
 * RFC 8554 Algorithm 6a (with 4b inside): the root a signature leads to and its leaf number,
 * { root, q }, or null for a malformed signature (wrong length, wrong typecode, q outside the tree).
 * The caller compares `root` with the key's own root.
 */
export function lmsCandidateRoot(I, lmsType, otsType, message, sig) {
  if (!(lmsType in LMS_H) || !(otsType in OTS) || !isBytes(I, 16) || !isBytes(message) || !isBytes(sig)) return null;
  const { w, p, ls } = OTS[otsType], h = LMS_H[lmsType];
  if (sig.length !== sigLength(lmsType, otsType)) return null;
  const q = readU32(sig, 0);
  if (readU32(sig, 4) !== otsType || readU32(sig, 40 + 32 * p) !== lmsType || q >= 2 ** h) return null;
  const a = coefs(tagged(I, q, D_MESG, sig.subarray(8, 40), message), w, p, ls);
  const b = chainBlock(I, q);
  const y = new Uint8Array(32 * p);
  for (let i = 0; i < p; i++) {
    b.set(sig.subarray(40 + 32 * i, 72 + 32 * i), 23);
    chain(b, i, a[i], (1 << w) - 1);
    y.set(b.subarray(23, 55), 32 * i);
  }
  let r = 2 ** h + q;
  let node = tagged(I, r, D_LEAF, tagged(I, q, D_PBLC, y));
  for (let k = 0, off = 44 + 32 * p; k < h; k++, off += 32) {
    const sibling = sig.subarray(off, off + 32);
    const odd = r % 2 === 1;
    r = Math.floor(r / 2);
    node = odd ? tagged(I, r, D_INTR, sibling, node) : tagged(I, r, D_INTR, node, sibling);
  }
  return { root: node, q };
}

/** True iff `sig` is a valid LMS signature of `message` under the 56-byte `publicKey`. Never throws. */
export function lmsVerify(publicKey, message, sig) {
  const k = parsePublicKey(publicKey);
  if (!k) return false;
  const c = lmsCandidateRoot(k.I, k.lmsType, k.otsType, message, sig);
  return c !== null && equal(c.root, k.root);
}
