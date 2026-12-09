// SHA-256 and HMAC-SHA-256 (RFC 2104). Synchronous, the module's own code, no dependencies.
// Unaudited research code, test networks only. Produced with AI models; no person has checked it.
//
// Why not WebCrypto: crypto.subtle.digest is asynchronous, and one LMS key (h = 10, w = 4) needs
// about 1.1 million small hashes. A synchronous hash in a tight loop does that in about a second.

const K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const W = new Int32Array(64);
const H = new Int32Array(8);
const TAIL = new Uint8Array(128);

function reset() {
  H[0] = 0x6a09e667; H[1] = 0xbb67ae85; H[2] = 0x3c6ef372; H[3] = 0xa54ff53a;
  H[4] = 0x510e527f; H[5] = 0x9b05688c; H[6] = 0x1f83d9ab; H[7] = 0x5be0cd19;
}

function compress(p, off) {
  for (let i = 0; i < 16; i++, off += 4) {
    W[i] = (p[off] << 24) | (p[off + 1] << 16) | (p[off + 2] << 8) | p[off + 3];
  }
  for (let i = 16; i < 64; i++) {
    const x = W[i - 15], y = W[i - 2];
    const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
    const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
    W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
  }
  let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
  H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
}

function emit(out, off) {
  for (let i = 0; i < 8; i++, off += 4) {
    const v = H[i];
    out[off] = v >>> 24; out[off + 1] = (v >>> 16) & 255; out[off + 2] = (v >>> 8) & 255; out[off + 3] = v & 255;
  }
}

/** SHA-256 of a Uint8Array. Returns a new 32-byte Uint8Array. */
export function sha256(m) {
  if (!(m instanceof Uint8Array)) throw new TypeError("sha256: Uint8Array expected");
  const n = m.length;
  reset();
  let off = 0;
  for (; off + 64 <= n; off += 64) compress(m, off);
  const rest = n - off, size = rest < 56 ? 64 : 128;
  TAIL.fill(0, 0, size);
  TAIL.set(m.subarray(off), 0);
  TAIL[rest] = 0x80;
  // message length in bits, 64-bit big-endian (n is far below 2^53 / 8)
  const hi = Math.floor(n / 0x20000000), lo = (n << 3) >>> 0;
  TAIL[size - 8] = hi >>> 24; TAIL[size - 7] = (hi >>> 16) & 255; TAIL[size - 6] = (hi >>> 8) & 255; TAIL[size - 5] = hi & 255;
  TAIL[size - 4] = lo >>> 24; TAIL[size - 3] = (lo >>> 16) & 255; TAIL[size - 2] = (lo >>> 8) & 255; TAIL[size - 1] = lo & 255;
  compress(TAIL, 0);
  if (size === 128) compress(TAIL, 64);
  const out = new Uint8Array(32);
  emit(out, 0);
  return out;
}

/**
 * SHA-256 of a message that is already one padded 64-byte block (the caller wrote the 0x80 byte and
 * the bit length). The digest is written to out[off .. off + 32); `out` may be `block` itself.
 * This is the inner loop of the LM-OTS chains, whose input is always 55 bytes.
 */
export function sha256Block(block, out, off) {
  reset();
  compress(block, 0);
  emit(out, off);
}

/** HMAC-SHA-256 (RFC 2104). */
export function hmacSha256(key, message) {
  if (!(key instanceof Uint8Array) || !(message instanceof Uint8Array)) throw new TypeError("hmacSha256: Uint8Array expected");
  if (key.length > 64) key = sha256(key);
  const inner = new Uint8Array(64 + message.length), outer = new Uint8Array(96);
  for (let i = 0; i < 64; i++) {
    const k = i < key.length ? key[i] : 0;
    inner[i] = k ^ 0x36;
    outer[i] = k ^ 0x5c;
  }
  inner.set(message, 64);
  outer.set(sha256(inner), 64);
  return sha256(outer);
}
