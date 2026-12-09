// Byte helpers. No dependencies. Unaudited research code, test networks only.

const HEX = /^0x(?:[0-9a-fA-F]{2})*$/;

/** "0x…" for a Uint8Array. */
export function hex(b) {
  let s = "0x";
  for (let i = 0; i < b.length; i++) s += (b[i] < 16 ? "0" : "") + b[i].toString(16);
  return s;
}

/** Uint8Array for a "0x…" string of whole bytes; anything else throws. */
export function unhex(s) {
  if (typeof s !== "string" || !HEX.test(s)) throw new TypeError("not a 0x hex string of whole bytes");
  const out = new Uint8Array((s.length - 2) / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 + 2 * i, 4 + 2 * i), 16);
  return out;
}

export function concat(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

export function equal(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export function u32(x) {
  return new Uint8Array([x >>> 24, (x >>> 16) & 255, (x >>> 8) & 255, x & 255]);
}

export function readU32(b, off) {
  return ((b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]) >>> 0;
}

/** ASCII text, right-padded with zero bytes to 32 (the gate's bytes32 tags). */
export function pad32(text) {
  const out = new Uint8Array(32);
  if (text.length > 32) throw new RangeError("tag longer than 32 bytes");
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c > 127) throw new RangeError("tag is not ASCII");
    out[i] = c;
  }
  return out;
}
