// Unit tests of the browser signer. Run: node --test liveproof/tests/unit.test.mjs
// Node's built-in test runner and assert only; nothing to install. Reads the vectors and fixtures in place
// (test/fixtures and ../lms-verifier/test), never copies of them.
// Unaudited research code, test networks only.

import test from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { sha256, sha256Block, hmacSha256 } from "../web/sha256.js";
import { hex, unhex, concat, u32, readU32, pad32, equal } from "../web/bytes.js";
import * as lms from "../web/lms.js";
import { abiEncode, readWord, readBytes, readWords, readAddress } from "../web/abi.js";
import { checkConfig } from "../web/liveproof.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..");
const json = (p) => JSON.parse(readFileSync(join(ROOT, p), "utf8"));

// ------------------------------------------------------------------ SHA-256 and HMAC

test("sha256: known answers", () => {
  const t = (s) => hex(sha256(new TextEncoder().encode(s)));
  assert.equal(t(""), "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(t("abc"), "0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(t("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
    "0x248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
});

test("sha256: equals node:crypto for every length 0..300 and for large inputs", () => {
  for (let n = 0; n <= 300; n++) {
    const m = randomBytes(n);
    assert.equal(hex(sha256(m)), "0x" + createHash("sha256").update(m).digest("hex"), "length " + n);
  }
  for (const n of [1000, 4096, 65535, 1 << 20]) {
    const m = randomBytes(n);
    assert.equal(hex(sha256(m)), "0x" + createHash("sha256").update(m).digest("hex"), "length " + n);
  }
});

test("sha256Block: a pre-padded 55-byte message hashes as sha256 does, in place too", () => {
  for (let k = 0; k < 200; k++) {
    const m = randomBytes(55);
    const b = new Uint8Array(64);
    b.set(m);
    b[55] = 0x80; b[62] = 0x01; b[63] = 0xb8;
    const out = new Uint8Array(32);
    sha256Block(b, out, 0);
    assert.equal(hex(out), hex(sha256(m)));
    sha256Block(b, b, 23); // output over part of the input, as the chain loop does
    assert.equal(hex(b.subarray(23, 55)), hex(out));
  }
});

test("hmacSha256: equals node:crypto for key lengths 0..100", () => {
  for (let k = 0; k <= 100; k++) {
    const key = randomBytes(k), m = randomBytes((k * 7) % 150);
    assert.equal(hex(hmacSha256(key, m)), "0x" + createHmac("sha256", key).update(m).digest("hex"), "key length " + k);
    assert.throws(() => hmacSha256("key", m), TypeError);
  }
});

test("sha256 refuses anything but a Uint8Array; unhex refuses bad hex", () => {
  assert.throws(() => sha256("abc"), TypeError);
  for (const bad of ["", "0x0", "00", "0xzz", null, 5]) assert.throws(() => unhex(bad), TypeError);
  assert.equal(hex(unhex("0x00ff10")), "0x00ff10");
});

// ------------------------------------------------------------------ RFC 8554

function rfcVectors() {
  const src = readFileSync(join(ROOT, "../lms-verifier/test/utils/Rfc8554Vectors.sol"), "utf8");
  const out = {};
  for (const m of src.matchAll(/bytes internal constant (CASE\d_\w+) =\s*hex"([0-9a-f]*)";/g)) out[m[1]] = unhex("0x" + m[2]);
  assert.equal(Object.keys(out).length, 10, "ten constants in Rfc8554Vectors.sol");
  return out;
}

test("RFC 8554 Tables 1 and 2: parameter tables and signature lengths", () => {
  assert.deepEqual(lms.OTS, { 1: { w: 1, p: 265, ls: 7 }, 2: { w: 2, p: 133, ls: 6 }, 3: { w: 4, p: 67, ls: 4 }, 4: { w: 8, p: 34, ls: 0 } });
  assert.deepEqual(lms.LMS_H, { 5: 5, 6: 10, 7: 15, 8: 20, 9: 25 });
  assert.equal(lms.sigLength(6, 3), 2508);
  assert.equal(lms.sigLength(5, 4), 44 + 32 * (34 + 5));
});

test("RFC 8554 Appendix F: both test cases, both levels, verify; a changed message does not", () => {
  const v = rfcVectors();
  for (const n of [1, 2]) {
    const pub0 = v[`CASE${n}_PUB0`], pub1 = v[`CASE${n}_PUB1`], sig0 = v[`CASE${n}_SIG0`], sig1 = v[`CASE${n}_SIG1`];
    const msg = v[`CASE${n}_MESSAGE`];
    assert.equal(lms.lmsVerify(pub0, pub1, sig0), true, `case ${n} top level`);
    assert.equal(lms.lmsVerify(pub1, msg, sig1), true, `case ${n} second level`);
    const other = msg.slice();
    other[0] ^= 1;
    assert.equal(lms.lmsVerify(pub1, other, sig1), false, `case ${n} changed message`);
    assert.equal(lms.lmsVerify(pub0, msg, sig1), false, `case ${n} wrong key`);
  }
});

// RFC 8554 Appendix F, "Test Case 2 Private Key" (the procedure of Appendix A is used).
const RFC2 = {
  top: { seed: "0x558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439", I: "0xd08fabd4a2091ff0a8cb4ed834e74534" },
  second: { seed: "0xa1c4696e2608035a886100d05cd99945eb3370731884a8235e2fb3d4d71f2547", I: "0x215f83b7ccb9acbcd08db97b0d04dc2b" },
};

test("RFC 8554 Test Case 2: key generation from the RFC's SEED and I gives the RFC's public keys", async () => {
  const v = rfcVectors();
  for (const [k, pub] of [[RFC2.top, v.CASE2_PUB0], [RFC2.second, v.CASE2_PUB1]]) {
    const p = lms.parsePublicKey(pub);
    assert.equal(hex(p.I), k.I);
    const T = await lms.lmsTree(unhex(k.seed), unhex(k.I), p.lmsType, p.otsType);
    assert.equal(hex(lms.lmsPublicKey(p.lmsType, p.otsType, unhex(k.I), T.slice(32, 64))), hex(pub));
    k.T = T;
  }
});

test("RFC 8554 Test Case 2: signing with the RFC's key, leaf and C gives the RFC's signatures byte for byte", () => {
  const v = rfcVectors();
  for (const [k, pub, message, sig] of [[RFC2.top, v.CASE2_PUB0, v.CASE2_PUB1, v.CASE2_SIG0], [RFC2.second, v.CASE2_PUB1, v.CASE2_MESSAGE, v.CASE2_SIG1]]) {
    const p = lms.parsePublicKey(pub);
    const mine = lms.lmsSign(unhex(k.seed), unhex(k.I), readU32(sig, 0), p.lmsType, p.otsType, sig.slice(8, 40), message, k.T);
    assert.equal(hex(mine), hex(sig));
  }
});

// ------------------------------------------------------------------ the project's fixtures

test("lms-edges.json: leaf 0 and leaf 2^h - 1 of all 20 parameter sets verify; each rejects the other's message", () => {
  const edges = json("../lms-verifier/test/fixtures/lms-edges.json");
  assert.equal(Object.keys(edges).length, 20);
  for (const [name, e] of Object.entries(edges)) {
    const pk = unhex(e.pk), m0 = unhex(e.m0), m1 = unhex(e.m1), s0 = unhex(e.s0), s1 = unhex(e.s1);
    const { lmsType } = lms.parsePublicKey(pk);
    assert.equal(readU32(s0, 0), 0, name);
    assert.equal(readU32(s1, 0), 2 ** lms.LMS_H[lmsType] - 1, name);
    assert.equal(lms.lmsVerify(pk, m0, s0), true, name + " leaf 0");
    assert.equal(lms.lmsVerify(pk, m1, s1), true, name + " last leaf");
    assert.equal(lms.lmsVerify(pk, m1, s0), false, name + " crossed");
    assert.equal(lms.lmsVerify(pk, m0, concat(s0, new Uint8Array(1))), false, name + " one byte longer");
  }
});

test("gate-keys.json: the JavaScript tree equals the Python signer's tree, node for node, for all 20 test keys", async () => {
  const fx = json("test/fixtures/gate-keys.json");
  assert.equal(fx.keys.length, 20);
  for (const k of fx.keys) {
    const T = await lms.lmsTree(unhex(k.seed), unhex(k.I), fx.lmsType, fx.otsType);
    assert.equal(T.length, 32 * k.tree.length);
    for (let r = 1; r < k.tree.length; r++) {
      if (hex(T.subarray(32 * r, 32 * r + 32)) !== k.tree[r]) assert.fail(`key ${k.index} node ${r} differs`);
    }
    assert.equal(hex(lms.lmsPublicKey(fx.lmsType, fx.otsType, unhex(k.I), T.slice(32, 64))), k.publicKey);
  }
});

// ------------------------------------------------------------------ tampering

test("verifier: every single flipped byte of a signature is rejected, and so is every wrong length, leaf, key and message", async () => {
  const k = json("test/fixtures/gate-keys.json").keys[3];
  const seed = unhex(k.seed), I = unhex(k.I), pk = unhex(k.publicKey);
  const T = await lms.lmsTree(seed, I, 6, 3);
  const message = randomBytes(77), q = 517;
  const sig = lms.lmsSign(seed, I, q, 6, 3, randomBytes(32), message, T);
  assert.equal(lms.lmsVerify(pk, message, sig), true);
  let rejected = 0;
  for (let i = 0; i < sig.length; i++) { // a flipped byte anywhere: q, typecodes, C, every y, every path node
    const s = sig.slice();
    s[i] ^= 1 << (i % 8);
    assert.equal(lms.lmsVerify(pk, message, s), false, "flipped byte " + i);
    rejected++;
  }
  assert.equal(rejected, 2508);
  for (const n of [0, 1, 4, 43, 44, 2507, 2476]) assert.equal(lms.lmsVerify(pk, message, sig.slice(0, n)), false, "length " + n);
  assert.equal(lms.lmsVerify(pk, message, concat(sig, new Uint8Array([0]))), false, "one extra zero byte");
  assert.equal(lms.lmsVerify(pk, message, concat(sig, randomBytes(32))), false, "32 extra bytes");
  for (const other of [0, 1, q - 1, q + 1, 1023, 1024, 0xffffffff]) { // the same signature claiming another leaf
    const s = sig.slice();
    s.set(u32(other), 0);
    assert.equal(lms.lmsVerify(pk, message, s), false, "leaf " + other);
  }
  const m2 = message.slice();
  m2[76] ^= 0x80;
  assert.equal(lms.lmsVerify(pk, m2, sig), false, "changed message");
  assert.equal(lms.lmsVerify(pk, message.slice(0, 76), sig), false, "shortened message");
  assert.equal(lms.lmsVerify(pk, concat(message, new Uint8Array(1)), sig), false, "lengthened message");
  for (let i = 0; i < 56; i++) { // every byte of the public key
    const p = pk.slice();
    p[i] ^= 1;
    assert.equal(lms.lmsVerify(p, message, sig), false, "public key byte " + i);
  }
  assert.equal(lms.lmsVerify(pk.slice(0, 55), message, sig), false);
  assert.equal(lms.lmsVerify(concat(pk, new Uint8Array(1)), message, sig), false);
  assert.equal(lms.lmsVerify("nonsense", message, sig), false);
  assert.equal(lms.lmsCandidateRoot(I, 6, 3, message, sig.slice(1)), null);
});

test("signer: refuses a leaf outside the tree, a wrong-sized tree, seed, I or C", async () => {
  const k = json("test/fixtures/gate-keys.json").keys[0];
  const seed = unhex(k.seed), I = unhex(k.I), C = new Uint8Array(32), m = new Uint8Array(3);
  const T = await lms.lmsTree(seed, I, 6, 3);
  for (const q of [-1, 1024, 1.5, NaN, "3", 2 ** 32]) assert.throws(() => lms.lmsSign(seed, I, q, 6, 3, C, m, T), RangeError, "q " + q);
  assert.throws(() => lms.lmsSign(seed, I, 0, 6, 3, C, m, T.slice(32)), RangeError);
  assert.throws(() => lms.lmsSign(seed.slice(1), I, 0, 6, 3, C, m, T), RangeError);
  assert.throws(() => lms.lmsSign(seed, I.slice(1), 0, 6, 3, C, m, T), RangeError);
  assert.throws(() => lms.lmsSign(seed, I, 0, 6, 3, C.slice(1), m, T), RangeError);
  assert.throws(() => lms.lmsSign(seed, I, 0, 6, 9, C, m, T), RangeError);
  await assert.rejects(() => lms.lmsTree(seed, I, 8, 3), RangeError); // h = 20: not built in a browser
});

test("coefs: the digits are those of RFC 8554's coef() and checksum, for every w", () => {
  const coefRfc = (S, i, w) => ((1 << w) - 1) & (S[Math.floor((i * w) / 8)] >> (8 - (w * (i % (8 / w)) + w)));
  for (const { w, p, ls } of Object.values(lms.OTS)) {
    for (const Q of [new Uint8Array(32), new Uint8Array(32).fill(255), randomBytes(32), randomBytes(32)]) {
      let sum = 0;
      for (let i = 0; i < 256 / w; i++) sum += (1 << w) - 1 - coefRfc(Q, i, w);
      const c = (sum << ls) & 0xffff;
      const S = concat(Q, new Uint8Array([c >> 8, c & 255]));
      const d = lms.coefs(Q, w, p, ls);
      assert.equal(d.length, p);
      for (let i = 0; i < p; i++) assert.equal(d[i], coefRfc(S, i, w), `w ${w} digit ${i}`);
    }
  }
});

// ------------------------------------------------------------------ ABI encoder and readers

test("abi: known encodings", () => {
  assert.equal(hex(abiEncode(["uint256", "address", "bool"], [5n, "0x" + "ab".repeat(20), true])),
    "0x" + "5".padStart(64, "0") + "ab".repeat(20).padStart(64, "0") + "1".padStart(64, "0"));
  // abi.encode(bytes("hi"), uint8[] [1,2]) worked out separately
  assert.equal(hex(abiEncode(["bytes", "uint8[]"], [new Uint8Array([0x68, 0x69]), [1, 2]])),
    "0x" + ["40", "80", "2"].map((x) => x.padStart(64, "0")).join("") + "6869".padEnd(64, "0") +
    ["2", "1", "2"].map((x) => x.padStart(64, "0")).join(""));
  assert.equal(hex(abiEncode(["bytes32"], [pad32("pq-gate/action/v1")])), hex(pad32("pq-gate/action/v1")));
  for (const [t, v] of [["uint8", 256], ["uint8", -1], ["uint64", 2n ** 64n], ["address", "0x12"], ["bytes32", new Uint8Array(31)],
    ["bool", 1], ["bytes", "0x"], ["uint256", 1.5], ["uint7", 1], ["string", "x"]]) {
    assert.throws(() => abiEncode([t], [v]), TypeError, `${t} ${v}`);
  }
});

test("abi readers: words, bytes, arrays, addresses; short or dirty data throws", () => {
  const data = abiEncode(["uint256", "bytes", "uint32[]", "address"], [7n, new Uint8Array([1, 2, 3]), [9, 8], "0x" + "11".repeat(20)]);
  assert.equal(readWord(data, 0), 7n);
  assert.equal(hex(readBytes(data, 32)), "0x010203");
  assert.deepEqual(readWords(data, 64), [9n, 8n]);
  assert.equal(readAddress(data, 96), "0x" + "11".repeat(20));
  assert.throws(() => readWord(data, data.length - 31), TypeError);
  assert.throws(() => readBytes(data.slice(0, 140), 32), TypeError);
  assert.throws(() => readAddress(new Uint8Array(32).fill(1), 0), TypeError);
  assert.throws(() => readBytes(new Uint8Array(64).fill(255), 0), TypeError);
});

// ------------------------------------------------------------------ settings file

test("config: every chain but the listed test networks, bad addresses, script URLs and a public devRpc are refused", () => {
  const good = { version: "pqs-liveproof/config/1", network: "Sepolia", chainId: 11155111, explorer: "https://explorer.example/",
    factory: "0x" + "aB".repeat(20), wallet: null, verifier: null };
  const c = checkConfig(good);
  assert.equal(c.ready, true);
  assert.equal(c.explorer, "https://explorer.example");
  assert.equal(c.factory, "0x" + "ab".repeat(20));
  assert.equal(checkConfig({ ...good, factory: null }).ready, false);
  for (const bad of [{ chainId: 1 }, { chainId: 10 }, { chainId: 8453 }, { chainId: "11155111" }, { explorer: "https://:p@example.org" }, { factory: "0x12" }, { wallet: 5 }, { explorer: "javascript:alert(1)" },
    { explorer: "http://example.org" }, { explorer: "https://u:p@example.org" }, { version: "x" }, { network: "" },
    { devRpc: "https://rpc.example.org" }, { devRpc: "http://127.0.0.1:8545" }, { devRpc: "http://10.0.0.1:8545", chainId: 31337 }]) {
    assert.throws(() => checkConfig({ ...good, ...bad }), /config:/, JSON.stringify(bad));
  }
  assert.equal(checkConfig({ ...good, chainId: 31337, explorer: null, devRpc: "http://127.0.0.1:8545" }).devRpc, "http://127.0.0.1:8545/");
  assert.equal(checkConfig(json("liveproof/web/config.json")).chainId, 11155111);
});

test("bytes: equal, pad32", () => {
  assert.equal(equal(new Uint8Array([1, 2]), new Uint8Array([1, 2])), true);
  assert.equal(equal(new Uint8Array([1, 2]), new Uint8Array([1, 3])), false);
  assert.equal(equal(new Uint8Array([1, 2]), new Uint8Array([1])), false);
  assert.throws(() => pad32("x".repeat(33)), RangeError);
});

test("page helpers: test ETH amounts to wei and back", async () => {
  const { parseEth, formatEth } = await import("../web/mount.js"); // no document here, so nothing mounts
  assert.equal(parseEth("0.001"), 10n ** 15n);
  assert.equal(parseEth(" 1 "), 10n ** 18n);
  assert.equal(parseEth("0.000000000000000001"), 1n);
  assert.equal(parseEth("0"), 0n);
  for (const bad of ["", "-1", "1e3", "0x10", "1.", ".5", "1.0000000000000000001", "1,5", "abc", "1 2"]) assert.throws(() => parseEth(bad));
  for (const wei of [0n, 1n, 10n ** 15n, 10n ** 18n, 123456789n * 10n ** 12n, 2n * 10n ** 18n + 5n]) assert.equal(parseEth(formatEth(wei)), wei);
  assert.equal(formatEth(10n ** 14n), "0.0001");
  assert.equal(formatEth(0n), "0");
});
