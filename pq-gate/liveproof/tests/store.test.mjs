// Tests of the one-time-leaf counter (web/signer.js). Run: node --test liveproof/tests/store.test.mjs
// Unaudited research code, test networks only.

import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, copyFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { DemoSigner, StateError, DEFAULT_NAME, deriveKey, randomizer } from "../web/signer.js";
import { lmsVerify, lmsSign, lmsTree } from "../web/lms.js";
import { hex, unhex, readU32 } from "../web/bytes.js";
import { FileStorage, MemoryStorage } from "./filestorage.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const CHILD = join(HERE, "reload_child.mjs");
const msg = (i) => new TextEncoder().encode("message " + i);
const record = (storage) => JSON.parse(storage.getItem(DEFAULT_NAME));
const edit = (storage, change) => {
  const r = record(storage);
  change(r);
  storage.map.set(DEFAULT_NAME, JSON.stringify(r)); // behind the signer's back, as a damaged or restored profile would be
};
const refused = (p) => assert.rejects(p, StateError);

test("sign: leaves 0, 1, 2 … in order, each signature verifies, and the counter is stored before the signature exists", async () => {
  const storage = new MemoryStorage();
  const s = await DemoSigner.create(storage, { locks: null });
  assert.equal(s.next(), 0);
  for (let i = 0; i < 40; i++) {
    const writesBefore = storage.writes.length;
    const { q, sig } = await s.sign(msg(i));
    assert.equal(q, i);
    assert.equal(readU32(sig, 0), i);
    assert.equal(lmsVerify(s.publicKey, msg(i), sig), true);
    assert.equal(record(storage).next, i + 1);
    assert.equal(JSON.parse(storage.writes[writesBefore]).next, i + 1, "the first write of sign() is the moved counter");
  }
});

test("sign: the counter write happens before any signing work (a storage that fails the write gets no signature)", async () => {
  const storage = new MemoryStorage();
  const s = await DemoSigner.create(storage, { locks: null });
  await s.sign(msg(0));
  const set = storage.setItem.bind(storage);
  storage.setItem = () => { throw new DOMException("full", "QuotaExceededError"); };
  await refused(s.sign(msg(1)));
  storage.setItem = () => {}; // accepts the write and silently drops it: the read-back catches it
  await refused(s.sign(msg(1)));
  storage.setItem = set;
  assert.equal(record(storage).next, 1);
  assert.equal((await s.sign(msg(1))).q, 1);
});

test("sign: an unreadable, missing or damaged record means no signature", async () => {
  const fresh = async () => {
    const storage = new MemoryStorage();
    const s = await DemoSigner.create(storage, { locks: null });
    await s.sign(msg(0));
    return { storage, s };
  };
  const damage = [
    (st) => st.map.delete(DEFAULT_NAME),
    (st) => st.map.set(DEFAULT_NAME, "not json"),
    (st) => st.map.set(DEFAULT_NAME, "null"),
    (st) => st.map.set(DEFAULT_NAME, "[]"),
    (st) => edit(st, (r) => { delete r.next; }),
    (st) => edit(st, (r) => { r.next = "1"; }),
    (st) => edit(st, (r) => { r.next = -1; }),
    (st) => edit(st, (r) => { r.next = 1.5; }),
    (st) => edit(st, (r) => { r.next = 1025; }),
    (st) => edit(st, (r) => { r.next = null; }),
    (st) => edit(st, (r) => { r.version = "pqs-liveproof/key/0"; }),
    (st) => edit(st, (r) => { r.secret = r.secret.slice(0, 10); }),
    (st) => edit(st, (r) => { r.publicKey = "0x" + "00".repeat(56); }),
    (st) => edit(st, (r) => { r.lmsType = 5; }),
    (st) => edit(st, (r) => { r.meta = null; }),
  ];
  for (const [i, d] of damage.entries()) {
    const { storage, s } = await fresh();
    d(storage);
    const before = storage.getItem(DEFAULT_NAME);
    await refused(s.sign(msg(1)), "damage " + i);
    assert.equal(storage.getItem(DEFAULT_NAME), before, "a refusal writes nothing, damage " + i);
    await assert.rejects(DemoSigner.open(storage, { locks: null }), StateError, "open, damage " + i);
  }
  const { storage, s } = await fresh();
  storage.getItem = () => { throw new DOMException("denied", "SecurityError"); };
  await refused(s.sign(msg(1)));
  assert.throws(() => s.next(), StateError);
});

test("sign: a counter that went backwards in storage is refused (a restored snapshot)", async () => {
  const storage = new MemoryStorage();
  const s = await DemoSigner.create(storage, { locks: null });
  await s.sign(msg(0));
  const snapshot = storage.getItem(DEFAULT_NAME); // next = 1
  await s.sign(msg(1));
  await s.sign(msg(2));
  storage.map.set(DEFAULT_NAME, snapshot);
  await refused(s.sign(msg(3)));
  assert.throws(() => s.next(), StateError);
  await refused(s.setMeta({ x: 1 }));
  assert.equal(storage.getItem(DEFAULT_NAME), snapshot, "nothing was written over the snapshot");
});

test("sign: a used-up key refuses; the limit keeps the gate's reserved leaves untouched", async () => {
  const storage = new MemoryStorage();
  const s = await DemoSigner.create(storage, { locks: null });
  edit(storage, (r) => { r.next = 990; }); // as if 990 leaves were used
  const t = await DemoSigner.open(storage, { locks: null });
  assert.equal((await t.sign(msg(0), 992)).q, 990);
  assert.equal((await t.sign(msg(1), 992)).q, 991);
  await refused(t.sign(msg(2), 992));
  assert.equal(record(storage).next, 992, "a refusal does not move the counter");
  edit(storage, (r) => { r.next = 1022; });
  const u = await DemoSigner.open(storage, { locks: null });
  assert.equal((await u.sign(msg(3))).q, 1022);
  assert.equal((await u.sign(msg(4))).q, 1023);
  await refused(u.sign(msg(5)));
  await refused(u.sign(msg(5)));
  assert.equal(record(storage).next, 1024);
  await assert.rejects(u.sign(msg(6), 1025), RangeError);
  await assert.rejects(u.sign("text"), TypeError);
});

test("one tab per key: no key is opened without Web Locks, or while another tab holds its lock", async () => {
  const storage = new MemoryStorage(), name = "one-tab";
  const taken = { request: async (lockName, o, fn) => fn(null) }, free = { request: (lockName, o, fn) => fn({}) };
  await refused(DemoSigner.create(storage, { name, locks: undefined }));
  await refused(DemoSigner.create(storage, { name, locks: taken }));
  assert.equal(DemoSigner.exists(storage, { name }), false);
  const a = await DemoSigner.create(storage, { name, locks: free });
  assert.equal((await a.sign(msg(0))).q, 0);
  assert.equal((await DemoSigner.open(storage, { name, locks: taken })).next(), 1); // this page holds the lock already
  await refused(DemoSigner.open(storage, { name: "other", locks: taken }));
});

// `locks: null` in these tests says what the page's lock guarantees in a browser: every signer sees every write.
test("two signers on one storage never sign with the same leaf, and one that fell behind catches up", async () => {
  const storage = new MemoryStorage();
  const a = await DemoSigner.create(storage, { locks: null });
  const b = await DemoSigner.open(storage, { locks: null });
  const seen = [];
  for (let i = 0; i < 30; i++) {
    const who = [a, b][(i * 7 + (i >> 2)) % 2];
    seen.push((await who.sign(msg(i))).q);
  }
  assert.deepEqual(seen, [...Array(30).keys()]);
  const all = await Promise.all([...Array(20).keys()].map((i) => (i % 2 ? a : b).sign(msg(100 + i)))); // started together
  assert.equal(new Set(all.map((x) => x.q)).size, 20);
  assert.deepEqual(all.map((x) => x.q).sort((x, y) => x - y), [...Array(20).keys()].map((i) => 30 + i));
});

test("a replaced key stops the signer of the old one; create refuses to replace a key unless asked", async () => {
  const storage = new MemoryStorage();
  const a = await DemoSigner.create(storage, { locks: null });
  await assert.rejects(DemoSigner.create(storage, { locks: null }), StateError);
  assert.equal(DemoSigner.exists(storage), true);
  const b = await DemoSigner.create(storage, { locks: null, replace: true });
  assert.notEqual(hex(a.publicKey), hex(b.publicKey));
  await refused(a.sign(msg(0)));
  assert.equal((await b.sign(msg(0))).q, 0);
});

test("setMeta never moves the counter, and notes survive signing", async () => {
  const storage = new MemoryStorage();
  const s = await DemoSigner.create(storage, { locks: null });
  await s.sign(msg(0));
  await s.setMeta({ gate: "0x" + "11".repeat(20), chainId: 5 });
  assert.equal(s.next(), 1);
  await s.sign(msg(1));
  assert.deepEqual(s.meta(), { gate: "0x" + "11".repeat(20), chainId: 5 });
  assert.equal(s.next(), 2);
});

test("the same secret gives the same key and the same signature bytes as the plain functions (deterministic C)", async () => {
  const secret = randomBytes(32);
  const storage = new MemoryStorage();
  const s = await DemoSigner.create(storage, { locks: null, random: () => new Uint8Array(secret) });
  const { seed, I } = deriveKey(new Uint8Array(secret));
  const T = await lmsTree(seed, I, 6, 3);
  const { q, sig } = await s.sign(msg(9));
  assert.equal(hex(sig), hex(lmsSign(seed, I, q, 6, 3, randomizer(seed, I, q, msg(9)), msg(9), T)));
  assert.equal(record(storage).secret, hex(new Uint8Array(secret)));
});

test("randomised history: whatever mix of signing, reloading, failed writes and restored snapshots, no leaf is ever returned twice or out of order", async () => {
  const storage = new MemoryStorage();
  let s = await DemoSigner.create(storage, { locks: null });
  let last = -1, snapshot = null, signed = 0;
  const rnd = (n) => randomBytes(1)[0] % n;
  for (let step = 0; step < 300; step++) {
    const op = rnd(10);
    try {
      if (op < 5) {
        const { q } = await s.sign(msg(step));
        assert.ok(q > last, `leaf ${q} after ${last}`);
        last = q;
        signed++;
      } else if (op === 5) {
        s = await DemoSigner.open(storage, { locks: null }); // a page reload
      } else if (op === 6) {
        snapshot = storage.getItem(DEFAULT_NAME);
      } else if (op === 7 && snapshot && JSON.parse(snapshot).next <= last) {
        storage.map.set(DEFAULT_NAME, snapshot); // a roll-back to before the last leaf: this page must refuse from now on
        await refused(s.sign(msg(step)));
        storage.map.set(DEFAULT_NAME, JSON.stringify({ ...JSON.parse(snapshot), next: last + 1 })); // put right again
      } else if (op === 8) {
        const set = storage.setItem;
        storage.setItem = () => { throw new Error("write failed"); };
        await refused(s.sign(msg(step)));
        storage.setItem = set;
      } else {
        await s.setMeta({ step });
      }
    } catch (e) {
      if (!(e instanceof StateError)) throw e;
    }
    assert.ok(record(storage).next >= last + 1, "the stored counter is always past the last leaf used");
  }
  assert.ok(signed > 50);
});

// ------------------------------------------------------------------ real reloads: separate processes, storage in a file

test("page reloads (separate processes, storage in a file): the counter only grows and no leaf repeats", () => {
  const file = join(mkdtempSync(join(tmpdir(), "pqs-liveproof-")), "storage.json");
  const run = (...args) => JSON.parse(execFileSync(process.execPath, [CHILD, file, ...args], { encoding: "utf8" }));
  assert.equal(run("create").next, 0);
  const leaves = [];
  let stored = 0;
  for (let load = 0; load < 6; load++) {
    const out = run("sign", String(1 + (load % 3)));
    leaves.push(...out.leaves);
    const now = JSON.parse(new FileStorage(file).getItem(DEFAULT_NAME)).next;
    assert.ok(now > stored, "the stored counter grew across the reload");
    assert.equal(now, out.next);
    stored = now;
  }
  assert.deepEqual(leaves, [...Array(leaves.length).keys()], "leaves 0, 1, 2 … across six page loads");

  // A page that dies right after the counter was written: the leaf is lost, never handed out again.
  const crash = spawnSync(process.execPath, [CHILD, file, "crash"], { encoding: "utf8" });
  assert.equal(crash.status, 9);
  assert.equal(crash.stdout, "", "the crashed page returned no signature");
  assert.equal(JSON.parse(new FileStorage(file).getItem(DEFAULT_NAME)).next, stored + 1);
  const after = run("sign", "2");
  assert.deepEqual(after.leaves, [stored + 1, stored + 2], "the next page load skips the lost leaf");

  // A storage file put back from an earlier copy: a fresh page cannot see that locally (it would sign
  // with a used leaf), which is why liveproof.js also asks the gate for its counter. Documented limit.
  copyFileSync(file, file + ".old");
  run("sign", "1");
  writeFileSync(file, readFileSync(file + ".old"));
  assert.deepEqual(run("sign", "1").leaves, [stored + 3], "LIMIT: a restored profile repeats a leaf unless the chain check stops it");
});
