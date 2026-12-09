// A demo LMS key kept in the browser's storage, with its one-time-leaf counter.
// DEMO KEY FOR A TEST NETWORK. The secret sits in localStorage in plain text: anything that can run
// script on this page's origin can read it. Unaudited research code. Produced with AI models; no
// person has checked it.
//
// The one-time-leaf rule, in one place:
//   - the counter `next` lives in ONE storage record, next to the secret;
//   - `sign` reads that record, checks it, writes `next + 1`, reads it back, and only then signs,
//     all in one synchronous step;
//   - a record that cannot be read, parsed or checked, a counter that went backwards since this
//     page last saw it, or a used-up key means NO signature;
//   - nothing in this file ever writes a smaller `next`;
//   - one tab at a time: the page that opens the key holds a Web Lock on it for as long as it
//     lives, because browsers do not promise that two tabs see each other's localStorage writes
//     at once. Without Web Locks (they need https or localhost) no key is opened.
// A page that dies after the write loses a leaf. What this cannot see: storage that comes back
// older than it was (a browser or system crash before the write reached the disk, a profile
// restored from a backup, the record copied to another browser). liveproof.js compares the
// counter with the gate's own before it signs an action, which catches that for every leaf that
// reached a block, and for no other. One more reason this is a demo key.
//
// Same derivation as the project's Python signer (pqgate/keydir.py), so the same secret
// gives the same key and byte-identical signatures:
//   SEED = SHA-256(pad32("pq-gate-signer/v1/lms-seed") || secret)
//   I    = SHA-256(pad32("pq-gate-signer/v1/lms-id")   || secret)[0:16]
//   C    = HMAC-SHA-256(SEED, pad32("pq-gate-signer/v1/lms-C") || I || u32(q) || message)

import { sha256, hmacSha256 } from "./sha256.js";
import { concat, equal, hex, unhex, pad32, u32 } from "./bytes.js";
import { LMS_H, lmsTree, lmsPublicKey, lmsSign, lmsCandidateRoot } from "./lms.js";

/** The only parameter set this demo makes: LMS_SHA256_M32_H10 with LMOTS_SHA256_N32_W4 (1024 leaves). */
export const LMS_TYPE = 6, OTS_TYPE = 3;
const RECORD_VERSION = "pqs-liveproof/key/1";
export const DEFAULT_NAME = "pqs-liveproof/key";

const TAG_SEED = pad32("pq-gate-signer/v1/lms-seed");
const TAG_ID = pad32("pq-gate-signer/v1/lms-id");
const TAG_C = pad32("pq-gate-signer/v1/lms-C");

/** Refusal to sign or to load: the stored state is missing, damaged, went backwards, or the key is used up. */
export class StateError extends Error {
  constructor(message) {
    super(message);
    this.name = "StateError";
  }
}

export function deriveKey(secret) {
  if (!(secret instanceof Uint8Array) || secret.length !== 32) throw new RangeError("the secret must be 32 bytes");
  return { seed: sha256(concat(TAG_SEED, secret)), I: sha256(concat(TAG_ID, secret)).slice(0, 16) };
}

export function randomizer(seed, I, q, message) {
  return hmacSha256(seed, concat(TAG_C, I, u32(q), message));
}

function parseRecord(raw) {
  if (typeof raw !== "string") throw new StateError("no key record in this browser's storage");
  let r;
  try {
    r = JSON.parse(raw);
  } catch {
    throw new StateError("the key record in storage is damaged (not JSON)");
  }
  const ok = r !== null && typeof r === "object" && !Array.isArray(r) && r.version === RECORD_VERSION &&
    r.lmsType === LMS_TYPE && r.otsType === OTS_TYPE &&
    typeof r.secret === "string" && /^0x[0-9a-f]{64}$/.test(r.secret) &&
    typeof r.publicKey === "string" && /^0x[0-9a-f]{112}$/.test(r.publicKey) &&
    Number.isSafeInteger(r.next) && r.next >= 0 && r.next <= 2 ** LMS_H[LMS_TYPE] &&
    r.meta !== null && typeof r.meta === "object" && !Array.isArray(r.meta);
  if (!ok) throw new StateError("the key record in storage is damaged (a field is missing or out of range)");
  return r;
}

function readRaw(storage, name) {
  try {
    return storage.getItem(name);
  } catch (e) {
    throw new StateError("this browser's storage cannot be read (" + (e && e.name) + ")");
  }
}

// One tab per key. The lock is asked for once per page and never given back: it ends with the page.
const held = new Set();
async function hold(locks, name) {
  if (locks === null || held.has(name)) return; // null: the caller vouches that nothing else uses this storage (tests)
  if (!locks) throw new StateError("this browser offers no Web Locks here (they need https), so two tabs could use one leaf twice; no key is opened");
  const got = await new Promise((resolve) => {
    locks.request("pqs-liveproof:" + name, { ifAvailable: true }, (lock) => {
      resolve(lock !== null);
      return lock && new Promise(() => {});
    }).catch(() => resolve(false));
  });
  if (!got) throw new StateError("this key is open in another tab; close that tab, then reload this one");
  held.add(name);
}

export class DemoSigner {
  /** Use `DemoSigner.create` or `DemoSigner.open`. */
  constructor(storage, name, secret, tree, record) {
    const { seed, I } = deriveKey(secret);
    this._storage = storage;
    this._name = name;
    this._seed = seed;
    this._I = I;
    this._tree = tree;
    this._root = tree.slice(32, 64);
    this._high = record.next; // the highest `next` this page has seen: storage may never show less
    this.publicKey = lmsPublicKey(LMS_TYPE, OTS_TYPE, I, this._root);
    this.leaves = 2 ** LMS_H[LMS_TYPE];
  }

  static _options(o = {}) {
    const locks = "locks" in o ? o.locks : globalThis.navigator && globalThis.navigator.locks;
    return { name: o.name || DEFAULT_NAME, locks, onProgress: o.onProgress };
  }

  /** True if a key record (readable or not) is already in storage under this name. */
  static exists(storage, options) {
    return readRaw(storage, DemoSigner._options(options).name) !== null;
  }

  /**
   * Make a new key and store it. Refuses to replace an existing record unless `options.replace` is
   * true (the old key, its leaves and any gate it controls are then gone for good).
   * `options.random(n)` gives n random bytes; default crypto.getRandomValues.
   */
  static async create(storage, options = {}) {
    const { name, locks, onProgress } = DemoSigner._options(options);
    await hold(locks, name);
    const secret = options.random ? options.random(32) : globalThis.crypto.getRandomValues(new Uint8Array(32));
    if (!(secret instanceof Uint8Array) || secret.length !== 32) throw new RangeError("32 random bytes needed");
    const { seed, I } = deriveKey(secret);
    const tree = await lmsTree(seed, I, LMS_TYPE, OTS_TYPE, onProgress);
    const record = {
      version: RECORD_VERSION, lmsType: LMS_TYPE, otsType: OTS_TYPE, secret: hex(secret),
      publicKey: hex(lmsPublicKey(LMS_TYPE, OTS_TYPE, I, tree.slice(32, 64))), next: 0, meta: {},
    };
    const raw = JSON.stringify(record);
    // Checked here, after the tree is built, so that nothing can store a key between the check and the write.
    if (!options.replace && readRaw(storage, name) !== null) {
      throw new StateError("a key already exists in this browser; it is replaced only on request");
    }
    try {
      storage.setItem(name, raw);
    } catch (e) {
      throw new StateError("this browser's storage cannot be written (" + (e && e.name) + "); no key was made");
    }
    if (readRaw(storage, name) !== raw) throw new StateError("storage did not keep the new key record; no key was made");
    return new DemoSigner(storage, name, secret, tree, record);
  }

  /** Load the stored key and rebuild its tree from the secret. Throws StateError if anything is off. */
  static async open(storage, options = {}) {
    const { name, locks, onProgress } = DemoSigner._options(options);
    await hold(locks, name);
    const record = parseRecord(readRaw(storage, name));
    const secret = unhex(record.secret);
    const { seed, I } = deriveKey(secret);
    const tree = await lmsTree(seed, I, LMS_TYPE, OTS_TYPE, onProgress);
    if (hex(lmsPublicKey(LMS_TYPE, OTS_TYPE, I, tree.slice(32, 64))) !== record.publicKey) {
      throw new StateError("the stored secret does not give the stored public key");
    }
    return new DemoSigner(storage, name, secret, tree, record);
  }

  // Read and check the record. Remembers the highest counter seen, so a later smaller one is refused.
  _read() {
    const record = parseRecord(readRaw(this._storage, this._name));
    if (record.publicKey !== hex(this.publicKey)) {
      throw new StateError("storage now holds another key; reload the page");
    }
    if (record.next < this._high) {
      throw new StateError(`the leaf counter in storage went backwards (${record.next}, this page saw ${this._high})`);
    }
    this._high = record.next;
    return record;
  }

  // Read, check, change, write, read back, with no await in between. The only writer after `create`.
  _commit(change) {
    const record = this._read();
    const before = record.next;
    const result = change(record);
    if (!Number.isSafeInteger(record.next) || record.next < before) throw new Error("internal error: the counter may only grow");
    const raw = JSON.stringify(record);
    try {
      this._storage.setItem(this._name, raw);
    } catch (e) {
      throw new StateError("this browser's storage cannot be written (" + (e && e.name) + ")");
    }
    if (readRaw(this._storage, this._name) !== raw) throw new StateError("storage did not keep what was written");
    this._high = record.next;
    return result;
  }

  /** The next unused leaf as storage has it now. Throws StateError if the record is unreadable. */
  next() {
    return this._read().next;
  }

  /** The record's free-form notes (the gate's address, the last transaction), freshly read. */
  meta() {
    return this._read().meta;
  }

  /** Merge `patch` into the notes. Never touches the counter. */
  async setMeta(patch) {
    this._commit((r) => { Object.assign(r.meta, patch); });
  }

  /**
   * Sign `message` with the next unused leaf. The counter is moved and written back BEFORE the
   * signature is computed. `limit`: leaves at or above it are not used (the gate keeps the last 32
   * of each key for key management, so its callers pass leaves - 32).
   * Returns { q, sig }. Throws StateError and signs nothing if the state is unreadable or used up.
   * Async only so that a refusal is a rejected promise like every other step of the page.
   */
  async sign(message, limit = this.leaves) {
    if (!(message instanceof Uint8Array)) throw new TypeError("the message must be a Uint8Array");
    if (!Number.isInteger(limit) || limit < 0 || limit > this.leaves) throw new RangeError("bad leaf limit");
    let q;
    try {
      q = this._commit((r) => {
        if (r.next >= limit) throw new StateError(`this demo key is used up (leaf ${r.next} of ${limit} usable); make a new key`);
        return r.next++;
      });
    } catch (e) {
      if (e instanceof StateError) e.message += "; nothing signed";
      throw e;
    }
    // From here on leaf q is spent, whatever happens below.
    const C = randomizer(this._seed, this._I, q, message);
    const sig = lmsSign(this._seed, this._I, q, LMS_TYPE, OTS_TYPE, C, message, this._tree);
    const check = lmsCandidateRoot(this._I, LMS_TYPE, OTS_TYPE, message, sig);
    if (!check || check.q !== q || !equal(check.root, this._root)) {
      throw new Error(`internal error: own signature at leaf ${q} does not verify; the leaf stays spent`);
    }
    return { q, sig };
  }
}
