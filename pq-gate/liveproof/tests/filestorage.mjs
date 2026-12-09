// A localStorage stand-in kept in one file, so that separate node processes can play "page reloads".
// Test helper only. Unaudited research code, test networks only.
import { readFileSync, writeFileSync, renameSync, existsSync } from "node:fs";

export class FileStorage {
  constructor(path) {
    this.path = path;
  }
  _all() {
    return existsSync(this.path) ? JSON.parse(readFileSync(this.path, "utf8")) : {};
  }
  getItem(key) {
    const all = this._all();
    return Object.prototype.hasOwnProperty.call(all, key) ? all[key] : null;
  }
  setItem(key, value) {
    const all = this._all();
    all[key] = String(value);
    writeFileSync(this.path + ".tmp", JSON.stringify(all));
    renameSync(this.path + ".tmp", this.path);
  }
  removeItem(key) {
    const all = this._all();
    delete all[key];
    writeFileSync(this.path, JSON.stringify(all));
  }
}

/** The same, in memory: one "browser profile" that several signer objects ("tabs") can share. */
export class MemoryStorage {
  constructor() {
    this.map = new Map();
    this.writes = [];
  }
  getItem(key) {
    return this.map.has(key) ? this.map.get(key) : null;
  }
  setItem(key, value) {
    this.map.set(key, String(value));
    this.writes.push(String(value));
  }
  removeItem(key) {
    this.map.delete(key);
  }
}
