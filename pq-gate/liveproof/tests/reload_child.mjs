// Test helper only. Unaudited research code, test networks only.
// One "page load" in its own process: open (or create) the key in a file-backed storage and sign.
//   node reload_child.mjs <storage file> create
//   node reload_child.mjs <storage file> sign <count>
//   node reload_child.mjs <storage file> crash     the process dies right after the counter is written,
//                                                  before any signature exists (a closed tab, a crash)
// Prints one JSON line: the leaves it signed with. Test helper only.
import { FileStorage } from "./filestorage.mjs";
import { DemoSigner } from "../web/signer.js";
import { lmsVerify } from "../web/lms.js";

const [file, mode, count] = process.argv.slice(2);
const storage = new FileStorage(file);
if (mode === "create") {
  const s = await DemoSigner.create(storage);
  console.log(JSON.stringify({ next: s.next() }));
} else if (mode === "sign") {
  const s = await DemoSigner.open(storage);
  const leaves = [];
  for (let i = 0; i < Number(count); i++) {
    const m = new TextEncoder().encode(`message ${process.pid} ${i}`);
    const { q, sig } = await s.sign(m);
    if (!lmsVerify(s.publicKey, m, sig)) throw new Error("own signature does not verify");
    leaves.push(q);
  }
  console.log(JSON.stringify({ leaves, next: s.next() }));
} else if (mode === "crash") {
  const s = await DemoSigner.open(storage);
  const before = s.next();
  const set = storage.setItem.bind(storage);
  storage.setItem = (k, v) => {
    set(k, v);
    if (JSON.parse(v).next > before) process.exit(9); // the counter is on disk; the signature never gets made
  };
  await s.sign(new Uint8Array([1, 2, 3]));
  console.log("UNREACHABLE: a signature was returned");
}
