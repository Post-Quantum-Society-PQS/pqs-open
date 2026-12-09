// The page part of the live proof. The site loads this file as a module; it fills every element
// that carries `data-liveproof-mount`. Another page can call `mount(element, options)` itself.
// UNAUDITED. TEST NETWORKS ONLY. Demo key for a test network. Produced with AI models; no person
// has checked it. No third-party code: everything it runs is in this folder.

import { checkConfig, LiveProof } from "./liveproof.js";
import { DemoSigner, StateError } from "./signer.js";
import { devProvider } from "./devprovider.js";
import { lmsVerify } from "./lms.js";
import { hex } from "./bytes.js";
import { RESERVED_LEAVES } from "./gate.js";

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const HASH = /^0x[0-9a-f]{64}$/;
/** The public source of the LMS check that the gate and the verifier contract run. */
const VERIFIER_SOURCE = "https://github.com/Post-Quantum-Society-PQS/pqs-open/tree/main/lms-verifier";

/** "0.001" (test ETH) to wei. Plain decimals only. */
export function parseEth(text) {
  const m = /^(\d{1,9})(?:\.(\d{1,18}))?$/.exec(String(text).trim());
  if (!m) throw new Error("enter an amount of test ETH such as 0.001");
  return BigInt(m[1]) * 10n ** 18n + BigInt((m[2] || "").padEnd(18, "0"));
}

/** wei to a decimal string of ETH, without trailing zeros. */
export function formatEth(wei) {
  const s = BigInt(wei).toString().padStart(19, "0");
  const frac = s.slice(-18).replace(/0+$/, "");
  return s.slice(0, -18) + (frac ? "." + frac : "");
}

// A small element builder. Strings become text nodes: nothing from the chain or the wallet is ever parsed as HTML.
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, "");
    else if (v !== false && v !== null && v !== undefined) e.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) e.append(kid);
  return e;
}

function explain(e) {
  if (e && (e.code === 4001 || e.code === "ACTION_REJECTED")) return "You declined the request in the wallet. Nothing was sent.";
  if (e && e.code === 4902) return "The wallet does not know this test network yet. Add it in the wallet, then try again.";
  return (e && e.message) || String(e);
}

/**
 * Fill `root` with the live proof.
 * options.configUrl  where the settings file is (default: config.json next to this file)
 * options.config     the settings as an object instead (then nothing is fetched)
 * options.provider   an EIP-1193 provider to use instead of the browser's wallet
 * options.storage    where the demo key lives (default: window.localStorage)
 * options.name       the storage key (default: signer.js DEFAULT_NAME)
 */
export async function mount(root, options = {}) {
  const st = {
    config: null, signer: null, lp: null, account: null, gate: null, balance: null, setupTx: null, proof: null, demo: null,
    busy: false, progress: null, errors: {}, wallets: [], pick: 0,
    inputs: { message: "hello from a hash-based key", deposit: "0.001", to: "", amount: "0.0001" },
  };
  let storage = null, dropPending = false;
  const watched = new WeakSet();
  const keyOptions = { name: options.name };
  const status = el("p", { class: "lp-status", role: "status", "aria-live": "polite" });
  const body = el("div", {});
  root.replaceChildren(
    el("div", { class: "pqs-lp" },
      el("p", { class: "lp-warn" }, el("strong", {}, "Unaudited. Test network only. "),
        "The contracts and this page were produced with AI models and no person has checked them. The key made here is a " +
        "demo key for a test network. Use a throwaway wallet account; never one that holds real funds."),
      body, status));

  const say = (text) => { status.textContent = text; };
  const usable = () => st.signer.leaves - RESERVED_LEAVES;
  const outside = (href, text) => el("a", { href, rel: "noopener noreferrer", target: "_blank" }, text);
  // A transaction hash or an address, linked to the block explorer when the settings name one.
  const onExplorer = (kind, value) => st.config.explorer ? outside(`${st.config.explorer}/${kind}/${value}`, value) : el("code", {}, value);
  const tx = (hash) => onExplorer("tx", hash), addr = (a) => onExplorer("address", a);
  const input = (key, label, attrs = {}) => {
    const id = "lp-" + key;
    const i = el("input", { id, type: "text", autocomplete: "off", spellcheck: "false", disabled: st.busy, ...attrs,
      oninput: (ev) => { st.inputs[key] = ev.target.value; } });
    i.value = st.inputs[key];
    return el("label", { for: id, class: "lp-field" }, el("span", {}, label), i);
  };
  const button = (text, fn) => el("button", { type: "button", disabled: st.busy, onclick: fn }, text);
  const error = (key) => st.errors[key] && el("p", { class: "lp-error", role: "alert" }, st.errors[key]);
  const step = (n, title, done, ...kids) =>
    el("section", { class: "lp-step" + (done ? " lp-done" : "") }, el("h3", {}, el("span", { class: "lp-n" }, done ? "✓" : String(n)), " ", title), ...kids);

  // One operation at a time; its error lands under the step it belongs to.
  async function run(key, fn) {
    if (st.busy) return;
    st.busy = true;
    st.errors[key] = null;
    render();
    try {
      await fn();
    } catch (e) {
      st.errors[key] = explain(e);
    }
    st.busy = false;
    st.progress = null;
    if (dropPending) drop();
    say("");
    render();
  }

  // The wallet changed its account or network: connect again rather than guess. Never in the middle of a step.
  function drop() {
    dropPending = st.busy;
    if (st.busy) return;
    st.lp = null;
    st.account = null;
    render();
  }
  function hasStored() {
    try { return DemoSigner.exists(storage, keyOptions); } catch { return false; }
  }

  function provider() {
    if (options.provider) return options.provider;
    if (st.config.devRpc) return devProvider(st.config.devRpc);
    const w = st.wallets[st.pick];
    return (w && w.provider) || globalThis.ethereum || null;
  }

  // ------------------------------------------------------------------ the steps

  async function loadKey(replace) {
    const onProgress = (done, total) => { st.progress = done / total; const p = body.querySelector("progress"); if (p) p.value = st.progress; };
    st.progress = 0;
    render();
    say(replace === undefined ? "Rebuilding the key's tree from this browser's storage…" : "Making the key: 1,024 one-time keys and their hash tree…");
    st.signer = replace === undefined ? await DemoSigner.open(storage, { ...keyOptions, onProgress })
      : await DemoSigner.create(storage, { ...keyOptions, onProgress, replace });
    st.lp = null; st.account = null; st.gate = null; st.balance = null; st.setupTx = null; st.proof = null; st.demo = null;
  }

  const makeKey = () => run("key", () => loadKey(false));
  const replaceKey = () => {
    if (!globalThis.confirm("Discard this demo key for good? Its unused leaves and the test wallet it controls cannot be recovered.")) return;
    return run("key", () => loadKey(true));
  };

  const tryHere = () => run("demo", async () => {
    const message = new TextEncoder().encode(st.inputs.message);
    const { q, sig } = await st.signer.sign(message, usable());
    const changed = sig.slice();
    changed[100] ^= 1;
    st.demo = { q, length: sig.length, start: hex(sig.subarray(0, 24)), ok: lmsVerify(st.signer.publicKey, message, sig),
      changedOk: lmsVerify(st.signer.publicKey, message, changed) };
  });

  const connect = () => run("connect", async () => {
    const p = provider();
    if (!p) throw new Error(`No browser wallet found. Install one that supports ${st.config.network}, with a throwaway account that holds a little test ETH.`);
    const lp = new LiveProof(p, st.config, st.signer);
    say("Waiting for the wallet…");
    st.account = await lp.connect();
    st.lp = lp;
    if (p.on && !p.isDevProvider && !watched.has(p)) {
      watched.add(p);
      p.on("accountsChanged", drop);
      p.on("chainChanged", drop);
    }
    if (!st.inputs.to) st.inputs.to = st.account;
    await refresh();
  });

  // What storage and the chain already know for this key: its gate, the balance, the last proof.
  async function refresh() {
    const m = st.signer.meta();
    st.gate = m.gate && m.chainId === st.config.chainId ? m.gate : null;
    st.setupTx = HASH.test(m.setupTx) ? m.setupTx : null;
    if (!st.gate) return;
    st.balance = await st.lp.balance();
    // The last transaction's proof again, if it is in a block. One question, no waiting: a transaction that
    // was dropped or replaced in the wallet never gets a receipt.
    const last = st.lp.lastSigned();
    const r = last && HASH.test(last.hash) && !st.proof && await st.lp.request("eth_getTransactionReceipt", [last.hash]);
    if (r && BigInt(r.status) === 1n) st.proof = await st.lp.prove(last.hash, last);
  }

  const setup = () => run("setup", async () => {
    const deposit = st.config.wallet ? parseEth(st.inputs.deposit) : 0n;
    say("Signing the key's proof of possession (one leaf), then waiting for the wallet and for a block…");
    const r = await st.lp.setup(deposit);
    say(r.existing ? "This key's gate already exists; using it." : "The gate is on chain.");
    await refresh();
  });

  const send = () => run("send", async () => {
    const to = st.inputs.to.trim();
    if (!ADDRESS.test(to)) throw new Error("the recipient must be an address (0x and 40 hex digits)");
    const amount = st.config.wallet ? parseEth(st.inputs.amount) : 0n;
    if (amount > st.balance) throw new Error(`the test wallet holds only ${formatEth(st.balance)} test ETH`);
    say("Signing the action with the hash-based key…");
    const signed = await st.lp.signAction(to, amount);
    try {
      say(`Signed with leaf ${signed.q}. Waiting for the wallet to send it…`);
      const hash = await st.lp.submit(signed);
      say("Sent. Waiting for a block, then checking the proof…");
      st.proof = await st.lp.prove(hash, signed);
    } catch (e) {
      // With no classical approver anyone may send a copy of a pending action; the visitor's own then meets BadNonce.
      const ran = (await st.lp.nonce().catch(() => signed.nonce)) > signed.nonce;
      await refresh().catch(() => {});
      throw new Error(explain(e) + (ran ? " The gate's counter is past this action: it has run, in this transaction or in a copy of it. Check the balance before sending again."
        : ` Leaf ${signed.q} stays spent: this page does not use a leaf twice, even when nothing was sent.`));
    }
    st.balance = await st.lp.balance();
  });

  // ------------------------------------------------------------------ drawing

  function keyStep() {
    const s = st.signer;
    if (st.progress !== null) {
      return step(1, "Make a hash-based key in this page", false, el("progress", { max: "1", value: String(st.progress), "aria-label": "building the key" }));
    }
    if (!s) {
      return step(1, "Make a hash-based key in this page", false,
        el("p", {}, "An LMS key (RFC 8554, SHA-256): 1,024 one-time keys under one 56-byte public key. Signatures of this kind rest " +
          "on a hash function alone. Making it takes about a second."),
        el("p", { class: "lp-note" }, "Demo key for a test network: its secret is kept in this browser's storage in plain text. Never use it for anything else."),
        button("Make my key", makeKey), error("key"),
        st.errors.key && hasStored() && button("Discard the stored key and make a new one", replaceKey));
    }
    let next;
    try { next = s.next(); } catch (e) { next = null; st.errors.key = explain(e); }
    return step(1, "Your hash-based key", true,
      el("dl", {},
        el("dt", {}, "Public key (LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4)"), el("dd", {}, el("code", {}, hex(s.publicKey))),
        el("dt", {}, "One-time leaves"), el("dd", {}, next === null ? "unreadable" : `${next} used of ${usable()} usable. Each signature uses one, and this page counts before it signs.`)),
      el("p", { class: "lp-note" }, "Demo key for a test network. Its secret is in this browser's storage in plain text."),
      el("details", {}, el("summary", {}, "Try the signature here, without any network"),
        input("message", "Message"), button("Sign and check in this page (uses one leaf)", tryHere), error("demo"),
        st.demo && el("ul", { class: "lp-checks" },
          el("li", { class: st.demo.ok ? "lp-ok" : "lp-bad" }, `Leaf ${st.demo.q}: a ${st.demo.length}-byte signature (${st.demo.start}…). This page's verifier ${st.demo.ok ? "accepts" : "REJECTS"} it.`),
          el("li", { class: st.demo.changedOk ? "lp-bad" : "lp-ok" }, `The same signature with one bit changed is ${st.demo.changedOk ? "ACCEPTED" : "rejected"}.`))),
      error("key"), button("Discard this key and make a new one", replaceKey));
  }

  function draw() {
    const c = st.config;
    if (!c) return [error("config") || el("p", {}, "Loading…")];
    const out = [keyStep()];
    if (!c.ready) {
      out.push(el("p", { class: "lp-note" }, `Not live yet: the contracts are not deployed on ${c.network}. The key above already works here; the on-chain steps open when the deployment is recorded.`));
      return out;
    }
    if (!st.signer || st.progress !== null) return out;

    const choose = !options.provider && !c.devRpc && st.wallets.length > 1 && !st.account && el("label", { class: "lp-field", for: "lp-wallet" }, el("span", {}, "Wallet"),
      el("select", { id: "lp-wallet", disabled: st.busy, onchange: (ev) => { st.pick = Number(ev.target.value); } },
        st.wallets.map((w, i) => el("option", { value: String(i), selected: i === st.pick }, String(w.info.name).slice(0, 40)))));
    out.push(step(2, st.account ? "Wallet connected" : "Connect a wallet to pay the gas", Boolean(st.account),
      st.account ? el("p", {}, "Account ", addr(st.account), ` on ${c.network} (chain ${c.chainId}).`)
        : el("p", {}, c.devRpc ? "Local test chain: the node's own development account pays the gas."
          : `An ordinary browser wallet pays the gas on ${c.network}. This page does not hand it the hash-based key.`),
      !st.account && choose, !st.account && button(c.devRpc ? "Use the local test chain" : "Connect wallet", connect), error("connect")));
    if (!st.account) return out;

    out.push(step(3, st.gate ? "Your test wallet behind the gate" : "Create a test wallet behind a gate", Boolean(st.gate),
      st.gate ? el("dl", {},
        el("dt", {}, "Gate contract (acts only on a signature from the key above)"), el("dd", {}, addr(st.gate)),
        st.setupTx && el("dt", {}, "Created in"), st.setupTx && el("dd", {}, tx(st.setupTx)),
        c.wallet && el("dt", {}, "Test ETH held for it in the demo wallet"), c.wallet && el("dd", {}, formatEth(st.balance ?? 0n)))
        : el("p", {}, "One transaction creates a gate contract for your key" + (c.wallet ? " and puts a little test ETH under it in the demo wallet. " : ". ") +
          "The key signs a proof of possession for it with its first unused leaf."),
      !st.gate && c.wallet && input("deposit", "Test ETH to put in", { inputmode: "decimal" }),
      !st.gate && button("Create it", setup), error("setup")));
    if (!st.gate) return out;

    out.push(step(4, "Send a transaction through the gate", Boolean(st.proof && st.proof.ok),
      el("p", {}, c.wallet ? "The gate orders the demo wallet to pay out. It does so only after checking the hash-based signature on chain. Your browser wallet only carries the transaction and pays the gas."
        : "The gate makes an empty call to the address below, only after checking the hash-based signature on chain."),
      input("to", c.wallet ? "Pay to" : "Call", {}), c.wallet && input("amount", "Test ETH", { inputmode: "decimal" }),
      button("Sign with my key and send", send), error("send")));

    const p = st.proof;
    if (p) {
      out.push(el("section", { class: "lp-proof" }, el("h3", {}, p.ok ? "The proof" : "The proof did NOT check out"),
        el("dl", {},
          el("dt", {}, "Transaction"), el("dd", {}, tx(p.hash)),
          el("dt", {}, "Block, gas used"), el("dd", {}, `${p.blockNumber}, ${p.gasUsed}`),
          p.event && el("dt", {}, "The gate's own event"),
          p.event && el("dd", {}, el("code", {}, `ActionExecuted(nonce ${p.event.nonce}, fingerprint ${p.event.fingerprint}, slots [${p.event.slots}], leaves [${p.event.leaves}])`))),
        el("ul", { class: "lp-checks" }, p.checks.map((k) => el("li", { class: k.ok ? "lp-ok" : "lp-bad" }, k.name, k.detail && el("small", {}, k.detail)))),
        el("p", { class: "lp-note" }, "What this shows: one transaction on a test network went through a contract that checked a hash-based signature. " +
          "It does not show that the contract is free of flaws. It is unaudited. Every line above rests on what your wallet's node " +
          "reports; the block explorer shows the same transaction from another source. The signature check itself is public: ",
          outside(VERIFIER_SOURCE, "source of the LMS verifier"), ".")));
    }
    return out;
  }

  function render() {
    body.replaceChildren(...draw().filter(Boolean));
  }

  // ------------------------------------------------------------------ start

  try {
    storage = options.storage || globalThis.localStorage;
    const raw = options.config || await (await fetch(options.configUrl || new URL("config.json", import.meta.url), { cache: "no-store" })).json();
    st.config = checkConfig(raw);
  } catch (e) {
    st.errors.config = "The live proof cannot start: " + explain(e);
    render();
    return;
  }
  // EIP-6963: wallets announce themselves; with more than one the visitor chooses.
  globalThis.addEventListener("eip6963:announceProvider", (ev) => {
    const d = ev.detail;
    if (d && d.provider && d.info && !st.wallets.some((w) => w.info.uuid === d.info.uuid)) {
      st.wallets.push(d);
      if (!st.busy) render();
    }
  });
  globalThis.dispatchEvent(new Event("eip6963:requestProvider"));
  render();
  let stored = false;
  try { stored = DemoSigner.exists(storage, keyOptions); } catch (e) { st.errors.key = explain(e); render(); }
  if (stored) await run("key", () => loadKey());
}

if (typeof document !== "undefined") {
  const here = new URL(".", import.meta.url);
  if (!document.querySelector("link[data-liveproof-css]")) {
    document.head.append(el("link", { rel: "stylesheet", href: new URL("liveproof.css", here).href, "data-liveproof-css": true }));
  }
  for (const root of document.querySelectorAll("[data-liveproof-mount]")) {
    const name = root.getAttribute("data-liveproof-config"); // set by the page's author; index.html uses it for a local chain
    mount(root, name ? { configUrl: new URL(name, here) } : {});
  }
}
