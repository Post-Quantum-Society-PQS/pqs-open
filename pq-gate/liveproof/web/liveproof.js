// The live proof, without any page: make a gate for the visitor's LMS key, send one transaction
// through it, and check the proof. Talks to the chain only through an EIP-1193
// provider (`provider.request({ method, params })`), so the same code runs behind a browser wallet
// and in the local end-to-end run.
// UNAUDITED. TEST NETWORKS ONLY. The gate has had no outside audit and must never hold real funds.
// Produced with AI models; no person has checked it.

import { sha256 } from "./sha256.js";
import { equal, hex, unhex } from "./bytes.js";
import { readWord, readBytes, readAddress } from "./abi.js";
import { lmsVerify, lmsPublicKey } from "./lms.js";
import { StateError } from "./signer.js";
import * as gate from "./gate.js";

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const HASH = /^0x[0-9a-f]{64}$/;
const DEADLINE_AHEAD = 3600n; // seconds an action stays valid
/** The chains this page works on: Sepolia and a local anvil. Another test network is added here and in tools/deploy.py. */
const TEST_CHAINS = [11155111, 31337];
const MIN_GAS_SEND = 100000n; // gas the wallet's `send` must be able to get (R-EXE-10)
const MIN_GAS_PING = 30000n;

/**
 * Check a settings file (config.json) and return a frozen copy. `ready` is false until the
 * factory's address is filled in after deployment. Refuses every chain id outside TEST_CHAINS.
 */
export function checkConfig(c) {
  const bad = (what) => { throw new Error("config: " + what); };
  if (c === null || typeof c !== "object" || c.version !== "pqs-liveproof/config/1") bad("not a pqs-liveproof/config/1 file");
  if (!TEST_CHAINS.includes(c.chainId)) bad("chainId is not a test network this demo knows (mainnet never is)");
  if (typeof c.network !== "string" || !c.network || c.network.length > 40) bad("network must be a short name");
  for (const k of ["factory", "wallet", "verifier"]) {
    if (c[k] !== null && !(typeof c[k] === "string" && ADDRESS.test(c[k]))) bad(k + " must be an address or null");
  }
  let explorer = null;
  if (c.explorer !== null) {
    let u;
    try { u = new URL(c.explorer); } catch { bad("explorer must be a URL or null"); }
    if (u.protocol !== "https:" || u.username || u.password || u.search || u.hash) bad("explorer must be a plain https URL");
    explorer = u.href.replace(/\/+$/, "");
  }
  let devRpc = null;
  if (c.devRpc !== undefined && c.devRpc !== null) {
    let u;
    try { u = new URL(c.devRpc); } catch { bad("devRpc must be a URL"); }
    if (u.protocol !== "http:" || u.hostname !== "127.0.0.1" || c.chainId !== 31337) {
      bad("devRpc is for a local test chain only: http://127.0.0.1:<port> with chain id 31337");
    }
    devRpc = u.href;
  }
  return Object.freeze({
    version: c.version, network: c.network, chainId: c.chainId, explorer, devRpc,
    factory: c.factory && c.factory.toLowerCase(), wallet: c.wallet && c.wallet.toLowerCase(),
    verifier: c.verifier && c.verifier.toLowerCase(), ready: c.factory !== null,
  });
}

/** A failed call or transaction. With revert data from the node, the contract's error is named. */
export class ChainError extends Error {
  constructor(what, data = null) {
    const error = data && gate.decodeError(unhex(data));
    super(error ? "the contract refused: " + error.text : what);
    this.name = "ChainError";
    this.data = data; // the revert data as a 0x string, if the node gave it
    this.errorName = error ? error.name : null;
  }
}

function revertData(e) {
  for (const x of [e && e.data, e && e.data && e.data.data, e && e.error && e.error.data, e && e.cause && e.cause.data]) {
    if (typeof x === "string" && /^0x(?:[0-9a-fA-F]{2})+$/.test(x)) return x.toLowerCase();
  }
  return null;
}

export class LiveProof {
  /**
   * @param provider EIP-1193 provider that pays the gas (a browser wallet, or the local dev provider)
   * @param config   the object `checkConfig` returned
   * @param signer   a DemoSigner (signer.js)
   * @param options  pollMs: how often a receipt is asked for (default 2000); timeoutMs (default 600000)
   */
  constructor(provider, config, signer, options = {}) {
    if (!config.ready) throw new Error("the contracts are not deployed yet: config.json has no factory address");
    this.provider = provider;
    this.config = config;
    this.signer = signer;
    this.pollMs = options.pollMs ?? 2000;
    this.timeoutMs = options.timeoutMs ?? 600000;
    this.usable = signer.leaves - gate.RESERVED_LEAVES; // leaves an ordinary action or a pop may use
  }

  // ------------------------------------------------------------------ chain access

  request(method, params = []) {
    return this.provider.request({ method, params });
  }

  /** eth_call; a revert becomes a ChainError naming the contract's error. Returns bytes. */
  async call(to, data, from) {
    try {
      const tx = { to, data: hex(data) };
      if (from) tx.from = from;
      return unhex(await this.request("eth_call", [tx, "latest"]));
    } catch (e) {
      throw new ChainError("the call failed: " + (e && e.message), revertData(e));
    }
  }

  /** The connected account, after checking that the wallet is on the configured chain. */
  async connect() {
    const accounts = await this.request("eth_requestAccounts");
    if (!Array.isArray(accounts) || !ADDRESS.test(accounts[0] || "")) throw new Error("the wallet gave no account");
    let chain = BigInt(await this.request("eth_chainId"));
    if (chain !== BigInt(this.config.chainId)) {
      await this.request("wallet_switchEthereumChain", [{ chainId: "0x" + this.config.chainId.toString(16) }]);
      chain = BigInt(await this.request("eth_chainId"));
    }
    if (chain !== BigInt(this.config.chainId)) {
      throw new Error(`the wallet is on chain ${chain}, not on ${this.config.network} (chain ${this.config.chainId})`);
    }
    for (const k of ["factory", "wallet", "verifier"]) {
      if (this.config[k] && (await this.request("eth_getCode", [this.config[k], "latest"])) === "0x") {
        throw new Error(`no contract at the configured ${k} address ${this.config[k]} on this chain`);
      }
    }
    this.account = accounts[0].toLowerCase();
    return this.account;
  }

  // The chain is asked for again before every transaction: a wallet can change network after `connect`.
  async _send(tx) {
    if (BigInt(await this.request("eth_chainId")) !== BigInt(this.config.chainId)) {
      throw new Error(`the wallet is no longer on ${this.config.network}; nothing was sent`);
    }
    let hash;
    try {
      hash = await this.request("eth_sendTransaction", [{ from: this.account, ...tx }]);
    } catch (e) {
      throw new ChainError("the transaction was not sent: " + (e && e.message), revertData(e));
    }
    if (typeof hash !== "string" || !HASH.test(hash.toLowerCase())) throw new Error("the wallet returned no transaction hash");
    return hash.toLowerCase();
  }

  /** Wait until the transaction is in a block. Throws if it was reverted. */
  async receipt(hash) {
    const end = Date.now() + this.timeoutMs;
    for (;;) {
      const r = await this.request("eth_getTransactionReceipt", [hash]);
      if (r && r.blockNumber) {
        if (BigInt(r.status) !== 1n) throw new ChainError(`transaction ${hash} was reverted on chain`);
        return r;
      }
      if (Date.now() > end) throw new Error(`transaction ${hash} is not in a block after ${this.timeoutMs / 1000} s`);
      await new Promise((resolve) => setTimeout(resolve, this.pollMs));
    }
  }

  // ------------------------------------------------------------------ step 1: the visitor's gate

  /** The settings of the visitor's gate: this LMS key alone, no classical approver, no hatch. */
  init() {
    return {
      classical: gate.ZERO_ADDRESS, threshold: 1, dropDelay: gate.MIN_DROP_DELAY, hatchDelay: 0,
      lmsKeys: [this.signer.publicKey],
    };
  }

  /** The address the factory gives this key's gate (CREATE2; it commits to every setting). */
  async predictGate() {
    const out = await this.call(this.config.factory, gate.predictCalldata(this.init(), new Uint8Array(32)));
    return readAddress(out, 0);
  }

  /** The gate's own record of slot 0; `mine` says whether it is this browser's key. */
  async slot0(gateAddress) {
    const s = gate.decodeSigner(await this.call(gateAddress, gate.signerCalldata(0)));
    const publicKey = lmsPublicKey(s.lmsType, s.otsType, s.lmsId, s.root);
    return { ...s, publicKey, mine: s.active && equal(publicKey, this.signer.publicKey) };
  }

  /** The same, refusing a gate that holds another key. */
  async gateSigner(gateAddress) {
    const s = await this.slot0(gateAddress);
    if (!s.mine) throw new Error("slot 0 of the gate does not hold this browser's key");
    return s;
  }

  /**
   * Create the visitor's gate (one transaction). The key signs a proof of possession with one leaf;
   * with a demo wallet configured, `depositWei` of test ether is booked under the gate in the same
   * transaction. If the gate already exists for this key, nothing is sent and it is adopted.
   * Anyone can create the gate first from the pending transaction's arguments; the wallet's `open`
   * and the checks below take that as the same result, since the address commits to this key.
   * The proof of possession is kept, so a declined wallet prompt or a reload does not cost a second leaf.
   */
  async setup(depositWei = 0n) {
    if (!this.account) await this.connect();
    const { chainId, factory, wallet } = this.config;
    const gateAddress = await this.predictGate();
    if ((await this.request("eth_getCode", [gateAddress, "latest"])) !== "0x") {
      await this.gateSigner(gateAddress);
      await this.signer.setMeta({ gate: gateAddress, chainId });
      return { gate: gateAddress, existing: true };
    }
    if (depositWei !== 0n && !wallet) throw new Error("no demo wallet is configured, so nothing can be deposited");
    const init = this.init(), salt = new Uint8Array(32);
    let pop = this.signer.meta().pop;
    if (pop && pop.gate === gateAddress) pop = { q: pop.q, sig: unhex(pop.sig) };
    else {
      pop = await this.signer.sign(gate.popMessage(chainId, gateAddress, 0, this.signer.publicKey), this.usable);
      await this.signer.setMeta({ pop: { gate: gateAddress, q: pop.q, sig: hex(pop.sig) } });
    }
    const tx = wallet
      ? { to: wallet, data: hex(gate.openCalldata(init, salt, [pop.sig])), value: "0x" + depositWei.toString(16) }
      : { to: factory, data: hex(gate.deployCalldata(init, salt, [pop.sig])) };
    const hash = await this._send(tx);
    await this.signer.setMeta({ setupTx: hash });
    const r = await this.receipt(hash);
    const s = await this.gateSigner(gateAddress);
    if (s.next !== pop.q + 1) throw new Error("the gate's leaf counter is not where the proof of possession left it");
    await this.signer.setMeta({ gate: gateAddress, chainId, pop: null });
    return { gate: gateAddress, existing: false, hash, leaf: pop.q, gasUsed: BigInt(r.gasUsed) };
  }

  /** The gate noted by `setup`, or an error if there is none for this chain. */
  gateAddress() {
    const m = this.signer.meta();
    if (!m.gate || m.chainId !== this.config.chainId) throw new Error("no gate yet for this key on this network: run the set-up step first");
    return m.gate;
  }

  /** The gate's action counter: the nonce the next action must carry. */
  async nonce() {
    return readWord(await this.call(this.gateAddress(), gate.noArgs("nonce")), 0);
  }

  /** Test ether booked under the gate in the demo wallet (0 without a wallet). */
  async balance() {
    if (!this.config.wallet) return 0n;
    return readWord(await this.call(this.config.wallet, gate.balanceOfCalldata(this.gateAddress())), 0);
  }

  // ------------------------------------------------------------------ step 2: one transaction through the gate

  /**
   * Build the action, compare it with the gate's own encoding, and sign it. Spends one leaf.
   * With a demo wallet the action is wallet.send(to, amountWei) made BY THE GATE; without one it is
   * an empty call to `to`. Returns everything `submit` and `prove` need.
   */
  async signAction(to, amountWei = 0n) {
    if (!ADDRESS.test(to)) throw new Error("the recipient must be an address");
    const { chainId, wallet } = this.config;
    const gateAddress = this.gateAddress();
    const s = await this.gateSigner(gateAddress);
    const local = this.signer.next();
    if (s.next > local) {
      throw new StateError(`the gate has seen leaf ${s.next - 1} but this browser's counter is at ${local}: its storage ` +
        "was rolled back, or the key is used somewhere else. Nothing signed; make a new key");
    }
    const nonce = await this.nonce();
    const classical = readAddress(await this.call(gateAddress, gate.noArgs("classical")), 0);
    // From this computer's clock, not the node's: the deadline is signed, and a node could name any time.
    const deadline = BigInt(Math.floor(Date.now() / 1000)) + DEADLINE_AHEAD;
    const calls = wallet
      ? [{ target: wallet, value: 0n, data: gate.sendCalldata(to, amountWei), minGas: MIN_GAS_SEND }]
      : [{ target: to, value: 0n, data: new Uint8Array(0), minGas: MIN_GAS_PING }];
    if (!wallet && amountWei !== 0n) throw new Error("no demo wallet is configured, so no test ether can be sent");
    const message = gate.actionMessage(chainId, gateAddress, classical, nonce, deadline, calls);
    // The gate's own view must give the same bytes before a leaf is spent on them.
    const theirs = readBytes(await this.call(gateAddress, gate.actionMessageCalldata(nonce, deadline, calls)), 0);
    if (!equal(theirs, message)) throw new Error("this page and the gate encode the action differently; nothing signed");
    const { q, sig } = await this.signer.sign(message, this.usable);
    const calldata = gate.executeCalldata(nonce, deadline, calls, [[0, sig]]);
    const signed = { gate: gateAddress, nonce, deadline, to: to.toLowerCase(), amountWei, message, sig, q, calldata };
    await this.signer.setMeta({ last: { hash: null, q, nonce: nonce.toString(), to: signed.to, amountWei: amountWei.toString(),
      message: hex(message), sig: hex(sig), calldata: hex(calldata) } });
    return signed;
  }

  /** Send a signed action to the gate. A dry run first, so a refusal is named before the wallet asks. */
  async submit(signed) {
    if (!this.account) await this.connect();
    await this.call(signed.gate, signed.calldata, this.account);
    const hash = await this._send({ to: signed.gate, data: hex(signed.calldata) });
    try { // the transaction is out; a note that cannot be stored must not hide its hash
      const m = this.signer.meta();
      if (m.last && m.last.q === signed.q) await this.signer.setMeta({ last: { ...m.last, hash } });
    } catch { /* a reloaded page will not show this proof again */ }
    return hash;
  }

  /**
   * The proof for one executed action (throws if the transaction was reverted). Each line compares
   * what this page signed with what the wallet's node reports: the transaction, the gate's
   * ActionExecuted event, the key the gate holds; and runs this page's own LMS verifier. With a
   * verifier contract configured, that is asked as well. It is only as good as that node: the
   * block explorer link is there to check it somewhere else.
   * `signed`: { gate, message, sig, q, calldata, nonce, to, amountWei }.
   */
  async prove(hash, signed) {
    const r = await this.receipt(hash);
    const tx = await this.request("eth_getTransactionByHash", [hash]);
    const input = tx && (tx.input || tx.data);
    const checks = [];
    const check = (name, ok, detail) => checks.push({ name, ok: Boolean(ok), detail });
    check("The transaction went to the gate with exactly the signed bytes",
      tx && tx.to && tx.to.toLowerCase() === signed.gate && input && input.toLowerCase() === hex(signed.calldata),
      `to ${tx && tx.to}`);
    const log = r.logs.filter((l) => l.address.toLowerCase() === signed.gate).map(gate.decodeActionExecuted).find(Boolean);
    check("The gate emitted ActionExecuted for this nonce", log && log.nonce === BigInt(signed.nonce), log ? `nonce ${log.nonce}` : "no event");
    check("The event's fingerprint is SHA-256 of the signed message",
      log && equal(log.fingerprint, sha256(signed.message)), log ? hex(log.fingerprint) : "");
    check("The event names slot 0 and the leaf this page used",
      log && log.slots.length === 1 && log.slots[0] === 0 && log.leaves.length === 1 && log.leaves[0] === signed.q,
      log ? `slots [${log.slots}], leaves [${log.leaves}]` : "");
    const s = await this.slot0(signed.gate);
    check("The gate's key for slot 0 is this browser's key", s.mine, hex(s.publicKey));
    check("This page's own LMS verifier accepts the signature under the key read from the gate",
      lmsVerify(s.publicKey, signed.message, signed.sig), `${signed.sig.length}-byte signature, leaf ${signed.q}`);
    check("The gate's counter moved past the leaf, so the gate refuses it from now on", s.next > signed.q, `next unused leaf on chain: ${s.next}`);
    if (this.config.verifier) {
      const out = await this.call(this.config.verifier, gate.verifyCalldata(s.publicKey, signed.message, signed.sig));
      check("The stand-alone verifier contract accepts the same signature", readWord(out, 0) === 1n, this.config.verifier);
    }
    if (this.config.wallet) {
      const sent = r.logs.find((l) => l.address.toLowerCase() === this.config.wallet && l.topics[0] === gate.TOPIC.Sent);
      check("The demo wallet paid the signed amount to the signed address, on the gate's order",
        sent && BigInt(sent.topics[1]) === BigInt(signed.gate) && BigInt(sent.topics[2]) === BigInt(signed.to) &&
          BigInt(sent.data) === BigInt(signed.amountWei),
        sent ? `${BigInt(sent.data)} wei to 0x${sent.topics[2].slice(26)}` : "no Sent event");
    }
    return {
      ok: checks.every((c) => c.ok), checks, hash, gate: signed.gate, blockNumber: BigInt(r.blockNumber), gasUsed: BigInt(r.gasUsed),
      event: log && { nonce: log.nonce, fingerprint: hex(log.fingerprint), slots: log.slots, leaves: log.leaves },
      explorerUrl: this.config.explorer ? `${this.config.explorer}/tx/${hash}` : null,
    };
  }

  /** signAction, submit, wait, prove: the whole transaction through the gate. */
  async sendAction(to, amountWei = 0n) {
    const signed = await this.signAction(to, amountWei);
    const hash = await this.submit(signed);
    return this.prove(hash, signed);
  }

  /** The last signed action as `signAction` returned it, from storage (for a reloaded page), or null. */
  lastSigned() {
    const m = this.signer.meta();
    if (!m.last || !m.gate) return null;
    return {
      gate: m.gate, nonce: BigInt(m.last.nonce), q: m.last.q, hash: m.last.hash, to: m.last.to, amountWei: BigInt(m.last.amountWei),
      message: unhex(m.last.message), sig: unhex(m.last.sig), calldata: unhex(m.last.calldata),
    };
  }
}
