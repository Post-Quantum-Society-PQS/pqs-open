# SPDX-License-Identifier: Apache-2.0
"""Account classes and chains read (index design 6.3, R-ACC-1 to R-ACC-6; pattern 36). Standard library only.

A chain is an object with `batch(calls)` (as rpc.Rpc), `send(items)` for untagged reads, and either
`pin_block()` (a chain read at its own pinned block) or `latest` true (an evidence chain, read at its
newest block). Pure given the chains' answers: the read time of an evidence chain is its newest block's
timestamp, not a clock.
"""
import datetime

import graph
import rpc

CLASSES = ("visible", "probably-visible", "not-seen")
SIGNATURE_KINDS = ("safe-signature", "bitgo-signature")


def delegation(code) -> str | None:
    """The delegate of an EIP-7702 marker (0xef0100 + 20 bytes), lower case; else None."""
    if isinstance(code, str):
        code = bytes.fromhex(code[2:] if code[:2].lower() == "0x" else code)
    if len(code) == 23 and code[:3] == b"\xef\x01\x00":
        return "0x" + code[3:].hex()
    return None


def _where(c, reads):
    """(CAIP-2 id, chains_read entry) as the chain itself answers; its reads are appended to `reads`."""
    got = c.send([("eth_chainId", [])])[0]
    ref = "eip155:%d" % int(got, 16)
    reads.append({"id": "chain-id:" + ref, "chain": ref, "method": "eth_chainId", "params": [], "result": got})
    if getattr(c, "latest", False):
        block = c.send([("eth_getBlockByNumber", ["latest", False])])[0]
        # F2 review F7: the record names block N, which a verifier can read again (the read itself was "latest")
        reads.append({"id": "block:" + ref, "chain": ref, "method": "eth_getBlockByNumber",
                      "params": [hex(int(block["number"], 16)), False], "result": block})
        t = datetime.datetime.fromtimestamp(int(block["timestamp"], 16), datetime.timezone.utc)
        # F2 review F7: the block read (scan.Tape reads every evidence-chain read at it), and that block's time
        return ref, {"chain": ref, "block": int(block["number"], 16), "read_utc": t.strftime("%Y-%m-%dT%H:%M:%SZ")}
    return ref, {"chain": ref, "block": c.pin_block()[0]}


def account_class(chain, address: str, *, others: dict | None = None, logs=None,
                  multisig_executed: int | None = None, signatures: list[dict] = ()) -> dict:
    """{"class", "class_evidence", "chains_read", "reads"} per R-ACC-1 to R-ACC-5. `reads` holds one entry
    {"id", "chain", "method", "params", "result"} per read made; `class_evidence` cites those local ids. `logs` is not read here.
    `signatures` takes signatures recovered from calldata (S08a, S08b), but discover passes none today: a key seen only
    in calldata (a quorum member whose approvals someone else submits) is not found here (ACC-FIX F-1)."""
    address = address.lower()
    evidence, chains_read, reads, nonce_ids, first = [], [], [], [], True
    for c in [chain] + list((others or {}).values()):
        ref, entry = _where(c, reads)
        chains_read.append(entry)
        code, raw = c.batch([("eth_getCode", [address]), ("eth_getTransactionCount", [address])])
        if not (rpc._usable("eth_getCode", code) and rpc._usable("eth_getTransactionCount", raw)):
            # X-NULL: whatever chain object answered, a null or "" code is a failed read, never "no code"
            raise rpc.RpcError("not a code and nonce answer on %s: %r, %r" % (ref, code, raw))
        nonce = int(raw, 16)
        code_id, nonce_id = "code:%s:%s" % (ref, address), "nonce:%s:%s" % (ref, address)
        reads += [{"id": code_id, "chain": ref, "method": "eth_getCode", "params": [address], "result": code},
                  {"id": nonce_id, "chain": ref, "method": "eth_getTransactionCount", "params": [address],
                   "result": raw}]
        nonce_ids.append(nonce_id)
        if code == "0x":
            if nonce > 0:
                evidence.append({"kind": "nonce", "evidence_ids": [code_id, nonce_id]})
        elif delegation(code):
            evidence.append({"kind": "delegation", "evidence_ids": [code_id]})
        elif first:
            raise ValueError("%s has contract code on %s: not an account" % (address, ref))
        first = False      # a contract at the same address on another chain shows no key
    for s in signatures:
        if not (isinstance(s, dict) and s.get("kind") in SIGNATURE_KINDS and isinstance(s.get("evidence_ids"), list)
                and s["evidence_ids"] and all(isinstance(i, str) for i in s["evidence_ids"])):
            raise ValueError("signature item is not {kind: safe-/bitgo-signature, evidence_ids: [...]}")
        evidence.append(s)
    if evidence:
        cls = "visible"
    else:   # nonce 0 everywhere: cite the nonce reads (ruling 3); a null executed count is NOT 0: the caller
            # passes the counts it read, and discover.account_node turns an unread one into read-failed (X-03)
        cls = "probably-visible" if (multisig_executed or 0) >= 1 else "not-seen"
        evidence = [{"kind": "nonce", "evidence_ids": nonce_ids}]
    return {"class": cls, "class_evidence": evidence, "chains_read": chains_read, "reads": reads}


def account_node(node_id: str, cls: str, delegate: str | None = None, delegate_code_hash: str | None = None,
                 catalogue: list | None = None) -> dict:
    """A CS 1.1 account node; `delegate` is the plain address delegation() returns. A delegating account is not-resolved with unknown-interface at the delegate,
    unless the delegate's code hash is a module catalogue entry with module_type `delegate` (R-ACC-6)."""
    if cls not in CLASSES:
        raise ValueError("class %r" % (cls,))
    if catalogue is None:
        catalogue = graph.load_spec()["modules"]["items"]
    if delegate is not None:     # CS addresses are CAIP-10, on the account's own chain
        delegate = "%s:%s" % (node_id.rsplit(":", 1)[0], delegate.lower())
    node = {"id": node_id, "kind": "account", "status": "resolved", "reasons": [], "label": None,
            "class": cls, "delegate": delegate}
    if delegate is not None and not any(
            e.get("module_type") == "delegate" and delegate_code_hash is not None
            and str(e.get("code_hash", "")).lower() == delegate_code_hash.lower() for e in catalogue):
        node["status"], node["reasons"] = "not-resolved", [{"code": "unknown-interface", "at": delegate}]
    return node


