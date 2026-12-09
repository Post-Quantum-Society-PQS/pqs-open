// A stand-in for a browser wallet on a LOCAL test chain only (anvil on 127.0.0.1): it forwards
// requests to the node's JSON-RPC, whose unlocked development account pays the gas.
// Never used on a public network: checkConfig accepts `devRpc` only as http://127.0.0.1 with chain
// id 31337. Unaudited research code, test networks only.

export function devProvider(url, fetchFn = globalThis.fetch) {
  const u = new URL(url);
  if (u.protocol !== "http:" || u.hostname !== "127.0.0.1") throw new Error("the dev provider talks to 127.0.0.1 only");
  let id = 0;
  async function rpc(method, params) {
    const res = await fetchFn(u.href, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
    });
    const reply = await res.json();
    if (reply.error) {
      const e = new Error(reply.error.message || "RPC error");
      e.code = reply.error.code;
      e.data = reply.error.data;
      throw e;
    }
    return reply.result;
  }
  return {
    isDevProvider: true,
    async request({ method, params = [] }) {
      if (method === "eth_requestAccounts") return (await rpc("eth_accounts", [])).slice(0, 1);
      if (method === "wallet_switchEthereumChain") return null;
      return rpc(method, params);
    },
  };
}
