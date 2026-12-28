# n2n-mcp-core

Reference implementation of **RFC-001 (N2N-PQC v2.0)**: hybrid post-quantum authenticated transport for Model Context Protocol (MCP `2024-11-05`) over HTTP.

Stewarded by **I.P. CISC (`CISC-MD`)** under the **Apache-2.0** license. Published packages: `n2n-mcp-core@2.0.0-beta.1` (npm) and `n2n-pqc==2.0.0b1` (PyPI).

## Protocol Specification (RFC-001 Profile `0x02`)

- **Key Encapsulation:** `X25519 + ML-KEM-768` (NIST FIPS 203), `1120 B` KEM ciphertext (`32 B` X25519 ephemeral public key + `1088 B` ML-KEM-768 ciphertext).
- **Signatures:** `Ed25519 + ML-DSA-65` (NIST FIPS 204), `3373 B` hybrid signature (`64 B` Ed25519 + `3309 B` ML-DSA-65; `1984 B` combined public key). Verification is conjunctive: both signatures must verify.
- **Symmetric Framing:** `48 B` binary envelope header authenticated as `AES-256-GCM` AAD, binding version, `crypto_profile_id`, flags, `session_id` (`16 B`), `nonce` (`12 B`), `timestamp_ms`, `payload_len`, `kem_ct_len`, and `sig_len`.
- **Canonicalization:** `RFC 8785` (JCS) deterministic JSON before signing.
- **Downgrade & Replay Protection:** Monotonic per-peer profile pinning (`0x02` cannot downgrade to `0x01`), transcript-bound `T_neg` verification, `±30 s` clock-skew window, and single-use `(session_id, nonce)` replay tracking. Error codes `-32041` through `-32046`.
- **Session Resumption:** `HKDF-SHA3-256` per-nonce key derivation from `kTicket` (`900 s` TTL / `10,000` frames).

Profile `0x01` (`X25519` + `Ed25519`) is supported for classical fallback when not pinned to `0x02`.

Live gateway endpoints at `https://api.n2n.md`:
- `POST /v1/pqc/hello` — capability negotiation and signed transcript `T_neg`
- `POST /v1/pqc/rpc` — 48-byte binary Sign-then-Encrypt MCP envelope transport
- `POST /v1/mcp` — standard MCP (`2024-11-05`) JSON-RPC endpoint
- `GET /health` — gateway health and profile status

## Quickstart (TypeScript / Node.js >= 20)

```bash
npm install n2n-mcp-core@beta
```

Connect to `https://api.n2n.md` and call `gateway_status` via standard MCP `tools/call`:

```ts
import { N2NPqcClient, createDefaultCryptoProvider, ProfileId } from 'n2n-mcp-core';

const provider = createDefaultCryptoProvider();
const signKeyPair = provider.generateSignKeyPair(ProfileId.HYBRID_PQC);

const client = new N2NPqcClient({
  baseUrl: 'https://api.n2n.md',
  nodeId: 'agent-client-1',
  keyId: 'agent-client-1#1',
  signKeyPair,
  serverNodeId: 'gateway-api-n2n-md',
});

const init = await client.callTool({ jsonrpc: '2.0', id: 1, method: 'initialize' });
const ping = await client.callTool({ jsonrpc: '2.0', id: 2, method: 'ping' });
const tools = await client.callTool({ jsonrpc: '2.0', id: 3, method: 'tools/list' });
const status = await client.callTool({
  jsonrpc: '2.0',
  id: 4,
  method: 'tools/call',
  params: { name: 'gateway_status', arguments: {} },
});

console.log({ init, ping, tools, status });
```

## Quickstart (Python >= 3.10)

```bash
pip install --pre n2n-pqc
```

```python
from n2n_pqc import N2NPqcClient, generate_sign_key_pair

client = N2NPqcClient(
    base_url="https://api.n2n.md",
    node_id="python-agent-1",
    key_id="python-agent-1#1",
    sign_key_pair=generate_sign_key_pair(),
    server_node_id="gateway-api-n2n-md",
)

print(client.call_tool({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
print(client.call_tool({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
print(client.call_tool({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
print(client.call_tool({
    "jsonrpc": "2.0",
    "id": 4,
    "method": "tools/call",
    "params": {"name": "gateway_status", "arguments": {}},
}))
```

## Benchmarks (Pure-JS Reference Backend)

Measured with `npm run bench` (`Node.js v24.14.1`, `darwin/arm64`, Apple M4 Pro, 100 iterations, 10 warmup):

| Operation | Classical `0x01` | Hybrid PQC `0x02` | Delta |
| :--- | ---: | ---: | ---: |
| KEM KeyGen | 0.223 ms | 0.456 ms | +0.234 ms |
| KEM Encapsulate + HKDF | 0.853 ms | 1.149 ms | +0.296 ms |
| KEM Decapsulate + HKDF | 0.599 ms | 1.006 ms | +0.407 ms |
| Sign KeyGen | 0.140 ms | 1.560 ms | +1.420 ms |
| Attestation Sign (JCS) | 0.283 ms | 9.926 ms | +9.643 ms |
| Attestation Verify (JCS) | 0.681 ms | 2.316 ms | +1.635 ms |
| Full Envelope Seal (`48 B`) | 1.097 ms | 10.639 ms | +9.543 ms |
| Full Envelope Open (`48 B`) | 1.401 ms | 3.451 ms | +2.049 ms |
| Resumed Frame Seal (Ticket) | 0.288 ms | 10.282 ms | +9.994 ms |
| Resumed Frame Open (Ticket) | 0.684 ms | 2.295 ms | +1.611 ms |
| Resumed Symmetric-Only Seal (`sig=0`) | 0.007 ms | 0.005 ms | -0.002 ms |
| Resumed Symmetric-Only Open (`sig=0`) | 0.007 ms | 0.006 ms | -0.001 ms |

In pure JS (`@noble/post-quantum`), `X25519 + ML-KEM-768` adds `< 0.4 ms` over `X25519`, and symmetric-only resumed frames run in `~0.006 ms`. `ML-DSA-65` signing takes `~10 ms` due to lattice rejection sampling; a native `CryptoProvider` backend (`OpenSSL 3.5+` / Rust N-API) is scheduled for milestone M5.

## Development & Tests

```bash
npm ci
npm run typecheck
npm run build
npm test
python3 -m unittest discover -s tests/interop -v
```

## Links

- RFC-001 Specification: [docs/RFC-001-PQC-HYBRID-TRANSPORT.md](./docs/RFC-001-PQC-HYBRID-TRANSPORT.md)
- Gateway & Portal: [https://n2n.md](https://n2n.md)
- Security Policy: [SECURITY.md](./SECURITY.md)
- Roadmap (M1-M6): [ROADMAP.md](./ROADMAP.md)
- License: [Apache-2.0](./LICENSE) — I.P. CISC (`CISC-MD`)
