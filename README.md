# n2n-mcp-core

**Crypto-Agile Hybrid Post-Quantum Cryptography (PQC) core for N2N B2A and Model Context Protocol (MCP) transports.**

![License](https://img.shields.io/badge/License-Apache--2.0-green) ![CI](https://github.com/CISC-MD/n2n-mcp-core/actions/workflows/ci.yml/badge.svg) ![Node](https://img.shields.io/badge/Node-%3E%3D20.0.0-blue) ![Standards](https://img.shields.io/badge/NIST-FIPS%20203%20%2F%20204-purple)

`n2n-mcp-core` is the open-source reference implementation of [RFC-001: PQC Hybrid Transport](./docs/RFC-001-PQC-HYBRID-TRANSPORT.md), stewarded by non-profit **I.P. CISC (`CISC-MD`)** under the **Apache-2.0** license. It protects autonomous AI agent pipelines and Business-to-Agent (B2A) node-to-node exchanges against *Harvest Now, Decrypt Later (HNDL)* attacks, downgrade attacks, and MCP payload malleability.

---

## Key Features

- **Crypto-Agile Profiles (`crypto_profile_id`):**
  - `0x01` Classical: `X25519` + `Ed25519`
  - `0x02` Hybrid PQC: `X25519 + ML-KEM-768` (NIST FIPS 203) & `Ed25519 + ML-DSA-65` (NIST FIPS 204)
- **48-Byte Sign-then-Encrypt Binary Envelope:** Header authenticated as AES-256-GCM AAD, binding `version`, `profile`, `flags`, `session_id`, `nonce`, `timestamp_ms`, `payload_len`, `kem_ct_len`, and `sig_len`.
- **Downgrade-Resistant Handshake (`NegotiationGuard`):** Monotonic per-peer profile pinning (`0x02` cannot be downgraded to `0x01`), transcript-bound `T_neg` verification, and uniform JSON-RPC 2.0 error codes (`-32041` to `-32046`).
- **Strict Conjunctive Dual Attestation:** Deterministic `RFC 8785` (JCS) canonicalization. Under Profile `0x02`, a payload is accepted **only** if both `Ed25519` and `ML-DSA-65` verify unconditionally.
- **Stateless Resumed Frame Derivation:** Per-nonce key derivation from `kTicket` (`HKDF-SHA3-256`) with replay protection (`ReplayCache` / pluggable `ReplayStore`), clock-skew enforcement (`±30 s`), and session budgets (`900 s` / `10,000` frames).
- **Modular `CryptoProvider` Interface:** Ships with `NobleCryptoProvider` (`@noble/post-quantum`, `@noble/curves`, `@noble/hashes`, zero native build deps) ready for a native backend (`OpenSSL 3.5+` / Rust N-API) in **M5**.

---

## Quickstart

Requires **Node.js >= 20.0.0** (CI verifies Node 20, 22, and 24).

```bash
npm ci
npm run typecheck
npm run build
npm test
npm run bench
```

### Minimal Usage

```ts
import { randomBytes } from 'node:crypto';
import {
  canonicalizeJcs,
  createDefaultCryptoProvider,
  Direction,
  Flags,
  makeNonce,
  openEnvelope,
  parseEnvelopeHeader,
  ProfileId,
  sealEnvelope,
} from './src/index.ts'; // or 'n2n-mcp-core' after build

const provider = createDefaultCryptoProvider();
const profile = ProfileId.HYBRID_PQC;
const sessionId = randomBytes(16);
const nowMs = Date.now();

const peerKem = provider.generateKemKeyPair(profile);
const nodeSign = provider.generateSignKeyPair(profile);
const ctx = {
  profile,
  sessionId,
  senderNodeId: 'node-a',
  receiverNodeId: 'node-b',
  transcriptHash: randomBytes(32),
};

const payload = canonicalizeJcs({ jsonrpc: '2.0', id: 1, method: 'tools/call' });
const meta = {
  profile,
  canonicalizationId: 0x01 as const,
  sessionId,
  timestampMs: nowMs,
  keyId: 'node-a#1',
  receiverNodeId: 'node-b',
};

const { ciphertext, session } = provider.encapsulateSession(peerKem.publicKey, ctx, nowMs);
const signature = provider.signAttestation(payload, meta, nodeSign);
const frame = sealEnvelope({
  profile,
  flags: Flags.NONE,
  sessionId,
  nonce: makeNonce(Direction.TX, 1n),
  timestampMs: nowMs,
  aeadKey: session.kTx,
  canonicalPayload: payload,
  signature,
  kemCiphertext: ciphertext,
});

const parsed = parseEnvelopeHeader(frame, nowMs);
const recvSession = provider.decapsulateSession(parsed.kemCiphertext, peerKem, ctx, nowMs);
const opened = openEnvelope(parsed, recvSession.kTx);
const ok = provider.verifyAttestation(opened.canonicalPayload, opened.signature, meta, nodeSign.publicKey);
console.log({ ok });
```

---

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
| Full Envelope Seal (48B) | 1.097 ms | 10.639 ms | +9.543 ms |
| Full Envelope Open (48B) | 1.401 ms | 3.451 ms | +2.049 ms |
| Resumed Frame Seal (Ticket) | 0.288 ms | 10.282 ms | +9.994 ms |
| Resumed Frame Open (Ticket) | 0.684 ms | 2.295 ms | +1.611 ms |
| **Resumed Symmetric-Only Seal (AEAD, `sig=0`)** | **0.007 ms** | **0.005 ms** | **-0.002 ms** |
| **Resumed Symmetric-Only Open (AEAD, `sig=0`)** | **0.007 ms** | **0.006 ms** | **-0.001 ms** |

> **Performance Note:** On Node.js pure JS (`@noble/post-quantum`), `X25519 + ML-KEM-768` adds `< 0.4 ms` over classical `X25519`, and `Resumed Symmetric-Only` (`HKDF + AES-256-GCM`, `sig_len = 0`) runs in `~0.006 ms`. The bottleneck in pure JS is `ML-DSA-65 Sign` (`~10–11.5 ms` due to lattice rejection sampling). For high-throughput signed gateways, a native backend (`OpenSSL 3.5+` / Rust N-API) plugs into the existing `CryptoProvider` interface in milestone **M5**.

---

## Repository Structure

```text
src/
  index.ts                 # Public package entrypoint
  pqc/
    types.ts               # Constants, profile IDs, error codes (-32041..-32046), interfaces
    crypto-provider.ts     # NobleCryptoProvider (X25519, ML-KEM-768, Ed25519, ML-DSA-65, HKDF-SHA3-256, JCS)
    envelope.ts            # 48B Sign-then-Encrypt envelope, AES-256-GCM AAD, ReplayCache
    handshake.ts           # NegotiationGuard (downgrade-resistant HELLO / HELLO_ACK)
    index.ts               # Module exports & createDefaultCryptoProvider()
tests/
  pqc.test.ts              # Wire size budget, round-trip, JCS determinism, negative security tests
benchmarks/
  pqc_core_bench.ts        # Classical vs Hybrid PQC vs Symmetric-Only microbenchmark
docs/
  RFC-001-PQC-HYBRID-TRANSPORT.md
```

---

## Specifications, Security & Governance

- **RFC Specification:** [docs/RFC-001-PQC-HYBRID-TRANSPORT.md](./docs/RFC-001-PQC-HYBRID-TRANSPORT.md)
- **Public PQC Architecture Overview:** [https://n2n.md/pqc](https://n2n.md/pqc)
- **Security & Disclosure Policy:** [SECURITY.md](./SECURITY.md)
- **2027 Engineering Roadmap (M1–M6):** [ROADMAP.md](./ROADMAP.md)
- **Companion CBOM Auditor:** [CISC-MD/cbom-mcp-auditor](https://github.com/CISC-MD/cbom-mcp-auditor)
- **License:** [Apache-2.0](./LICENSE) — stewarded by **I.P. CISC (`CISC-MD`)**.
