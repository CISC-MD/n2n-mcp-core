# N2N-PQC Engineering Roadmap

This roadmap tracks the implementation of **Post-Quantum Cryptography (PQC)** hybrid transport (`X25519 + ML-KEM-768`, NIST FIPS 203), dual payload attestation (`Ed25519 + ML-DSA-65`, NIST FIPS 204), and `AES-256-GCM` framing for Model Context Protocol (MCP `2024-11-05`) in `n2n-mcp-core`, as specified in [docs/RFC-001-PQC-HYBRID-TRANSPORT.md](./docs/RFC-001-PQC-HYBRID-TRANSPORT.md) and published at [https://n2n.md](https://n2n.md).

## Open-Source Licensing Commitment

This repository is published under the **Apache License 2.0 (`Apache-2.0`)** (see [LICENSE](./LICENSE)), stewarded by **I.P. CISC (`CISC-MD`)**. All open-core milestones — including deliverables aligned with the **NLnet Open Internet Stack (OIS) Restack** program and **Horizon Europe** collaborative research tracks — are released under **Apache-2.0** with full defensive prior-art publication.

---

## Milestones (M1–M6)

### M1: Protocol Freeze & Crypto-Agility Core — Completed / Shipped
- **Scope:** RFC-001 Profile `0x01` (Classical) and Profile `0x02` (Hybrid PQC: `X25519 + ML-KEM-768`, `Ed25519 + ML-DSA-65`, `AES-256-GCM`, 48-byte binary header), `CryptoProvider` TypeScript interfaces, `HKDF-SHA3-256` hybrid KEM combiner, and deterministic RFC 8785 JCS canonicalization.
- **Delivered:** Reference specification in [docs/RFC-001-PQC-HYBRID-TRANSPORT.md](./docs/RFC-001-PQC-HYBRID-TRANSPORT.md), pure-JS `@noble/post-quantum` `CryptoProvider` implementation (`src/pqc/`), unit test suite (`tests/pqc.test.ts`), and `Classical 0x01 vs Hybrid PQC 0x02` microbenchmarks (`benchmarks/pqc_core_bench.ts`).

### M2: Hybrid Transport & Session-Ticket Caching Engine — Completed / Shipped
- **Scope:** HTTP transport (`N2NPqcServer`, `N2NPqcClient`) over `POST /v1/pqc/hello` and `POST /v1/pqc/rpc`, stateless per-nonce session-ticket resumption (`900 s` TTL / `10,000` frames), and Redis-compatible replay/session/handshake stores.
- **Delivered:** `src/pqc/transport.ts`, `src/pqc/stores.ts`, E2E HTTP transport test suite (`tests/pqc_transport_e2e.test.ts`), and live production deployment at `https://api.n2n.md` (`/v1/pqc/hello`, `/v1/pqc/rpc`, `/v1/mcp`, `/health`) serving MCP `2024-11-05`.

### M3: Dual Attestation & Downgrade-Resistant Handshake — Completed / Shipped
- **Scope:** Strict conjunctive `Ed25519 + ML-DSA-65` signature verification across MCP JSON-RPC `tools/call` and response envelopes, signed negotiation transcript (`T_neg`) computed strictly from the local `initiator_hello`, monotonic per-peer profile pinning (`0x02` cannot downgrade to `0x01`), and uniform error codes (`-32041` through `-32046`).
- **Delivered:** `NegotiationGuard`, `ManifestPinStore` (`node:metadata:${nodeId}` in Redis), `ReplayCache`, and negative mutation/downgrade/replay test coverage.

### M4: Cross-Language SDKs & Package Distribution — Completed / Shipped (Beta)
- **Scope:** Multi-language RFC-001 Profile `0x02` client distribution across TypeScript/Node.js and Python, verified for byte-for-byte JCS, `HKDF-SHA3-256`, and binary envelope interoperability.
- **Delivered:**
  - npm package: `n2n-mcp-core@2.0.0-beta.1`
  - PyPI package: `n2n-pqc==2.0.0b1` (`sdk/python/`, backed by `cryptography` on OpenSSL 3.5+ native FIPS 203/204)
  - Live Node.js <-> Python cross-language interoperability suite (`tests/interop/`, run in GitHub Actions CI)
  - CycloneDX v1.6 CBOM readiness auditing maintained in companion repository `CISC-MD/cbom-mcp-auditor`

### M5: Performance Optimization & Independent Security Review — Planned
- **Scope:** Accelerate high-throughput signed gateways and validate constant-time cryptographic hygiene against official NIST ACVP vectors.
- **Planned Deliverables:** Native `CryptoProvider` backend (`OpenSSL 3.5+` / Rust N-API) to reduce `ML-DSA-65` signing latency, RFC 8949 deterministic CBOR binary framing (`flags & 0x02`), memory zeroization audit, and external security review report.

### M6: General Availability (`v2.0.0`) & Fleet Migration Guide — Planned
- **Scope:** Production GA release of `n2n-mcp-core` and `n2n-pqc` with `0x02` Hybrid PQC enabled by default and zero-downtime upgrade paths for classical `0x01` deployments.
- **Planned Deliverables:** Tagged `v2.0.0` stable releases on npm and PyPI, `0x01 -> 0x02` migration guide, and public interoperability and benchmark report.

---

## Program Alignment Summary

| Program / Track | Scope in `n2n-mcp-core` | Status |
| :--- | :--- | :--- |
| **NLnet OIS Restack (`N2N-PQC`)** | M1–M6 open-source Hybrid PQC transport, dual attestation, cross-language SDKs, and benchmarks | M1–M4 shipped (`v2.0.0-beta.1`); M5–M6 planned |
| **Horizon Europe (`DATA-03` / `CS-ECCC-03`)** | Sovereign AI MCP (`2024-11-05`) pipelines, Crypto-Agility compliance, TRL 4 -> TRL 6 validation | Active |
| **EU NIS2 & EC Rec. (EU) 2024/1101** | HNDL mitigation, NIST FIPS 203/204 hybrid adoption, CBOM readiness | Active |
