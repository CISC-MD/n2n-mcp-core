# N2N-PQC 2027 Engineering Roadmap

This roadmap tracks the transition of `n2n-mcp-core` to **Post-Quantum Cryptography (PQC)** hybrid transport (`X25519 + ML-KEM-768`, NIST FIPS 203) and dual payload attestation (`Ed25519 + ML-DSA-65`, NIST FIPS 204), as specified in [docs/RFC-001-PQC-HYBRID-TRANSPORT.md](./docs/RFC-001-PQC-HYBRID-TRANSPORT.md) and published at [https://n2n.md/pqc](https://n2n.md/pqc).

## Open-Source Licensing Commitment

This repository is published under the permissive **Apache License 2.0 (`Apache-2.0`)** (see [LICENSE](./LICENSE)), stewarded by **I.P. Center for Innovation in Cybersecurity (I.P. CISC / `CISC-MD`)**. All 2027 open-core milestones — including deliverables developed under the **NLnet Open Internet Stack (OIS) Restack** program and **Horizon Europe** collaborative research actions — are released under **Apache-2.0** with zero proprietary lock-in and full defensive prior-art publication.

---

## 2027 Quarterly Milestones (M1–M6)

### Q1 2027 — M1: Protocol Freeze & Crypto-Agility Core
- **Scope:** Finalize `RFC-001` v1.0 wire specification (`crypto_profile_id` `0x01` Classical / `0x02` Hybrid PQC), `CryptoProvider` TypeScript interfaces, `HKDF-SHA3-256` hybrid KEM combiner, and deterministic RFC 8785 JCS canonicalization vectors.
- **Deliverables:** Frozen `RFC-001` spec, modular `CryptoProvider` reference implementation using audited NIST FIPS 203/204 libraries, unit test suite, and baseline `Classical vs Hybrid PQC` microbenchmarks.
- **Alignment:** NLnet OIS Restack M1; EU PQC Transition Roadmap foundational Crypto-Agility layer.

### Q1–Q2 2027 — M2: Hybrid Transport & Session-Ticket Caching Engine
- **Scope:** Integrate `X25519 + ML-KEM-768` (`0x02`) key encapsulation and `AES-256-GCM` AEAD framing into the N2N Gateway Switchboard and Edge Node polling/SSE channels.
- **Deliverables:** 0-RTT/1-RTT ephemeral session-ticket resumption (`15 min` / `10,000 frames` forward-secrecy rekeying), per-message symmetric ratcheting, and MTU-safe fragmentation (`<= 1,200 B` datagram chunks) for constrained links.
- **Alignment:** NLnet OIS Restack M2; low-latency MCP transport preservation.

### Q2 2027 — M3: Dual Attestation & Downgrade-Resistant Handshake
- **Scope:** Enforce `Ed25519 + ML-DSA-65` strict conjunctive verification across MCP `tools/call`, `tool_result`, N2N ACKs, and `/v1/register` manifests.
- **Deliverables:** Signed capability negotiation transcript (`T_neg`), manifest profile pinning in Dragonfly/Redis (`node:metadata:${uuid}`), uniform error handling (`ERR_CRYPTO_DOWNGRADE_DETECTED`, `ERR_SIGNATURE_INVALID`), and negative/mutation fuzz test suite.
- **Alignment:** NLnet OIS Restack M3; Horizon Europe `HORIZON-CL3-2027-02-CS-ECCC-03` Quantum-Resistant attestation baseline.

### Q3 2027 — M4: Cross-Language SDKs & CBOM Telemetry Hooks
- **Scope:** Extend `0x02` Hybrid PQC support beyond TypeScript/Node.js to Python Edge Workers and interoperable MCP servers, with native Cryptographic Bill of Materials (CBOM) observability.
- **Deliverables:** Cross-language interoperability test harness (Node.js <-> Python) validating identical JCS digests and `HKDF-SHA3-256` keys; CycloneDX v1.6 CBOM metadata export hooks for automated PQC readiness auditing.
- **Alignment:** NLnet OIS Restack M4; Horizon Europe `HORIZON-CL4-2027-04-DATA-03` sovereign AI data-pipeline interoperability.

### Q3–Q4 2027 — M5: Performance Optimization & Independent Security Review
- **Scope:** Optimize high-throughput A2A/B2A serialization and validate constant-time cryptographic hygiene against official NIST ACVP vectors.
- **Deliverables:** RFC 8949 deterministic CBOR binary framing (`flags & 0x02`) eliminating base64url overhead, optional amortized Merkle batch attestation for high-frequency telemetry, memory zeroization audit, and external security review report.
- **Alignment:** NLnet OIS Restack M5; EU NIS2 cryptographic assurance readiness.

### Q4 2027 — M6: General Availability (`v2.0.0`) & Fleet Migration Guide
- **Scope:** Production-ready release of `n2n-mcp-core` v2.0 with `0x02` Hybrid PQC enabled by default and zero-downtime upgrade paths for classical `0x01` deployments.
- **Deliverables:** Tagged `v2.0.0` release, dual-stack `0x01 -> 0x02` migration playbook, public interoperability & benchmark report, and Horizon Europe TRL 5–6 validation dossier.
- **Alignment:** NLnet OIS Restack M6; European Commission Recommendation (EU) 2024/1101 PQC transition milestones.

---

## Program Alignment Summary

| Program / Track | Target Scope in `n2n-mcp-core` | Target Window |
| :--- | :--- | :--- |
| **NLnet OIS Restack (`N2N-PQC`)** | M1–M6 open-source Hybrid PQC transport, dual attestation, cross-language SDKs, and benchmarks | Q1–Q4 2027 |
| **Horizon Europe (`DATA-03` / `CS-ECCC-03`)** | Sovereign AI MCP pipelines, Crypto-Agility compliance, TRL 4 -> TRL 6 validation | 2027–2029 |
| **EU NIS2 & EC Rec. (EU) 2024/1101** | HNDL mitigation, NIST FIPS 203/204 hybrid adoption, CBOM readiness | 2027+ |
