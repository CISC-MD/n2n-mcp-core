# Security Policy

## Supported Versions & Cryptographic Profiles

The `n2n-mcp-core` project maintains active security support for the following protocol generations and cryptographic profiles (defined in [docs/RFC-001-PQC-HYBRID-TRANSPORT.md](./docs/RFC-001-PQC-HYBRID-TRANSPORT.md)):

| Version / Profile | Cryptographic Suite | Security Support Status |
| :--- | :--- | :--- |
| **v2.x — Profile `0x02` (Hybrid PQC)** | `X25519 + ML-KEM-768` (FIPS 203), `Ed25519 + ML-DSA-65` (FIPS 204), `AES-256-GCM` | **Active (Default in `n2n-mcp-core@2.0.0-beta.1` & `n2n-pqc==2.0.0b1`, live on `https://api.n2n.md`)** |
| **v2.x — Profile `0x01` (Classical)** | `X25519`, `Ed25519`, `AES-256-GCM` | **Supported (Classical Interop when not pinned to `0x02`)** |

---

## Reporting a Vulnerability (Coordinated Vulnerability Disclosure)

We take the security of N2N protocol implementations, cryptographic combiners, and MCP attestation pipelines seriously. **Please do NOT open public GitHub issues for suspected security vulnerabilities.**

### Reporting Channels

1. **GitHub Security Advisories (Preferred):** Submit a private report via [GitHub Security Advisories](https://github.com/CISC-MD/n2n-mcp-core/security/advisories/new).
2. **Encrypted Email:** Send a report to `security@n2n.md` with the subject prefix `[N2N-SECURITY]`.

### What to Include
- Affected component, file path, or `crypto_profile_id` (`0x01` / `0x02`).
- Step-by-step reproduction instructions, proof-of-concept payload, or failing test vector.
- Assessment of security impact (e.g., downgrade bypass, signature verification bypass, timing side-channel, key leakage, or DoS).

### Response & Disclosure SLA
- **Acknowledgement:** Within **48 hours** of receipt.
- **Initial Triage & Severity Rating (CVSS v3.1 / v4.0):** Within **5 business days**.
- **Patch & Coordinated Disclosure:** Target remediation within **30 days** for Critical/High findings and **90 days** standard coordinated disclosure window.
- **Safe Harbor:** Good-faith security researchers adhering to this policy will not face legal action from I.P. CISC or project maintainers for authorized testing against local or designated test instances.

---

## Post-Quantum Cryptography (PQC) Threat Model

`n2n-mcp-core` is designed for Zero-Trust autonomous AI agent and Business-to-Agent (B2A) networks operating over untrusted transit infrastructure. Our security model explicitly addresses:

1. **Harvest Now, Decrypt Later (HNDL):** Passive adversaries capturing encrypted N2N/MCP traffic today for future decryption by a Cryptographically Relevant Quantum Computer (CRQC). Mitigated by hybrid `X25519 + ML-KEM-768` key encapsulation with `HKDF-SHA3-256` transcript binding.
2. **Cryptographic Downgrade Attacks:** Active MITM adversaries attempting to strip `0x02` capabilities to force classical `0x01` handshakes. Mitigated by signed capability negotiation transcripts, manifest profile pinning, and AAD-bound `crypto_profile_id` headers.
3. **MCP Tool-Call Spoofing & Payload Malleability:** Adversaries injecting or mutating JSON-RPC 2.0 `tools/call` or `tool_result` frames. Mitigated by RFC 8785 JCS deterministic canonicalization and **strict conjunctive dual signature verification** (a frame is accepted ONLY if both `Ed25519` and `ML-DSA-65` verify).
4. **Side-Channel & Implementation Bugs:** Custom mathematical implementations are strictly prohibited in this repository. All Post-Quantum Cryptography (PQC) primitives rely on ACVP-validated NIST FIPS 203/204 libraries (`@noble/post-quantum` in TypeScript/Node.js and `cryptography` backed by OpenSSL 3.5+ in Python) behind a modular `CryptoProvider` interface, and all ephemeral shared secrets MUST be explicitly zeroized in memory immediately after derivation.

For full protocol details, see [docs/RFC-001-PQC-HYBRID-TRANSPORT.md](./docs/RFC-001-PQC-HYBRID-TRANSPORT.md), [https://n2n.md](https://n2n.md), and the live gateway at `https://api.n2n.md`.

---

## Open-Core Governance & Zero-Conflict-of-Interest Policy

To ensure long-term public trust, independent security review, and clean compliance with European public-interest research standards:

- **I.P. CISC (`CISC-MD`)** — an independent non-profit research and cybersecurity institution registered in the Republic of Moldova — acts as the steward of the open-source N2N cryptographic core (`n2n-mcp-core`), Python SDK (`n2n-pqc`), protocol RFCs, and PQC readiness/CBOM auditing tools. All open-core artifacts in this repository remain publicly auditable under the **Apache-2.0** license (see [LICENSE](./LICENSE)).
- **Entropica AI S.R.L.** — an independent commercial deep-tech SME — develops proprietary enterprise infrastructure atop the public N2N standard, including high-throughput commercial B2A gateways, KMS/HSM key orchestration, and local B2B AI deployments.

Background IP, grant-funded public deliverables, and commercial enterprise extensions are strictly segregated to prevent vendor lock-in and guarantee zero conflict of interest.
