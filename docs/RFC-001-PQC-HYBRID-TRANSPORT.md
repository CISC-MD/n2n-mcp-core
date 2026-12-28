# RFC-001: Post-Quantum Cryptography (PQC) Hybrid Transport & Dual Attestation for N2N/MCP

```text
Document ID:     RFC-001
Category:        Standards Track
MCP Version:     2024-11-05
Status:          Implemented Reference Draft (v2.0.0-beta.1)
Date:            December 2026
Author:          Pavel Berezovschi, I.P. CISC
Repository:      https://github.com/CISC-MD/n2n-mcp-core
Web Reference:   https://n2n.md
Live Gateway:    https://api.n2n.md
License:         Apache-2.0 (see ../LICENSE)
```

---

## 1. Abstract

This document specifies the **Post-Quantum Cryptography (PQC) Hybrid Transport and Dual Attestation** extension for the Node-to-Node (N2N) Protocol and Model Context Protocol (MCP) message exchange. It introduces a Crypto-Agility envelope header (`crypto_profile_id`), a domain-separated Hybrid Key Encapsulation Mechanism (KEM) combiner pairing `X25519` with NIST FIPS 203 `ML-KEM-768` via `HKDF-SHA3-256`, and a deterministic dual digital signature format pairing `Ed25519` with NIST FIPS 204 `ML-DSA-65` over RFC 8785 JSON Canonicalization Scheme (JCS) or RFC 8949 deterministic CBOR payloads.

This specification defines authenticated Quantum-Resistant hybrid primitives designed to defend autonomous AI agent pipelines, B2A gateways, and edge nodes against *Harvest Now, Decrypt Later (HNDL)* adversaries and future cryptanalytic compromise of classical elliptic-curve assumptions.

---

## 2. Conventions and Terminology

The key words **"MUST"**, **"MUST NOT"**, **"REQUIRED"**, **"SHALL"**, **"SHALL NOT"**, **"SHOULD"**, **"SHOULD NOT"**, **"RECOMMENDED"**, **"NOT RECOMMENDED"**, **"MAY"**, and **"OPTIONAL"** in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

- **Post-Quantum Cryptography (PQC):** Cryptographic algorithms standardized to resist attacks by both classical computers and Cryptographically Relevant Quantum Computers (CRQCs), specifically NIST FIPS 203 (`ML-KEM`) and NIST FIPS 204 (`ML-DSA`).
- **Quantum-Resistant:** Providing computational security guarantees against known quantum algorithms (e.g., Shor's algorithm and Grover's algorithm) at NIST Security Category 3 or higher.
- **Crypto-Agility:** The architectural ability to negotiate, select, and migrate between cryptographic profiles via explicit wire identifiers (`crypto_profile_id`) without altering upper-layer N2N routing or MCP JSON-RPC 2.0 semantics.
- **Hybrid Construction:** A cryptographic scheme combining a classical primitive (`X25519` or `Ed25519`) with a Post-Quantum Cryptography (PQC) primitive (`ML-KEM-768` or `ML-DSA-65`) such that security holds as long as at least one component remains unbroken.
- **Initiator / Responder / Gateway:** An **Initiator** is an MCP (`2024-11-05`) client or autonomous agent (`N2NPqcClient`) initiating a hybrid PQC session; a **Responder** is an MCP server or edge node (`N2NPqcServer`); the **Gateway** (`https://api.n2n.md`) exposes `/v1/pqc/hello`, `/v1/pqc/rpc`, `/v1/mcp`, and `/health`.

---

## 3. Crypto-Agility Envelope Header & Profile Registry

### 3.1 Cryptographic Profile Registry (`crypto_profile_id`)

Every N2N transport envelope and attested MCP payload MUST carry an explicit 1-byte `crypto_profile_id` (serialized as an unsigned integer `1`/`2` in binary/CBOR or hex string `"0x01"`/`"0x02"` in JSON envelopes).

| `crypto_profile_id` | Profile Name | Key Encapsulation (KEM) | Key Derivation / Combiner | AEAD Cipher | Signature Suite | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `0x01` | Classical Baseline | `X25519` (RFC 7748) | `HKDF-SHA3-256` | `AES-256-GCM` | `Ed25519` (RFC 8032) | Legacy / Interop |
| `0x02` | Hybrid PQC | `X25519 + ML-KEM-768` (FIPS 203) | `HKDF-SHA3-256` | `AES-256-GCM` | `Ed25519 + ML-DSA-65` (FIPS 204) | **RECOMMENDED** |
| `0x03`–`0xEF` | Reserved | — | — | — | — | Reserved for CISC Registry |
| `0xF0`–`0xFF` | Experimental | — | — | — | — | Private Use Only (MUST NOT route on public gateways) |

Implementations supporting RFC-001 MUST implement both `0x01` and `0x02` and SHOULD default to `0x02` for all newly provisioned Edge Nodes and MCP Hosts.

### 3.2 N2N Binary Envelope Header Wire Format

When transmitting over binary streams (CBOR / Cap'n Proto / raw framing), the N2N cryptographic envelope begins with a fixed 48-byte header followed by variable-length cryptographic and payload fields (all multi-byte integers in big-endian network byte order):

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    version    |crypto_profile |     flags     |   reserved    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                        session_id (16 B)                      +
|                     (UUIDv4 or Key Fingerprint)               |
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                         nonce (12 B)                          +
|                       (AEAD 96-bit IV)                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       timestamp_ms (8 B)                      |
|                    (UTC Epoch Milliseconds)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        payload_len (4 B)                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         kem_ct_len (2 B)      |          sig_len (2 B)        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   kem_ciphertext (kem_ct_len B)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   AEAD(canonical_payload || signature) + 16B GCM auth tag     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**Sign-then-Encrypt Composition:**
For binary envelopes, the signature (`sig_len` bytes) is embedded inside the `AES-256-GCM` plaintext buffer rather than appended in cleartext:
```text
inner_plaintext = canonical_payload || signature
ciphertext_with_tag = AES-256-GCM-Seal(key, nonce, inner_plaintext, AAD = header_48B)
```
On decryption, receivers split `inner_plaintext` at `plain.length - sig_len` and verify the signature over `canonical_payload`. Placing the signature inside the AEAD envelope prevents traffic-analysis fingerprinting of signature structure and binds signature confidentiality to the session key.

**Header Field Semantics:**
- `version` (uint8): MUST be `0x02` for RFC-001 envelopes.
- `crypto_profile_id` (uint8): `0x01` (Classical) or `0x02` (Hybrid PQC).
- `flags` (uint8 bitmask):
  - Bit 0 (`0x01`): `DETACHED_SIG` — signature transmitted out-of-band (e.g., HTTP headers).
  - Bit 1 (`0x02`): `CBOR_PAYLOAD` — plaintext payload is RFC 8949 deterministic CBOR (unset = RFC 8785 JCS JSON).
  - Bit 2 (`0x04`): `SESSION_TICKET` — session resumption active (`kem_ct_len` MUST be `0`).
  - Bit 3 (`0x08`): `FRAGMENTED` — **Deferred / Optional post-v2.0** (out-of-scope for v2.0; stream transports handle segmentation).
  - Bits 4–7: MUST be `0` and ignored on receipt unless defined by a future RFC.
- `reserved` (uint8): MUST be `0x00`.
- `session_id` (16 bytes): Unique session or key identifier.
- `nonce` (12 bytes): Unique per-message `AES-256-GCM` initialization vector formatted as `dir (1 B) || salt (3 B) || seq_n (8 B big-endian)` where `dir = 0x01` (Initiator -> Responder) or `0x02` (Responder -> Initiator). MUST NOT repeat under the same derived traffic key.
- `timestamp_ms` (uint64): Sender UTC wall-clock time in milliseconds. Receivers SHOULD reject envelopes outside a configurable skew window (default: `+/- 30,000 ms`, error `-32043`).
- `payload_len` (uint32): Byte length of `AEAD(canonical_payload || signature)` plus its 16-byte `AES-256-GCM` authentication tag.
- `kem_ct_len` (uint16): Byte length of `kem_ciphertext` (`32` for `0x01`, `1120` for `0x02`, or `0` when `SESSION_TICKET` is set).
- `sig_len` (uint16): Byte length of embedded `signature` (`64` for `0x01`, `3373` for `0x02`, or `0` when `DETACHED_SIG` is set).

The entire 48-byte fixed header (`version` through `sig_len`) MUST be supplied as Additional Authenticated Data (AAD) to `AES-256-GCM`, cryptographically binding `crypto_profile_id`, `flags`, `session_id`, and `timestamp_ms` to the ciphertext.

### 3.3 Downgrade Protection via Signed Capability Negotiation

Active network attackers (including a compromised transit router or MITM proxy) may attempt to strip `0x02` from handshake offers to force peers onto Classical `0x01`. N2N prevents downgrade attacks through three mandatory mechanisms:

1. **Manifest Policy Pinning:** During capability negotiation (`POST /v1/pqc/hello`) and peer manifest pinning (`ManifestPinStore`), each node exchanges `supportedProfiles` (ordered preference list, e.g., `[2, 1]`), `minProfile`, and its hybrid signing public key, pinned per `nodeId` under `node:metadata:${nodeId}` in Redis.
2. **Signed Negotiation Transcript:** During session establishment (`HELLO` / `HELLO_ACK`), both peers exchange ephemeral nonces and capability lists. Both peers compute:
   ```text
   T_neg = SHA3-256(
       "N2N-CAP-NEG-v1" || 0x00 ||
       canonical(initiator_hello) ||
       canonical(responder_hello) ||
       selected_profile_id
   )
   ```
   The initiator MUST compute `T_neg` strictly from its own **locally transmitted** `local_initiator_hello` (never from an echoed copy returned by the peer or an intermediary). The responder MUST sign `T_neg` using the signature suite of `selected_profile_id`.
   **First-Contact & Monotonic Pinning Policy:** Once a peer `node_id` is observed or registered with `0x02` (`Hybrid PQC`), the node's pinned minimum profile monotonically advances to `0x02` and MUST NOT be downgraded back to `0x01`. If the initiator observes that the responder's pinned manifest advertises `0x02` (`ML-DSA-65`) but the responder selects `0x01`, or if `T_neg` verification fails against `local_initiator_hello`, the initiator MUST immediately abort the handshake with JSON-RPC error code `-32041` (`ERR_CRYPTO_DOWNGRADE_DETECTED`).
3. **Header-Bound Authentication:** Because `crypto_profile_id` is included both in the AEAD AAD and in the domain-separated signing input (Section 5.2), any post-negotiation mutation of `crypto_profile_id` causes deterministic verification failure.

---

## 4. Hybrid KEM Combiner Specification (`X25519 + ML-KEM-768`)

### 4.1 Component Primitives and Encoding

For `crypto_profile_id = 0x02`, key encapsulation combines:
- **Classical Component:** `X25519` Diffie-Hellman [RFC7748] (32-byte public key, 32-byte ephemeral ciphertext, 32-byte shared secret `ss_x25519`).
- **PQC Component:** `ML-KEM-768` [FIPS203] (1,184-byte encapsulation key, 1,088-byte ciphertext, 32-byte shared secret `ss_mlkem768`).

Wire concatenations are fixed-order, length-unambiguous byte strings:
- `pk_hybrid = pk_x25519 (32 B) || pk_mlkem768 (1184 B)` — Total: **1,216 bytes**
- `ct_hybrid = ct_x25519 (32 B) || ct_mlkem768 (1088 B)` — Total: **1,120 bytes**

Before invoking the combiner, implementations MUST verify that `ss_x25519` is NOT the all-zero 32-byte array (low-order point check per RFC 7748 Section 6.1). If `ss_x25519 == 0^32`, decapsulation MUST fail immediately.

### 4.2 HKDF-SHA3-256 Combiner Construction

The hybrid shared secret is derived using RFC 5869 HKDF instantiated with **HMAC-SHA3-256** [FIPS202] (`HKDF-SHA3-256`):

```text
IKM  = ss_x25519 || ss_mlkem768                        // 64 bytes

salt = SHA3-256(
           ct_x25519 || ct_mlkem768 ||
           pk_x25519 || pk_mlkem768
       )                                               // 32 bytes

PRK  = HKDF-Extract-SHA3-256(salt = salt, IKM = IKM)   // 32 bytes

info = "N2N-PQC-HYBRID-KEM-v1" || 0x00 ||
       uint8(crypto_profile_id) ||
       session_id (16 B) ||
       uint16_be(len(sender_node_id))   || utf8(sender_node_id) ||
       uint16_be(len(receiver_node_id)) || utf8(receiver_node_id) ||
       transcript_hash (32 B)

OKM  = HKDF-Expand-SHA3-256(PRK = PRK, info = info, L = 96)
```

The 96-byte `OKM` is partitioned into three independent 32-byte symmetric keys:
- `k_tx = OKM[0..31]` — Initiator-to-Responder `AES-256-GCM` traffic key.
- `k_rx = OKM[32..63]` — Responder-to-Initiator `AES-256-GCM` traffic key.
- `k_ticket = OKM[64..95]` — Session-ticket root key for **stateless per-nonce frame key derivation**:
  ```text
  k_msg = HKDF-Expand-SHA3-256(
      k_ticket,
      "N2N-MSG-KEY-v1" || 0x00 || session_id (16 B) || uint8(dir) || nonce (12 B),
      32
  )
  ```
  This eliminates mutable per-message ratchet state and locking races across parallel stateless workers while preserving per-frame key isolation and replay protection via `(session_id, nonce)` uniqueness with `NX` TTL caches.

**WebCrypto Implementation Caveat:** The W3C Web Cryptography API (`SubtleCrypto`) does not natively standardize `SHA3-256` across all runtimes. Implementations MUST use a FIPS 202-compliant `SHA3-256` library (e.g., `@noble/hashes/sha3.js` in Node.js/TypeScript or OpenSSL 3.5+ / RustCrypto `sha3`) rather than falling back to `SHA-256`.

Binding `ct_x25519`, `ct_mlkem768`, `pk_x25519`, and `pk_mlkem768` into `salt` ensures IND-CCA2 preservation (preventing ciphertext re-encapsulation or substitution attacks), while binding `sender_node_id`, `receiver_node_id`, `session_id`, and `transcript_hash` into `info` prevents cross-protocol and cross-session key confusion.

For `crypto_profile_id = 0x01` (Classical), the exact same `HKDF-SHA3-256` derivation is used with `IKM = ss_x25519` (32 bytes) and `salt = SHA3-256(ct_x25519 || pk_x25519)`.

---

## 5. Dual Canonical Signature Format for MCP Payloads

### 5.1 Payload Canonicalization

To prevent signature malleability across heterogeneous JSON/CBOR serializers in multi-language MCP clients and Edge Nodes:
- **JSON Payloads (Default):** All MCP (`2024-11-05`) JSON-RPC 2.0 objects (`initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/read`, and responses) and capability negotiation transcripts (`POST /v1/pqc/hello`) MUST be canonicalized strictly according to **RFC 8785 (JSON Canonicalization Scheme — JCS)** before signing and verification. Keys are sorted lexicographically by UTF-16 code units, numbers use ECMAScript deterministic formatting, and insignificant whitespace is removed.
- **CBOR Payloads (Binary Mode):** When `flags & 0x02` (`CBOR_PAYLOAD`) is set, payloads MUST be encoded using **RFC 8949 Section 4.2 Core Deterministic Encoding**.

### 5.2 Domain-Separated Signing Input

Signers MUST NOT sign raw payload bytes directly. Instead, both signature algorithms operate over the domain-separated message digest structure `M_sig`:

```text
payload_digest = SHA3-256(canonical_payload_bytes)     // 32 bytes

M_sig = "N2N-MCP-ATTEST-v1" || 0x00 ||
        uint8(crypto_profile_id) ||
        uint8(canonicalization_id) ||                  // 0x01 = RFC8785-JCS, 0x02 = RFC8949-CBOR
        session_id (16 B) ||
        uint64_be(timestamp_ms) ||
        uint16_be(len(key_id)) || utf8(key_id) ||
        uint16_be(len(receiver_node_id)) || utf8(receiver_node_id) ||
        payload_digest (32 B)
```

Binding `session_id` and `receiver_node_id` into `M_sig` prevents cross-session and cross-recipient forwarding of validly signed `tool_result` or `tools/call` attestations.

- Under `0x01` (Classical): `sig = Ed25519.Sign(sk_ed25519, M_sig)` (64 bytes).
- Under `0x02` (Hybrid PQC):
  - `sig_ed25519 = Ed25519.Sign(sk_ed25519, M_sig)` (64 bytes)
  - `sig_mldsa65 = ML-DSA-65.Sign(sk_mldsa65, M_sig)` (3,309 bytes, **pure FIPS 204 ML-DSA-65 strictly with empty context `ctx = ""`** over `M_sig` for deterministic cross-library interoperability).
  - Binary concatenation: `sig_hybrid = sig_ed25519 (64 B) || sig_mldsa65 (3309 B)` — Total: **3,373 bytes**.

### 5.3 Embedded and Detached Wire Encodings

**Embedded JSON Attestation Envelope (MCP over HTTP/JSON-RPC):**

```json
{
  "n2n_version": "2.0",
  "crypto_profile_id": "0x02",
  "canonicalization": "RFC8785-JCS",
  "key_id": "node-edge-01#2027-q1",
  "timestamp_ms": 1799366400000,
  "payload": {
    "jsonrpc": "2.0",
    "id": "req-8e4f1a2b-cd3e-4f3a-af5b-8f9a0b1c2d3e",
    "method": "tools/call",
    "params": {
      "targetNode": "node-target-alpha-99",
      "name": "verify_invoice",
      "arguments": { "invoice_id": "INV-2027-0042" }
    }
  },
  "signature": {
    "ed25519": "<base64url-encoded 64-byte Ed25519 signature>",
    "mldsa65": "<base64url-encoded 3309-byte ML-DSA-65 signature>"
  }
}
```

**Detached HTTP / SSE Header Mode (`flags & 0x01`):**
When payloads are streamed over existing MCP HTTP/SSE transports without altering the JSON-RPC body, signatures MAY be attached as HTTP headers:
- `X-N2N-Crypto-Profile: 0x02`
- `X-N2N-Canonicalization: RFC8785-JCS`
- `X-N2N-Key-Id: node-edge-01#2027-q1`
- `X-N2N-Timestamp-Ms: 1799366400000`
- `X-N2N-Sig-Ed25519: <base64url>`
- `X-N2N-Sig-MLDSA65: <base64url>`

### 5.4 Strict Conjunctive Verification Rule

Under `crypto_profile_id = 0x02`, signature verification is **strictly conjunctive**:

```text
valid_ed25519 = Ed25519.Verify(pk_ed25519, M_sig, sig_ed25519)
valid_mldsa65 = ML-DSA-65.Verify(pk_mldsa65, M_sig, sig_mldsa65)

is_valid = (valid_ed25519 == true) AND (valid_mldsa65 == true)
```

A packet, MCP tool call, or registry manifest is considered valid **ONLY IF BOTH `Ed25519` AND `ML-DSA-65` verify**.
- If `sig_ed25519` is missing, malformed, or fails verification, the verifier MUST reject the packet.
- If `sig_mldsa65` is missing, malformed, or fails verification, the verifier MUST reject the packet.
- Verifiers MUST return a uniform rejection error (`-32042`, `ERR_SIGNATURE_INVALID`) to external callers without exposing which component failed, preventing partial-oracle probing.

---

## 6. Wire Size Budget, Fragmentation & Session-Ticket Caching

### 6.1 Cryptographic Wire Size Budget

Hybrid Post-Quantum Cryptography (PQC) introduces deterministic byte expansion compared to classical elliptic-curve suites:

| Artifact | Classical (`0x01`) | Hybrid PQC (`0x02`) | Delta (Bytes) | Encoding Notes |
| :--- | ---: | ---: | ---: | :--- |
| KEM Public Key | 32 B | 1,216 B | +1,184 B | `32 B (X25519) + 1,184 B (ML-KEM-768)` |
| KEM Ciphertext | 32 B | 1,120 B | +1,088 B | `32 B (X25519) + 1,088 B (ML-KEM-768)` |
| Signing Public Key | 32 B | 1,984 B | +1,952 B | `32 B (Ed25519) + 1,952 B (ML-DSA-65)` |
| Signature | 64 B | 3,373 B | +3,309 B | `64 B (Ed25519) + 3,309 B (ML-DSA-65)` |
| Envelope Header + AEAD Tag | 64 B | 64 B | 0 B | 48 B fixed header + 16 B GCM tag |
| **Full Handshake Frame Overhead** | **160 B** | **4,557 B** | **+4,397 B** | Binary mode (`base64url` adds ~33%) |
| **Resumed Session Frame (Ticket)** | **128 B** | **3,437 B** | **+3,309 B** | `kem_ct_len = 0` (dual sig retained) |
| **Resumed Symmetric-Only Frame** | **64 B** | **64 B** | **0 B** | Inside authenticated AEAD tunnel |

### 6.2 MTU & Fragmentation Strategy

A full `0x02` handshake frame (4,557 bytes binary; ~6.1 KiB base64url JSON) exceeds standard Ethernet MTU (1,500 bytes) and typical UDP/QUIC initial datagram budgets (1,200 bytes):

1. **Stream Transports (HTTP/2, HTTP/3, SSE, WebSocket over TLS):** The N2N Gateway (`api.n2n.md`) relies on underlying stream segmentation. Gateways MUST configure HTTP header buffer limits to at least `16 KiB` when `DETACHED_SIG` headers (`X-N2N-Sig-MLDSA65` is ~4,412 ASCII chars in base64url) are enabled. High-throughput A2A streams SHOULD negotiate CBOR binary framing (`flags & 0x02`) to eliminate the ~33% base64url expansion.
2. **Datagram / UDP Fragmentation (`flags & 0x08`) — *Deferred / Optional post-v2.0*:** Manual application-layer UDP fragmentation (12-byte fragment descriptor, `1,200 B` chunking) is out-of-scope for `v2.0` because N2N/MCP operates over HTTP/2, SSE, and WebSocket stream transports.

### 6.3 Session-Ticket Caching for Low MCP Latency

Performing a full `X25519 + ML-KEM-768` encapsulation on every MCP `tools/call` degrades tail latency and inflates bandwidth. To preserve sub-millisecond transport overhead during multi-turn AI agent sessions:

1. **Stateless Per-Nonce Session-Ticket Resumption (`flags & 0x04`):**
   - After an initial `0x02` handshake establishes `(session_id, k_tx, k_rx, k_ticket)`, both peers cache the immutable session record in memory or Redis (`n2n:session:${session_id}`).
   - Subsequent MCP frames omit `kem_ciphertext` (`kem_ct_len = 0`) and derive a unique per-frame `AES-256-GCM` key statelessly from `k_ticket`:
     ```text
     k_msg = HKDF-Expand-SHA3-256(k_ticket, "N2N-MSG-KEY-v1\0" || session_id || uint8(dir) || nonce_12B, 32)
     ```
   - No mutable ratchet chain or `MAX_SKIP` window is maintained in Redis, preventing race conditions across concurrent workers. Replay protection is enforced via atomic `(session_id, nonce)` `SET NX` entries in a TTL replay cache.
   - Session tickets MUST expire after **15 minutes (`900s`)** OR **10,000 frames**, whichever occurs first (`-32046`, `ERR_SESSION_EXPIRED_OR_RESYNC`), forcing a fresh `X25519 + ML-KEM-768` re-encapsulation for Post-Compromise Security (PCS).
2. **Amortized Merkle Batch Attestation — *Deferred / Optional post-v2.0*:**
   - All `v2.0` MCP calls and results carry individual `Ed25519 + ML-DSA-65` dual signatures. Bounded Merkle batch attestation for high-frequency read-only telemetry is deferred to post-v2.0.

---

## 7. Security Considerations

### 7.1 Harvest Now, Decrypt Later (HNDL) Threat Model

Autonomous AI agent pipelines frequently transmit sensitive enterprise telemetry, PII-adjacent business state, and proprietary prompts across multi-hop B2A gateways. An adversary recording classical `X25519` ciphertexts today can store them indefinitely and retroactively decrypt them once a CRQC becomes available. By enforcing `X25519 + ML-KEM-768` (`0x02`), N2N provides immediate Quantum-Resistant confidentiality for data-in-transit while retaining classical `X25519` security as a hedge against unforeseen cryptanalytic advances in module-lattice problems.

### 7.2 Key Zeroization & Memory Hygiene

Implementations MUST minimize the lifetime of secret key material in volatile memory:
- Ephemeral `X25519` private scalars, `ML-KEM-768` decapsulation seeds, raw shared secrets (`ss_x25519`, `ss_mlkem768`), concatenated `IKM`, `PRK`, and superseded ratchet keys MUST be explicitly zeroized immediately after use (`Uint8Array.fill(0)` / `Buffer.fill(0)` in Node.js/TypeScript; `zeroize` / `OPENSSL_cleanse` / `explicit_bzero` in native bindings).
- Long-term `Ed25519` and `ML-DSA-65` signing keys SHOULD be stored in hardware-backed KMS/HSM enclaves in production enterprise gateways.

### 7.3 Side-Channel Resistance & Audited Library Reliance

Lattice-based cryptography (`ML-KEM-768`, `ML-DSA-65`) involves Number Theoretic Transforms (NTT), modular reductions, and rejection sampling that are susceptible to timing and cache side-channel attacks if implemented naively.
- Implementations MUST NOT hand-roll finite-field arithmetic, NTT, or elliptic-curve math.
- Implementations MUST rely exclusively on ACVP-validated NIST FIPS 203/204 libraries (`@noble/post-quantum` in TypeScript/Node.js `n2n-mcp-core@2.0.0-beta.1`; `cryptography` on OpenSSL 3.5+ in Python `n2n-pqc==2.0.0b1`), behind a modular `CryptoProvider` interface supporting native backends.

### 7.4 Replay Protection & Regulatory Alignment

Receivers MUST track `(session_id, nonce)` uniqueness and reject out-of-window `timestamp_ms` values to prevent replay attacks. This specification aligns N2N transport security with:
- **EU NIS2 Directive (EU 2022/2555)** cryptographic risk-management requirements;
- **European Commission Recommendation (EU) 2024/1101** on a Coordinated Implementation Roadmap for the transition to Post-Quantum Cryptography;
- **GDPR Article 5(1)(f)** integrity and confidentiality mandates and **Republic of Moldova Law No. 195/2024** on Personal Data Protection.

### 7.5 JSON-RPC 2.0 Error Code Registry

| Code | Symbol | Condition |
| ---: | :--- | :--- |
| `-32041` | `ERR_CRYPTO_DOWNGRADE_DETECTED` | Downgrade attempt (`0x02 -> 0x01`) for pinned node or `T_neg` mismatch against local `initiator_hello`. |
| `-32042` | `ERR_SIGNATURE_INVALID` | Uniform failure for invalid `Ed25519`/`ML-DSA-65` signature, malformed header, or AEAD AAD authentication failure. |
| `-32043` | `ERR_TIMESTAMP_SKEW` | Envelope `timestamp_ms` outside the permitted skew window (`+/- 30,000 ms`). |
| `-32044` | `ERR_KEM_DECAPSULATION_FAILED` | Invalid KEM key/ciphertext length or low-order `X25519` point (`ss_x25519 == 0^32`). |
| `-32045` | `ERR_REPLAY_DETECTED` | Duplicate `(session_id, nonce)` pair observed within the active replay cache TTL. |
| `-32046` | `ERR_SESSION_EXPIRED_OR_RESYNC` | Session ticket exceeded `900s` max age or `10,000` frames; fresh hybrid KEM encapsulation required. |

---

## 8. References

### 8.1 Normative References

- **[FIPS202]** NIST, "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions", FIPS PUB 202, August 2015.
- **[FIPS203]** NIST, "Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)", FIPS PUB 203, August 2024.
- **[FIPS204]** NIST, "Module-Lattice-Based Digital Signature Standard (ML-DSA)", FIPS PUB 204, August 2024.
- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC5869]** Krawczyk, H. and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)", RFC 5869, May 2010.
- **[RFC7748]** Langley, A., Hamburg, M., and S. Turner, "Elliptic Curves for Security", RFC 7748, January 2016.
- **[RFC8032]** Josefsson, S. and I. Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)", RFC 8032, January 2017.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
- **[RFC8785]** Rundgren, A., Jordan, B., and S. Erdtman, "JSON Canonicalization Scheme (JCS)", RFC 8785, June 2020.
- **[RFC8949]** Bormann, C. and P. Hoffman, "Concise Binary Object Representation (CBOR)", STD 94, RFC 8949, December 2020.

### 8.2 Informative References

- **[MCP-2024-11-05]** Model Context Protocol Specification, Revision `2024-11-05` (`https://spec.modelcontextprotocol.io/specification/2024-11-05/`).
- **[EC-PQC-2024]** European Commission, "Recommendation (EU) 2024/1101 on a Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography", April 2024.
