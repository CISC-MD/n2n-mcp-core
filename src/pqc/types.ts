/**
 * N2N-PQC v2.0 Core Types, Constants, Error Codes & Interfaces
 *
 * Implements RFC-001 v1.0.0-draft.1 constants:
 * - Profile 0x01: Classical (X25519 + Ed25519)
 * - Profile 0x02: Hybrid PQC (X25519 + ML-KEM-768, Ed25519 + ML-DSA-65)
 * - Stateless per-nonce frame key derivation (no mutable Redis ratchet)
 * - Uniform JSON-RPC 2.0 error codes (-32041..-32046)
 */

export const N2N_VERSION = 0x02;
export const HEADER_LEN = 48;
export const GCM_TAG_LEN = 16;
export const MAX_CLOCK_SKEW_MS = 30_000;
export const TICKET_MAX_AGE_MS = 900_000; // 15 minutes
export const TICKET_MAX_FRAMES = 10_000;

export const ProfileId = {
  CLASSICAL: 0x01,
  HYBRID_PQC: 0x02,
} as const;
export type CryptoProfileId = (typeof ProfileId)[keyof typeof ProfileId];

export const Flags = {
  NONE: 0x00,
  DETACHED_SIG: 0x01,
  CBOR_PAYLOAD: 0x02,
  SESSION_TICKET: 0x04,
} as const;

export const Direction = {
  TX: 1, // Initiator -> Responder
  RX: 2, // Responder -> Initiator
} as const;
export type DirectionId = (typeof Direction)[keyof typeof Direction];

export const PqcErrorCode = {
  DOWNGRADE_DETECTED: -32041,
  SIGNATURE_INVALID: -32042,
  TIMESTAMP_SKEW: -32043,
  KEM_DECAPSULATION_FAILED: -32044,
  REPLAY_DETECTED: -32045,
  SESSION_EXPIRED: -32046,
} as const;

export type PqcErrorCodeValue =
  (typeof PqcErrorCode)[keyof typeof PqcErrorCode];

export class N2NPqcError extends Error {
  public readonly code: PqcErrorCodeValue;
  public readonly symbol: string;

  constructor(code: PqcErrorCodeValue, symbol: string, message?: string) {
    super(message ?? symbol);
    this.name = 'N2NPqcError';
    this.code = code;
    this.symbol = symbol;
  }
}

export interface KemKeyPair {
  profile: CryptoProfileId;
  publicKey: Uint8Array; // 32B (0x01) | 1216B (0x02)
  secretKey: Uint8Array; // 32B (0x01) | 2432B (0x02)
}

export interface SignKeyPair {
  profile: CryptoProfileId;
  publicKey: Uint8Array; // 32B (0x01) | 1984B (0x02)
  secretKey: Uint8Array; // 32B (0x01) | 4064B (0x02)
}

export interface SessionKeys {
  sessionId: Uint8Array; // 16B
  profile: CryptoProfileId;
  kTx: Uint8Array; // 32B
  kRx: Uint8Array; // 32B
  kTicket: Uint8Array; // 32B
  createdAtMs: number;
  framesUsed: number;
}

export interface KemContext {
  profile: CryptoProfileId;
  sessionId: Uint8Array; // 16B
  senderNodeId: string;
  receiverNodeId: string;
  transcriptHash: Uint8Array; // 32B (T_neg)
}

export interface AttestMeta {
  profile: CryptoProfileId;
  canonicalizationId: 0x01 | 0x02; // 0x01 = RFC8785-JCS, 0x02 = RFC8949-CBOR
  sessionId: Uint8Array; // 16B
  timestampMs: number;
  keyId: string;
  receiverNodeId: string;
}

export interface CryptoProvider {
  readonly name: string;
  generateKemKeyPair(profile?: CryptoProfileId): KemKeyPair;
  generateSignKeyPair(profile?: CryptoProfileId): SignKeyPair;
  encapsulateSession(
    peerKemPublicKey: Uint8Array,
    ctx: KemContext,
    nowMs?: number,
  ): { ciphertext: Uint8Array; session: SessionKeys };
  decapsulateSession(
    ciphertext: Uint8Array,
    ownKeyPair: KemKeyPair,
    ctx: KemContext,
    nowMs?: number,
  ): SessionKeys;
  deriveResumedFrameKey(
    session: SessionKeys,
    direction: DirectionId,
    nonce12: Uint8Array,
    nowMs?: number,
  ): Uint8Array;
  buildAttestationDigest(
    canonicalPayload: Uint8Array,
    meta: AttestMeta,
  ): Uint8Array;
  signAttestation(
    canonicalPayload: Uint8Array,
    meta: AttestMeta,
    signKeyPair: SignKeyPair,
  ): Uint8Array;
  verifyAttestation(
    canonicalPayload: Uint8Array,
    signature: Uint8Array,
    meta: AttestMeta,
    peerSignPublicKey: Uint8Array,
  ): boolean;
  computeNegotiationTranscript(
    localInitiatorHello: unknown,
    responderHello: unknown,
    selectedProfile: CryptoProfileId,
  ): Uint8Array;
}

export interface ReplayStore {
  /**
   * Atomically records `(sessionIdHex, nonceHex)` for `ttlMs`.
   * Returns `true` if newly inserted, `false` if already seen (replay).
   */
  recordIfAbsent(
    sessionIdHex: string,
    nonceHex: string,
    ttlMs: number,
    nowMs?: number,
  ): boolean;
}
