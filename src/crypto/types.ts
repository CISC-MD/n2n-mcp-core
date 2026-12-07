/**
 * N2N Crypto-Agility Core Types & Interfaces
 *
 * Defines profile identifiers, Key Encapsulation Mechanism (KEM),
 * Digital Signature, and unified CryptoProvider abstractions for
 * Classical (0x01) and Hybrid Post-Quantum Cryptography (0x02) profiles.
 */

export const CryptoProfileId = {
  /** Classical reference profile: X25519 + Ed25519 */
  CLASSICAL: 0x01,
  /** Hybrid Post-Quantum Cryptography (PQC) profile: X25519 + ML-KEM-768, Ed25519 + ML-DSA-65 */
  HYBRID_PQC: 0x02,
} as const;

export type CryptoProfileId =
  (typeof CryptoProfileId)[keyof typeof CryptoProfileId];

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonArray;
export interface JsonObject {
  readonly [key: string]: JsonValue | undefined;
}
export type JsonArray = readonly JsonValue[];

export type McpEnvelopeType = 'tool_call' | 'tool_result';

export interface UnsignedMcpEnvelope<T extends JsonValue = JsonObject> {
  readonly version: 'n2n-pqc/1';
  readonly crypto_profile_id: CryptoProfileId;
  readonly message_type: McpEnvelopeType;
  readonly message_id: string;
  readonly timestamp: string;
  readonly sender_id: string;
  readonly payload: T;
}

export interface SignedMcpEnvelope<T extends JsonValue = JsonObject>
  extends UnsignedMcpEnvelope<T> {
  readonly signature_b64: string;
}

export interface KemKeyPair {
  readonly profileId: CryptoProfileId;
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

export interface KemEncapsulationResult {
  readonly ciphertext: Uint8Array;
  readonly sharedSecret: Uint8Array;
}

export interface SignatureKeyPair {
  readonly profileId: CryptoProfileId;
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

export interface KeyEncapsulationProvider {
  readonly profileId: CryptoProfileId;
  readonly algorithmName: string;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly ciphertextBytes: number;
  readonly sharedSecretBytes: number;
  generateKeyPair(): KemKeyPair;
  encapsulate(
    recipientPublicKey: Uint8Array,
    contextInfo?: Uint8Array,
  ): KemEncapsulationResult;
  decapsulate(
    ciphertext: Uint8Array,
    recipientSecretKey: Uint8Array,
    contextInfo?: Uint8Array,
  ): Uint8Array;
}

export interface SignatureProvider {
  readonly profileId: CryptoProfileId;
  readonly algorithmName: string;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly signatureBytes: number;
  generateKeyPair(): SignatureKeyPair;
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): boolean;
}

export interface CryptoProvider {
  readonly profileId: CryptoProfileId;
  readonly name: string;
  readonly kem: KeyEncapsulationProvider;
  readonly signature: SignatureProvider;
  signEnvelope<T extends JsonValue>(
    envelope: UnsignedMcpEnvelope<T>,
    secretKey: Uint8Array,
  ): SignedMcpEnvelope<T>;
  verifyEnvelope<T extends JsonValue>(
    envelope: SignedMcpEnvelope<T>,
    publicKey: Uint8Array,
  ): boolean;
}
