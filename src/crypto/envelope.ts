/**
 * MCP Envelope Signing & Verification Helpers
 *
 * Canonicalizes MCP tool_call / tool_result envelopes using RFC 8785 JCS
 * and binds crypto_profile_id into the signed byte payload.
 */

import { canonicalizeJsonBytes } from './jcs.ts';
import type {
  CryptoProfileId,
  JsonValue,
  SignatureProvider,
  SignedMcpEnvelope,
  UnsignedMcpEnvelope,
} from './types.ts';

export function buildCanonicalEnvelopeBytes<T extends JsonValue>(
  envelope: UnsignedMcpEnvelope<T>,
): Uint8Array {
  const canonicalPayload = {
    version: envelope.version,
    crypto_profile_id: envelope.crypto_profile_id,
    message_type: envelope.message_type,
    message_id: envelope.message_id,
    timestamp: envelope.timestamp,
    sender_id: envelope.sender_id,
    payload: envelope.payload,
  };
  return canonicalizeJsonBytes(canonicalPayload);
}

export function signMcpEnvelope<T extends JsonValue>(
  profileId: CryptoProfileId,
  signatureProvider: SignatureProvider,
  envelope: UnsignedMcpEnvelope<T>,
  secretKey: Uint8Array,
): SignedMcpEnvelope<T> {
  if (envelope.crypto_profile_id !== profileId) {
    throw new Error(
      `Envelope crypto_profile_id mismatch: expected 0x${profileId.toString(16).padStart(2, '0')}, got 0x${envelope.crypto_profile_id.toString(16).padStart(2, '0')}`,
    );
  }
  const messageBytes = buildCanonicalEnvelopeBytes(envelope);
  const rawSignature = signatureProvider.sign(messageBytes, secretKey);
  return {
    ...envelope,
    signature_b64: Buffer.from(rawSignature).toString('base64'),
  };
}

export function verifyMcpEnvelope<T extends JsonValue>(
  profileId: CryptoProfileId,
  signatureProvider: SignatureProvider,
  envelope: SignedMcpEnvelope<T>,
  publicKey: Uint8Array,
): boolean {
  if (envelope.crypto_profile_id !== profileId) {
    return false;
  }
  if (typeof envelope.signature_b64 !== 'string' || envelope.signature_b64.length === 0) {
    return false;
  }
  const rawSignature = Buffer.from(envelope.signature_b64, 'base64');
  const messageBytes = buildCanonicalEnvelopeBytes(envelope);
  return signatureProvider.verify(
    new Uint8Array(rawSignature.buffer, rawSignature.byteOffset, rawSignature.byteLength),
    messageBytes,
    publicKey,
  );
}
