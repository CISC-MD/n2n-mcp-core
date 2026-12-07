/**
 * HKDF-SHA3-256 Combiner (RFC 5869 over NIST FIPS 202 SHA3-256)
 *
 * Uses audited @noble/hashes primitives for Post-Quantum Cryptography (PQC)
 * hybrid shared-secret combination and domain separation.
 */

import { hkdf } from '@noble/hashes/hkdf.js';
import { sha3_256 } from '@noble/hashes/sha3.js';

const textEncoder = new TextEncoder();

export const SHARED_SECRET_BYTES = 32;

const CLASSICAL_DOMAIN_LABEL = textEncoder.encode('n2n-pqc-v1:x25519:');
const HYBRID_DOMAIN_LABEL = textEncoder.encode(
  'n2n-pqc-v1:x25519-mlkem768:',
);
const DEFAULT_ZERO_SALT = new Uint8Array(SHARED_SECRET_BYTES);

export function concatBytes(...arrays: readonly Uint8Array[]): Uint8Array {
  let totalLength = 0;
  for (const arr of arrays) {
    totalLength += arr.length;
  }
  const result = new Uint8Array(totalLength);
  let offset = 0;
  for (const arr of arrays) {
    result.set(arr, offset);
    offset += arr.length;
  }
  return result;
}

export function splitFixedBytes(
  combined: Uint8Array,
  firstLength: number,
  secondLength: number,
  label: string,
): readonly [Uint8Array, Uint8Array] {
  const expected = firstLength + secondLength;
  if (combined.length !== expected) {
    throw new RangeError(
      `Invalid ${label} length: expected ${expected} bytes, got ${combined.length}`,
    );
  }
  return [
    combined.subarray(0, firstLength),
    combined.subarray(firstLength, expected),
  ] as const;
}

/**
 * Derives a 32-byte shared secret for Profile 0x01 (Classical X25519)
 * using HKDF-SHA3-256 with domain separation and optional context binding.
 */
export function deriveClassicalSharedSecret(
  x25519SharedSecret: Uint8Array,
  contextInfo?: Uint8Array,
  salt: Uint8Array = DEFAULT_ZERO_SALT,
): Uint8Array {
  if (x25519SharedSecret.length !== 32) {
    throw new RangeError(
      `Expected 32-byte X25519 shared secret, got ${x25519SharedSecret.length}`,
    );
  }
  const info = contextInfo
    ? concatBytes(CLASSICAL_DOMAIN_LABEL, contextInfo)
    : CLASSICAL_DOMAIN_LABEL;
  return hkdf(sha3_256, x25519SharedSecret, salt, info, SHARED_SECRET_BYTES);
}

/**
 * Derives a 32-byte hybrid shared secret for Profile 0x02 (X25519 + ML-KEM-768)
 * using HKDF-SHA3-256 over (ss_x25519 || ss_mlkem768) with domain separation
 * and optional context info binding.
 */
export function deriveHybridSharedSecret(
  x25519SharedSecret: Uint8Array,
  mlKemSharedSecret: Uint8Array,
  contextInfo?: Uint8Array,
  salt: Uint8Array = DEFAULT_ZERO_SALT,
): Uint8Array {
  if (x25519SharedSecret.length !== 32) {
    throw new RangeError(
      `Expected 32-byte X25519 shared secret, got ${x25519SharedSecret.length}`,
    );
  }
  if (mlKemSharedSecret.length !== 32) {
    throw new RangeError(
      `Expected 32-byte ML-KEM-768 shared secret, got ${mlKemSharedSecret.length}`,
    );
  }
  const ikm = concatBytes(x25519SharedSecret, mlKemSharedSecret);
  const info = contextInfo
    ? concatBytes(HYBRID_DOMAIN_LABEL, contextInfo)
    : HYBRID_DOMAIN_LABEL;
  return hkdf(sha3_256, ikm, salt, info, SHARED_SECRET_BYTES);
}
