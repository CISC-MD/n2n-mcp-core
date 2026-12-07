/**
 * Profile 0x02: Hybrid Post-Quantum Cryptography (PQC) CryptoProvider
 *
 * - KEM: X25519 + ML-KEM-768 (NIST FIPS 203) combined via HKDF-SHA3-256
 *   over (ss_x25519 || ss_mlkem768) + context info.
 * - Signatures: Ed25519 + ML-DSA-65 (NIST FIPS 204) with RFC 8785 JCS
 *   envelope canonicalization and strict conjunctive verification
 *   (returns true ONLY if BOTH Ed25519 AND ML-DSA-65 verify).
 */

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import {
  computeX25519SharedSecret,
  ED25519_PUBLIC_KEY_BYTES,
  ED25519_SECRET_KEY_BYTES,
  ED25519_SIGNATURE_BYTES,
  generateRawEd25519KeyPair,
  generateRawX25519KeyPair,
  signRawEd25519,
  verifyRawEd25519,
  X25519_CIPHERTEXT_BYTES,
  X25519_PUBLIC_KEY_BYTES,
  X25519_SECRET_KEY_BYTES,
} from './classical.ts';
import { signMcpEnvelope, verifyMcpEnvelope } from './envelope.ts';
import {
  concatBytes,
  deriveHybridSharedSecret,
  SHARED_SECRET_BYTES,
  splitFixedBytes,
} from './hkdf.ts';
import {
  CryptoProfileId,
  type CryptoProvider,
  type JsonValue,
  type KemEncapsulationResult,
  type KemKeyPair,
  type KeyEncapsulationProvider,
  type SignatureKeyPair,
  type SignatureProvider,
  type SignedMcpEnvelope,
  type UnsignedMcpEnvelope,
} from './types.ts';

export const MLKEM768_PUBLIC_KEY_BYTES = 1184;
export const MLKEM768_SECRET_KEY_BYTES = 2400;
export const MLKEM768_CIPHERTEXT_BYTES = 1088;

export const MLDSA65_PUBLIC_KEY_BYTES = 1952;
export const MLDSA65_SECRET_KEY_BYTES = 4032;
export const MLDSA65_SIGNATURE_BYTES = 3309;

export const HYBRID_KEM_PUBLIC_KEY_BYTES =
  X25519_PUBLIC_KEY_BYTES + MLKEM768_PUBLIC_KEY_BYTES;
export const HYBRID_KEM_SECRET_KEY_BYTES =
  X25519_SECRET_KEY_BYTES + MLKEM768_SECRET_KEY_BYTES;
export const HYBRID_KEM_CIPHERTEXT_BYTES =
  X25519_CIPHERTEXT_BYTES + MLKEM768_CIPHERTEXT_BYTES;

export const HYBRID_SIG_PUBLIC_KEY_BYTES =
  ED25519_PUBLIC_KEY_BYTES + MLDSA65_PUBLIC_KEY_BYTES;
export const HYBRID_SIG_SECRET_KEY_BYTES =
  ED25519_SECRET_KEY_BYTES + MLDSA65_SECRET_KEY_BYTES;
export const HYBRID_SIG_SIGNATURE_BYTES =
  ED25519_SIGNATURE_BYTES + MLDSA65_SIGNATURE_BYTES;

export class HybridX25519MlKem768 implements KeyEncapsulationProvider {
  public readonly profileId = CryptoProfileId.HYBRID_PQC;
  public readonly algorithmName = 'X25519+ML-KEM-768+HKDF-SHA3-256';
  public readonly publicKeyBytes = HYBRID_KEM_PUBLIC_KEY_BYTES;
  public readonly secretKeyBytes = HYBRID_KEM_SECRET_KEY_BYTES;
  public readonly ciphertextBytes = HYBRID_KEM_CIPHERTEXT_BYTES;
  public readonly sharedSecretBytes = SHARED_SECRET_BYTES;

  public generateKeyPair(): KemKeyPair {
    const x25519Pair = generateRawX25519KeyPair();
    const mlKemPair = ml_kem768.keygen();
    return {
      profileId: this.profileId,
      publicKey: concatBytes(x25519Pair.publicKey, mlKemPair.publicKey),
      secretKey: concatBytes(x25519Pair.secretKey, mlKemPair.secretKey),
    };
  }

  public encapsulate(
    recipientPublicKey: Uint8Array,
    contextInfo?: Uint8Array,
  ): KemEncapsulationResult {
    const [x25519RecipientPk, mlKemRecipientPk] = splitFixedBytes(
      recipientPublicKey,
      X25519_PUBLIC_KEY_BYTES,
      MLKEM768_PUBLIC_KEY_BYTES,
      'Hybrid KEM public key',
    );

    const x25519Ephemeral = generateRawX25519KeyPair();
    const ssX25519 = computeX25519SharedSecret(
      x25519Ephemeral.secretKey,
      x25519RecipientPk,
    );

    const mlKemEncap = ml_kem768.encapsulate(mlKemRecipientPk);
    const sharedSecret = deriveHybridSharedSecret(
      ssX25519,
      mlKemEncap.sharedSecret,
      contextInfo,
    );

    return {
      ciphertext: concatBytes(x25519Ephemeral.publicKey, mlKemEncap.cipherText),
      sharedSecret,
    };
  }

  public decapsulate(
    ciphertext: Uint8Array,
    recipientSecretKey: Uint8Array,
    contextInfo?: Uint8Array,
  ): Uint8Array {
    const [x25519EphemeralPk, mlKemCiphertext] = splitFixedBytes(
      ciphertext,
      X25519_CIPHERTEXT_BYTES,
      MLKEM768_CIPHERTEXT_BYTES,
      'Hybrid KEM ciphertext',
    );
    const [x25519RecipientSk, mlKemRecipientSk] = splitFixedBytes(
      recipientSecretKey,
      X25519_SECRET_KEY_BYTES,
      MLKEM768_SECRET_KEY_BYTES,
      'Hybrid KEM secret key',
    );

    const ssX25519 = computeX25519SharedSecret(
      x25519RecipientSk,
      x25519EphemeralPk,
    );
    const ssMlKem768 = ml_kem768.decapsulate(mlKemCiphertext, mlKemRecipientSk);

    return deriveHybridSharedSecret(ssX25519, ssMlKem768, contextInfo);
  }
}

export class HybridEd25519MlDsa65 implements SignatureProvider {
  public readonly profileId = CryptoProfileId.HYBRID_PQC;
  public readonly algorithmName = 'Ed25519+ML-DSA-65';
  public readonly publicKeyBytes = HYBRID_SIG_PUBLIC_KEY_BYTES;
  public readonly secretKeyBytes = HYBRID_SIG_SECRET_KEY_BYTES;
  public readonly signatureBytes = HYBRID_SIG_SIGNATURE_BYTES;

  public generateKeyPair(): SignatureKeyPair {
    const edPair = generateRawEd25519KeyPair();
    const mlDsaPair = ml_dsa65.keygen();
    return {
      profileId: this.profileId,
      publicKey: concatBytes(edPair.publicKey, mlDsaPair.publicKey),
      secretKey: concatBytes(edPair.secretKey, mlDsaPair.secretKey),
    };
  }

  public sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
    const [edSk, mlDsaSk] = splitFixedBytes(
      secretKey,
      ED25519_SECRET_KEY_BYTES,
      MLDSA65_SECRET_KEY_BYTES,
      'Hybrid signature secret key',
    );
    const edSig = signRawEd25519(message, edSk);
    const mlDsaSig = ml_dsa65.sign(message, mlDsaSk);
    return concatBytes(edSig, mlDsaSig);
  }

  public verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): boolean {
    if (
      signature.length !== HYBRID_SIG_SIGNATURE_BYTES ||
      publicKey.length !== HYBRID_SIG_PUBLIC_KEY_BYTES
    ) {
      return false;
    }

    const edSig = signature.subarray(0, ED25519_SIGNATURE_BYTES);
    const mlDsaSig = signature.subarray(
      ED25519_SIGNATURE_BYTES,
      HYBRID_SIG_SIGNATURE_BYTES,
    );

    const edPk = publicKey.subarray(0, ED25519_PUBLIC_KEY_BYTES);
    const mlDsaPk = publicKey.subarray(
      ED25519_PUBLIC_KEY_BYTES,
      HYBRID_SIG_PUBLIC_KEY_BYTES,
    );

    // Evaluate both primitives explicitly; strict conjunctive verification
    const edValid = verifyRawEd25519(edSig, message, edPk);
    let mlDsaValid = false;
    try {
      mlDsaValid = ml_dsa65.verify(mlDsaSig, message, mlDsaPk);
    } catch {
      mlDsaValid = false;
    }

    return edValid && mlDsaValid;
  }
}

export class HybridPqcCryptoProvider implements CryptoProvider {
  public readonly profileId = CryptoProfileId.HYBRID_PQC;
  public readonly name =
    'Hybrid PQC (0x02): X25519+ML-KEM-768 + Ed25519+ML-DSA-65';
  public readonly kem: KeyEncapsulationProvider = new HybridX25519MlKem768();
  public readonly signature: SignatureProvider = new HybridEd25519MlDsa65();

  public signEnvelope<T extends JsonValue>(
    envelope: UnsignedMcpEnvelope<T>,
    secretKey: Uint8Array,
  ): SignedMcpEnvelope<T> {
    return signMcpEnvelope(this.profileId, this.signature, envelope, secretKey);
  }

  public verifyEnvelope<T extends JsonValue>(
    envelope: SignedMcpEnvelope<T>,
    publicKey: Uint8Array,
  ): boolean {
    return verifyMcpEnvelope(this.profileId, this.signature, envelope, publicKey);
  }
}
