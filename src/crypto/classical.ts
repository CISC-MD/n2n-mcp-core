/**
 * Profile 0x01: Classical Reference CryptoProvider (X25519 + Ed25519)
 *
 * Uses Node.js built-in OpenSSL-backed `node:crypto` primitives for
 * X25519 key agreement and Ed25519 digital signatures.
 */

import {
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { signMcpEnvelope, verifyMcpEnvelope } from './envelope.ts';
import {
  concatBytes,
  deriveClassicalSharedSecret,
  SHARED_SECRET_BYTES,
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

export const X25519_PUBLIC_KEY_BYTES = 32;
export const X25519_SECRET_KEY_BYTES = 32;
export const X25519_CIPHERTEXT_BYTES = 32;

export const ED25519_PUBLIC_KEY_BYTES = 32;
export const ED25519_SECRET_KEY_BYTES = 32;
export const ED25519_SIGNATURE_BYTES = 64;

// RFC 8410 ASN.1 DER prefixes for raw 32-byte X25519 and Ed25519 keys
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const X25519_PKCS8_PREFIX = Buffer.from(
  '302e020100300506032b656e04220420',
  'hex',
);
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_PKCS8_PREFIX = Buffer.from(
  '302e020100300506032b657004220420',
  'hex',
);

function toUint8Array(buf: Buffer): Uint8Array {
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

export function generateRawX25519KeyPair(): {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
} {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  return {
    publicKey: new Uint8Array(spki.subarray(spki.length - X25519_PUBLIC_KEY_BYTES)),
    secretKey: new Uint8Array(pkcs8.subarray(pkcs8.length - X25519_SECRET_KEY_BYTES)),
  };
}

export function x25519PublicKeyFromRaw(raw: Uint8Array): KeyObject {
  if (raw.length !== X25519_PUBLIC_KEY_BYTES) {
    throw new RangeError(
      `Invalid X25519 public key length: expected ${X25519_PUBLIC_KEY_BYTES}, got ${raw.length}`,
    );
  }
  const der = Buffer.from(concatBytes(X25519_SPKI_PREFIX, raw));
  return createPublicKey({ key: der, format: 'der', type: 'spki' });
}

export function x25519PrivateKeyFromRaw(raw: Uint8Array): KeyObject {
  if (raw.length !== X25519_SECRET_KEY_BYTES) {
    throw new RangeError(
      `Invalid X25519 secret key length: expected ${X25519_SECRET_KEY_BYTES}, got ${raw.length}`,
    );
  }
  const der = Buffer.from(concatBytes(X25519_PKCS8_PREFIX, raw));
  return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

export function computeX25519SharedSecret(
  secretKeyRaw: Uint8Array,
  peerPublicKeyRaw: Uint8Array,
): Uint8Array {
  const privateKey = x25519PrivateKeyFromRaw(secretKeyRaw);
  const publicKey = x25519PublicKeyFromRaw(peerPublicKeyRaw);
  return toUint8Array(diffieHellman({ privateKey, publicKey }));
}

export function generateRawEd25519KeyPair(): {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
} {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  return {
    publicKey: new Uint8Array(spki.subarray(spki.length - ED25519_PUBLIC_KEY_BYTES)),
    secretKey: new Uint8Array(pkcs8.subarray(pkcs8.length - ED25519_SECRET_KEY_BYTES)),
  };
}

export function signRawEd25519(
  message: Uint8Array,
  secretKeyRaw: Uint8Array,
): Uint8Array {
  if (secretKeyRaw.length !== ED25519_SECRET_KEY_BYTES) {
    throw new RangeError(
      `Invalid Ed25519 secret key length: expected ${ED25519_SECRET_KEY_BYTES}, got ${secretKeyRaw.length}`,
    );
  }
  const der = Buffer.from(concatBytes(ED25519_PKCS8_PREFIX, secretKeyRaw));
  const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  return toUint8Array(cryptoSign(null, Buffer.from(message), privateKey));
}

export function verifyRawEd25519(
  signature: Uint8Array,
  message: Uint8Array,
  publicKeyRaw: Uint8Array,
): boolean {
  if (
    signature.length !== ED25519_SIGNATURE_BYTES ||
    publicKeyRaw.length !== ED25519_PUBLIC_KEY_BYTES
  ) {
    return false;
  }
  try {
    const der = Buffer.from(concatBytes(ED25519_SPKI_PREFIX, publicKeyRaw));
    const publicKey = createPublicKey({ key: der, format: 'der', type: 'spki' });
    return cryptoVerify(null, Buffer.from(message), publicKey, Buffer.from(signature));
  } catch {
    return false;
  }
}

export class ClassicalX25519Kem implements KeyEncapsulationProvider {
  public readonly profileId = CryptoProfileId.CLASSICAL;
  public readonly algorithmName = 'X25519+HKDF-SHA3-256';
  public readonly publicKeyBytes = X25519_PUBLIC_KEY_BYTES;
  public readonly secretKeyBytes = X25519_SECRET_KEY_BYTES;
  public readonly ciphertextBytes = X25519_CIPHERTEXT_BYTES;
  public readonly sharedSecretBytes = SHARED_SECRET_BYTES;

  public generateKeyPair(): KemKeyPair {
    const { publicKey, secretKey } = generateRawX25519KeyPair();
    return {
      profileId: this.profileId,
      publicKey,
      secretKey,
    };
  }

  public encapsulate(
    recipientPublicKey: Uint8Array,
    contextInfo?: Uint8Array,
  ): KemEncapsulationResult {
    const ephemeral = generateRawX25519KeyPair();
    const rawDh = computeX25519SharedSecret(ephemeral.secretKey, recipientPublicKey);
    const sharedSecret = deriveClassicalSharedSecret(rawDh, contextInfo);
    return {
      ciphertext: ephemeral.publicKey,
      sharedSecret,
    };
  }

  public decapsulate(
    ciphertext: Uint8Array,
    recipientSecretKey: Uint8Array,
    contextInfo?: Uint8Array,
  ): Uint8Array {
    const rawDh = computeX25519SharedSecret(recipientSecretKey, ciphertext);
    return deriveClassicalSharedSecret(rawDh, contextInfo);
  }
}

export class ClassicalEd25519Signature implements SignatureProvider {
  public readonly profileId = CryptoProfileId.CLASSICAL;
  public readonly algorithmName = 'Ed25519';
  public readonly publicKeyBytes = ED25519_PUBLIC_KEY_BYTES;
  public readonly secretKeyBytes = ED25519_SECRET_KEY_BYTES;
  public readonly signatureBytes = ED25519_SIGNATURE_BYTES;

  public generateKeyPair(): SignatureKeyPair {
    const { publicKey, secretKey } = generateRawEd25519KeyPair();
    return {
      profileId: this.profileId,
      publicKey,
      secretKey,
    };
  }

  public sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
    return signRawEd25519(message, secretKey);
  }

  public verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): boolean {
    return verifyRawEd25519(signature, message, publicKey);
  }
}

export class ClassicalCryptoProvider implements CryptoProvider {
  public readonly profileId = CryptoProfileId.CLASSICAL;
  public readonly name = 'Classical (0x01): X25519 + Ed25519';
  public readonly kem: KeyEncapsulationProvider = new ClassicalX25519Kem();
  public readonly signature: SignatureProvider = new ClassicalEd25519Signature();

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
