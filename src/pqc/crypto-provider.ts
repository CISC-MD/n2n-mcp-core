/**
 * NobleCryptoProvider — Pure JS/TS RFC-001 CryptoProvider
 *
 * Uses ACVP-validated NIST FIPS 203/204 reference library (@noble/post-quantum)
 * alongside @noble/curves (X25519, Ed25519), @noble/hashes (SHA3-256, HKDF),
 * and canonicalize (RFC 8785 JCS). Zero native C++/node-gyp dependencies.
 */

import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { expand, hkdf } from '@noble/hashes/hkdf.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import canonicalize from 'canonicalize';
import {
  N2NPqcError,
  PqcErrorCode,
  ProfileId,
  TICKET_MAX_AGE_MS,
  TICKET_MAX_FRAMES,
  type AttestMeta,
  type CryptoProfileId,
  type CryptoProvider,
  type DirectionId,
  type KemContext,
  type KemKeyPair,
  type SessionKeys,
  type SignKeyPair,
} from './types.ts';

const enc = new TextEncoder();

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function zeroize(...buffers: (Uint8Array | undefined | null)[]): void {
  for (const buf of buffers) {
    if (buf) buf.fill(0);
  }
}

export function isAllZeroConstTime(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    acc |= bytes[i];
  }
  return acc === 0;
}

function u16be(n: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, false);
  return b;
}

function u64be(n: number | bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
}

function lenPrefixedUtf8(str: string): Uint8Array {
  const bytes = enc.encode(str);
  return concatBytes(u16be(bytes.length), bytes);
}

export function canonicalizeJcs(payload: unknown): Uint8Array {
  const fn =
    typeof canonicalize === 'function'
      ? canonicalize
      : (canonicalize as { default: typeof canonicalize }).default;
  const serialized = fn(payload);
  if (typeof serialized !== 'string') {
    throw new TypeError(
      'RFC 8785 JCS canonicalization failed: non-serializable payload',
    );
  }
  return enc.encode(serialized);
}

function safeVerify(fn: () => boolean): boolean {
  try {
    return fn() === true;
  } catch {
    return false;
  }
}

function deriveSessionKeys(
  ikm: Uint8Array,
  ct: Uint8Array,
  pk: Uint8Array,
  ctx: KemContext,
  nowMs: number,
): SessionKeys {
  const salt = sha3_256(concatBytes(ct, pk));
  const info = concatBytes(
    enc.encode('N2N-PQC-HYBRID-KEM-v1\0'),
    Uint8Array.of(ctx.profile),
    ctx.sessionId,
    lenPrefixedUtf8(ctx.senderNodeId),
    lenPrefixedUtf8(ctx.receiverNodeId),
    ctx.transcriptHash,
  );
  const okm = hkdf(sha3_256, ikm, salt, info, 96);
  try {
    return {
      sessionId: ctx.sessionId.slice(),
      profile: ctx.profile,
      kTx: okm.slice(0, 32),
      kRx: okm.slice(32, 64),
      kTicket: okm.slice(64, 96),
      createdAtMs: nowMs,
      framesUsed: 0,
    };
  } finally {
    zeroize(okm);
  }
}

export class NobleCryptoProvider implements CryptoProvider {
  public readonly name = 'noble-post-quantum+noble-curves+noble-hashes';

  public generateKemKeyPair(
    profile: CryptoProfileId = ProfileId.HYBRID_PQC,
  ): KemKeyPair {
    const x = x25519.keygen();
    if (profile === ProfileId.CLASSICAL) {
      return { profile, publicKey: x.publicKey, secretKey: x.secretKey };
    }
    const ml = ml_kem768.keygen();
    try {
      return {
        profile,
        publicKey: concatBytes(x.publicKey, ml.publicKey), // 32 + 1184 = 1216B
        secretKey: concatBytes(x.secretKey, ml.secretKey), // 32 + 2400 = 2432B
      };
    } finally {
      zeroize(x.secretKey, ml.secretKey);
    }
  }

  public generateSignKeyPair(
    profile: CryptoProfileId = ProfileId.HYBRID_PQC,
  ): SignKeyPair {
    const ed = ed25519.keygen();
    if (profile === ProfileId.CLASSICAL) {
      return { profile, publicKey: ed.publicKey, secretKey: ed.secretKey };
    }
    const ml = ml_dsa65.keygen();
    try {
      return {
        profile,
        publicKey: concatBytes(ed.publicKey, ml.publicKey), // 32 + 1952 = 1984B
        secretKey: concatBytes(ed.secretKey, ml.secretKey), // 32 + 4032 = 4064B
      };
    } finally {
      zeroize(ed.secretKey, ml.secretKey);
    }
  }

  public encapsulateSession(
    peerKemPublicKey: Uint8Array,
    ctx: KemContext,
    nowMs: number = Date.now(),
  ): { ciphertext: Uint8Array; session: SessionKeys } {
    const expectedPkLen = ctx.profile === ProfileId.HYBRID_PQC ? 1216 : 32;
    if (peerKemPublicKey.length !== expectedPkLen) {
      throw new N2NPqcError(
        PqcErrorCode.KEM_DECAPSULATION_FAILED,
        'ERR_KEM_DECAPSULATION_FAILED',
      );
    }

    const ephX = x25519.keygen();
    let ssX: Uint8Array | undefined;
    let ssMl: Uint8Array | undefined;
    let ikm: Uint8Array | undefined;

    try {
      const peerPkX = peerKemPublicKey.subarray(0, 32);
      ssX = x25519.getSharedSecret(ephX.secretKey, peerPkX);
      if (isAllZeroConstTime(ssX)) {
        throw new N2NPqcError(
          PqcErrorCode.KEM_DECAPSULATION_FAILED,
          'ERR_KEM_DECAPSULATION_FAILED',
        );
      }

      if (ctx.profile === ProfileId.CLASSICAL) {
        const ciphertext = ephX.publicKey.slice();
        return {
          ciphertext,
          session: deriveSessionKeys(ssX, ciphertext, peerKemPublicKey, ctx, nowMs),
        };
      }

      const peerPkMl = peerKemPublicKey.subarray(32, 1216);
      const { cipherText: ctMl, sharedSecret } = ml_kem768.encapsulate(peerPkMl);
      ssMl = sharedSecret;
      const ciphertext = concatBytes(ephX.publicKey, ctMl); // 32 + 1088 = 1120B
      ikm = concatBytes(ssX, ssMl); // 64B
      return {
        ciphertext,
        session: deriveSessionKeys(ikm, ciphertext, peerKemPublicKey, ctx, nowMs),
      };
    } catch (err) {
      if (err instanceof N2NPqcError) throw err;
      throw new N2NPqcError(
        PqcErrorCode.KEM_DECAPSULATION_FAILED,
        'ERR_KEM_DECAPSULATION_FAILED',
      );
    } finally {
      zeroize(ephX.secretKey, ssX, ssMl, ikm);
    }
  }

  public decapsulateSession(
    ciphertext: Uint8Array,
    ownKeyPair: KemKeyPair,
    ctx: KemContext,
    nowMs: number = Date.now(),
  ): SessionKeys {
    const expectedCtLen = ctx.profile === ProfileId.HYBRID_PQC ? 1120 : 32;
    if (
      ciphertext.length !== expectedCtLen ||
      ownKeyPair.profile !== ctx.profile
    ) {
      throw new N2NPqcError(
        PqcErrorCode.KEM_DECAPSULATION_FAILED,
        'ERR_KEM_DECAPSULATION_FAILED',
      );
    }

    let ssX: Uint8Array | undefined;
    let ssMl: Uint8Array | undefined;
    let ikm: Uint8Array | undefined;

    try {
      const ctX = ciphertext.subarray(0, 32);
      const skX = ownKeyPair.secretKey.subarray(0, 32);
      ssX = x25519.getSharedSecret(skX, ctX);
      if (isAllZeroConstTime(ssX)) {
        throw new N2NPqcError(
          PqcErrorCode.KEM_DECAPSULATION_FAILED,
          'ERR_KEM_DECAPSULATION_FAILED',
        );
      }

      if (ctx.profile === ProfileId.CLASSICAL) {
        return deriveSessionKeys(
          ssX,
          ciphertext,
          ownKeyPair.publicKey,
          ctx,
          nowMs,
        );
      }

      const ctMl = ciphertext.subarray(32, 1120);
      const skMl = ownKeyPair.secretKey.subarray(32, 2432);
      ssMl = ml_kem768.decapsulate(ctMl, skMl);
      ikm = concatBytes(ssX, ssMl);
      return deriveSessionKeys(
        ikm,
        ciphertext,
        ownKeyPair.publicKey,
        ctx,
        nowMs,
      );
    } catch (err) {
      if (err instanceof N2NPqcError) throw err;
      throw new N2NPqcError(
        PqcErrorCode.KEM_DECAPSULATION_FAILED,
        'ERR_KEM_DECAPSULATION_FAILED',
      );
    } finally {
      zeroize(ssX, ssMl, ikm);
    }
  }

  /**
   * Stateless per-frame key derivation from kTicket (replaces Redis mutable ratchet).
   * Enforces max session age (900s) and max frame budget (10,000 frames).
   */
  public deriveResumedFrameKey(
    session: SessionKeys,
    direction: DirectionId,
    nonce12: Uint8Array,
    nowMs: number = Date.now(),
  ): Uint8Array {
    if (
      nowMs - session.createdAtMs > TICKET_MAX_AGE_MS ||
      session.framesUsed >= TICKET_MAX_FRAMES
    ) {
      throw new N2NPqcError(
        PqcErrorCode.SESSION_EXPIRED,
        'ERR_SESSION_EXPIRED_OR_RESYNC',
      );
    }
    const info = concatBytes(
      enc.encode('N2N-MSG-KEY-v1\0'),
      session.sessionId,
      Uint8Array.of(direction),
      nonce12,
    );
    return expand(sha3_256, session.kTicket, info, 32);
  }

  public buildAttestationDigest(
    canonicalPayload: Uint8Array,
    meta: AttestMeta,
  ): Uint8Array {
    const payloadDigest = sha3_256(canonicalPayload);
    return concatBytes(
      enc.encode('N2N-MCP-ATTEST-v1\0'),
      Uint8Array.of(meta.profile, meta.canonicalizationId),
      meta.sessionId,
      u64be(meta.timestampMs),
      lenPrefixedUtf8(meta.keyId),
      lenPrefixedUtf8(meta.receiverNodeId),
      payloadDigest,
    );
  }

  public signAttestation(
    canonicalPayload: Uint8Array,
    meta: AttestMeta,
    signKeyPair: SignKeyPair,
  ): Uint8Array {
    if (signKeyPair.profile !== meta.profile) {
      throw new N2NPqcError(
        PqcErrorCode.SIGNATURE_INVALID,
        'ERR_SIGNATURE_INVALID',
      );
    }
    const mSig = this.buildAttestationDigest(canonicalPayload, meta);
    const sigEd = ed25519.sign(mSig, signKeyPair.secretKey.subarray(0, 32));
    if (meta.profile === ProfileId.CLASSICAL) return sigEd; // 64B

    // Pure FIPS 204 ML-DSA-65 strictly with ctx = ""
    const sigMl = ml_dsa65.sign(mSig, signKeyPair.secretKey.subarray(32, 4064));
    return concatBytes(sigEd, sigMl); // 64 + 3309 = 3373B
  }

  public verifyAttestation(
    canonicalPayload: Uint8Array,
    signature: Uint8Array,
    meta: AttestMeta,
    peerSignPublicKey: Uint8Array,
  ): boolean {
    const mSig = this.buildAttestationDigest(canonicalPayload, meta);
    if (meta.profile === ProfileId.CLASSICAL) {
      if (signature.length !== 64 || peerSignPublicKey.length !== 32) {
        return false;
      }
      return safeVerify(() => ed25519.verify(signature, mSig, peerSignPublicKey));
    }
    if (signature.length !== 3373 || peerSignPublicKey.length !== 1984) {
      return false;
    }

    // Evaluate both legs unconditionally before combining (no partial-oracle leak)
    const okEd = safeVerify(() =>
      ed25519.verify(
        signature.subarray(0, 64),
        mSig,
        peerSignPublicKey.subarray(0, 32),
      ),
    );
    const okMl = safeVerify(() =>
      ml_dsa65.verify(
        signature.subarray(64, 3373),
        mSig,
        peerSignPublicKey.subarray(32, 1984),
      ),
    );
    return okEd && okMl;
  }

  public computeNegotiationTranscript(
    localInitiatorHello: unknown,
    responderHello: unknown,
    selectedProfile: CryptoProfileId,
  ): Uint8Array {
    return sha3_256(
      concatBytes(
        enc.encode('N2N-CAP-NEG-v1\0'),
        canonicalizeJcs(localInitiatorHello),
        canonicalizeJcs(responderHello),
        Uint8Array.of(selectedProfile),
      ),
    );
  }
}
