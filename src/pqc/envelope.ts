/**
 * 48-byte Sign-then-Encrypt Binary Envelope & ReplayCache
 *
 * Wire format:
 *   header (48B, supplied as AES-256-GCM AAD)
 *   || kem_ciphertext (kem_ct_len B)
 *   || AES-256-GCM(canonical_payload || signature) + 16B tag
 */

import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { concatBytes } from './crypto-provider.ts';
import {
  GCM_TAG_LEN,
  HEADER_LEN,
  MAX_CLOCK_SKEW_MS,
  N2N_VERSION,
  N2NPqcError,
  PqcErrorCode,
  ProfileId,
  TICKET_MAX_AGE_MS,
  type CryptoProfileId,
  type DirectionId,
  type ReplayStore,
} from './types.ts';

export function makeNonce(
  direction: DirectionId,
  seq: bigint | number,
  workerSalt3B?: Uint8Array,
): Uint8Array {
  const nonce = new Uint8Array(12);
  nonce[0] = direction;
  nonce.set(workerSalt3B ?? randomBytes(3), 1);
  new DataView(nonce.buffer).setBigUint64(4, BigInt(seq), false);
  return nonce;
}

export interface SealEnvelopeParams {
  profile: CryptoProfileId;
  flags: number;
  sessionId: Uint8Array;
  nonce: Uint8Array;
  timestampMs: number;
  aeadKey: Uint8Array;
  canonicalPayload: Uint8Array;
  signature?: Uint8Array; // embedded inside AEAD (Sign-then-Encrypt)
  kemCiphertext?: Uint8Array;
}

export function sealEnvelope(params: SealEnvelopeParams): Uint8Array {
  const sig = params.signature ?? new Uint8Array(0);
  const kemCt = params.kemCiphertext ?? new Uint8Array(0);
  const innerPlaintext = concatBytes(params.canonicalPayload, sig);
  const payloadLen = innerPlaintext.length + GCM_TAG_LEN;

  const header = new Uint8Array(HEADER_LEN);
  const view = new DataView(header.buffer);
  header[0] = N2N_VERSION;
  header[1] = params.profile;
  header[2] = params.flags;
  header[3] = 0x00;
  header.set(params.sessionId, 4);
  header.set(params.nonce, 20);
  view.setBigUint64(32, BigInt(params.timestampMs), false);
  view.setUint32(40, payloadLen, false);
  view.setUint16(44, kemCt.length, false);
  view.setUint16(46, sig.length, false);

  const cipher = createCipheriv('aes-256-gcm', params.aeadKey, params.nonce);
  cipher.setAAD(header);
  const encrypted = Buffer.concat([
    cipher.update(innerPlaintext),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  return concatBytes(header, kemCt, encrypted, tag);
}

export interface ParsedEnvelopeHeader {
  version: number;
  profile: CryptoProfileId;
  flags: number;
  sessionId: Uint8Array;
  nonce: Uint8Array;
  timestampMs: number;
  payloadLen: number;
  kemCtLen: number;
  sigLen: number;
  headerBytes: Uint8Array;
  kemCiphertext: Uint8Array;
  ciphertextWithTag: Uint8Array;
}

export function parseEnvelopeHeader(
  frame: Uint8Array,
  nowMs: number = Date.now(),
): ParsedEnvelopeHeader {
  if (frame.length < HEADER_LEN + GCM_TAG_LEN) {
    throw new N2NPqcError(
      PqcErrorCode.SIGNATURE_INVALID,
      'ERR_SIGNATURE_INVALID',
    );
  }
  const headerBytes = frame.subarray(0, HEADER_LEN);
  const view = new DataView(
    headerBytes.buffer,
    headerBytes.byteOffset,
    HEADER_LEN,
  );
  const version = headerBytes[0];
  const profile = headerBytes[1] as CryptoProfileId;
  const flags = headerBytes[2];
  if (
    version !== N2N_VERSION ||
    (profile !== ProfileId.CLASSICAL && profile !== ProfileId.HYBRID_PQC)
  ) {
    throw new N2NPqcError(
      PqcErrorCode.SIGNATURE_INVALID,
      'ERR_SIGNATURE_INVALID',
    );
  }
  const timestampMs = Number(view.getBigUint64(32, false));
  if (Math.abs(nowMs - timestampMs) > MAX_CLOCK_SKEW_MS) {
    throw new N2NPqcError(
      PqcErrorCode.TIMESTAMP_SKEW,
      'ERR_TIMESTAMP_SKEW',
    );
  }

  const payloadLen = view.getUint32(40, false);
  const kemCtLen = view.getUint16(44, false);
  const sigLen = view.getUint16(46, false);
  if (
    payloadLen < GCM_TAG_LEN ||
    frame.length !== HEADER_LEN + kemCtLen + payloadLen
  ) {
    throw new N2NPqcError(
      PqcErrorCode.SIGNATURE_INVALID,
      'ERR_SIGNATURE_INVALID',
    );
  }

  return {
    version,
    profile,
    flags,
    sessionId: headerBytes.subarray(4, 20),
    nonce: headerBytes.subarray(20, 32),
    timestampMs,
    payloadLen,
    kemCtLen,
    sigLen,
    headerBytes,
    kemCiphertext: frame.subarray(HEADER_LEN, HEADER_LEN + kemCtLen),
    ciphertextWithTag: frame.subarray(
      HEADER_LEN + kemCtLen,
      HEADER_LEN + kemCtLen + payloadLen,
    ),
  };
}

export function openEnvelope(
  parsed: ParsedEnvelopeHeader,
  aeadKey: Uint8Array,
): { canonicalPayload: Uint8Array; signature: Uint8Array } {
  const ctEnd = parsed.ciphertextWithTag.length - GCM_TAG_LEN;
  const ct = parsed.ciphertextWithTag.subarray(0, ctEnd);
  const tag = parsed.ciphertextWithTag.subarray(ctEnd);

  try {
    const decipher = createDecipheriv('aes-256-gcm', aeadKey, parsed.nonce);
    decipher.setAAD(parsed.headerBytes);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]);
    if (plain.length < parsed.sigLen) {
      throw new N2NPqcError(
        PqcErrorCode.SIGNATURE_INVALID,
        'ERR_SIGNATURE_INVALID',
      );
    }
    const split = plain.length - parsed.sigLen;
    return {
      canonicalPayload: new Uint8Array(plain.subarray(0, split)),
      signature: new Uint8Array(plain.subarray(split)),
    };
  } catch (err) {
    if (err instanceof N2NPqcError) throw err;
    throw new N2NPqcError(
      PqcErrorCode.SIGNATURE_INVALID,
      'ERR_SIGNATURE_INVALID',
    );
  }
}

/**
 * In-memory ReplayStore implementation matching Redis `SET key 1 NX PX ttl`.
 * Tracks `(sessionId, nonce)` uniqueness within the active session TTL.
 */
export class InMemoryReplayStore implements ReplayStore {
  private readonly seen = new Map<string, number>();

  public recordIfAbsent(
    sessionIdHex: string,
    nonceHex: string,
    ttlMs: number,
    nowMs: number = Date.now(),
  ): boolean {
    const key = `${sessionIdHex}:${nonceHex}`;
    const existingExpiry = this.seen.get(key);
    if (existingExpiry !== undefined && existingExpiry > nowMs) {
      return false;
    }
    this.seen.set(key, nowMs + ttlMs);
    return true;
  }

  public pruneExpired(nowMs: number = Date.now()): void {
    for (const [key, expiresAt] of this.seen.entries()) {
      if (expiresAt <= nowMs) {
        this.seen.delete(key);
      }
    }
  }
}

export class ReplayCache {
  private readonly store: ReplayStore;
  private readonly ttlMs: number;

  constructor(
    store: ReplayStore = new InMemoryReplayStore(),
    ttlMs: number = TICKET_MAX_AGE_MS,
  ) {
    this.store = store;
    this.ttlMs = ttlMs;
  }

  public checkAndRecord(
    sessionId: Uint8Array,
    nonce: Uint8Array,
    nowMs: number = Date.now(),
  ): void {
    const sessionHex = Buffer.from(sessionId).toString('hex');
    const nonceHex = Buffer.from(nonce).toString('hex');
    const inserted = this.store.recordIfAbsent(
      sessionHex,
      nonceHex,
      this.ttlMs,
      nowMs,
    );
    if (!inserted) {
      throw new N2NPqcError(
        PqcErrorCode.REPLAY_DETECTED,
        'ERR_REPLAY_DETECTED',
      );
    }
  }
}
