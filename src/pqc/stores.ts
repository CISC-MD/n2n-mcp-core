/**
 * N2N-PQC v2.0 Storage Layer (InMemory + Redis/Dragonfly-compatible)
 *
 * Implements:
 * - RedisReplayStore (atomic SET n2n:replay:<sid>:<nonce> 1 EX 900 NX)
 * - PendingHandshakeStore (TTL 60s, single-use consume between HELLO and first RPC)
 * - SessionStore (TTL 900s, atomic INCR frame budget enforcement)
 * - ManifestPinStore (monotonic pin 0x02 + TOFU signPublicKey pinning)
 *
 * Zero runtime Redis dependencies — accepts any duck-typed RedisLikeClient.
 */

import {
  N2NPqcError,
  PqcErrorCode,
  ProfileId,
  TICKET_MAX_AGE_MS,
  TICKET_MAX_FRAMES,
  type CryptoProfileId,
  type SessionKeys,
} from './types.ts';

export const PENDING_HANDSHAKE_TTL_MS = 60_000;

export interface RedisSetOptions {
  EX?: number;
  NX?: boolean;
}

export interface RedisLikeClient {
  get(key: string): Promise<string | null>;
  getdel?(key: string): Promise<string | null>;
  set(
    key: string,
    value: string,
    options?: RedisSetOptions,
  ): Promise<string | null>;
  del(key: string): Promise<number>;
  incr(key: string): Promise<number>;
  expire(key: string, seconds: number): Promise<number>;
}

/**
 * Duck-typed adapter for ioredis positional SET syntax:
 * `set(key, value, 'EX', ttl, 'NX')`.
 */
export interface IoRedisLikeClient {
  get(key: string): Promise<string | null>;
  getdel?(key: string): Promise<string | null>;
  set(...args: (string | number)[]): Promise<string | null>;
  del(key: string): Promise<number>;
  incr(key: string): Promise<number>;
  expire(key: string, seconds: number): Promise<number>;
}

export function adaptIoRedisClient(client: IoRedisLikeClient): RedisLikeClient {
  return {
    get: (key) => client.get(key),
    ...(typeof client.getdel === 'function'
      ? { getdel: (key: string) => client.getdel!(key) }
      : {}),
    set: (key, value, options) => {
      const args: (string | number)[] = [key, value];
      if (options?.EX !== undefined) {
        args.push('EX', options.EX);
      }
      if (options?.NX) {
        args.push('NX');
      }
      return client.set(...args);
    },
    del: (key) => client.del(key),
    incr: (key) => client.incr(key),
    expire: (key, seconds) => client.expire(key, seconds),
  };
}

export function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

export function fromBase64Url(b64u: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64u, 'base64url'));
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/* -------------------------------------------------------------------------- */
/*                                Replay Store                                */
/* -------------------------------------------------------------------------- */

export interface AsyncReplayStore {
  recordIfAbsent(
    sessionIdHex: string,
    nonceHex: string,
    ttlMs: number,
    nowMs?: number,
  ): Promise<boolean>;
}

export class InMemoryAsyncReplayStore implements AsyncReplayStore {
  private readonly seen = new Map<string, number>();

  public async recordIfAbsent(
    sessionIdHex: string,
    nonceHex: string,
    ttlMs: number,
    nowMs: number = Date.now(),
  ): Promise<boolean> {
    const key = `${sessionIdHex}:${nonceHex}`;
    const existingExpiry = this.seen.get(key);
    if (existingExpiry !== undefined && existingExpiry > nowMs) {
      return false;
    }
    this.seen.set(key, nowMs + ttlMs);
    return true;
  }
}

export class RedisReplayStore implements AsyncReplayStore {
  private readonly redis: RedisLikeClient;
  private readonly prefix: string;

  constructor(redis: RedisLikeClient, prefix = 'n2n:replay:') {
    this.redis = redis;
    this.prefix = prefix;
  }

  public async recordIfAbsent(
    sessionIdHex: string,
    nonceHex: string,
    ttlMs: number,
  ): Promise<boolean> {
    const key = `${this.prefix}${sessionIdHex}:${nonceHex}`;
    const ttlSeconds = Math.max(1, Math.ceil(ttlMs / 1000));
    const result = await this.redis.set(key, '1', { EX: ttlSeconds, NX: true });
    return result === 'OK';
  }
}

/* -------------------------------------------------------------------------- */
/*                          Pending Handshake Store                           */
/* -------------------------------------------------------------------------- */

export interface PendingHandshakeRecord {
  sessionIdHex: string;
  profile: CryptoProfileId;
  transcriptHash: Uint8Array;
  initiatorNodeId: string;
  initiatorKeyId: string;
  initiatorSignPublicKey: Uint8Array;
  expiresAtMs: number;
}

interface SerializedPendingHandshake {
  sessionIdHex: string;
  profile: CryptoProfileId;
  transcriptHash: string;
  initiatorNodeId: string;
  initiatorKeyId: string;
  initiatorSignPublicKey: string;
  expiresAtMs: number;
}

export interface PendingHandshakeStore {
  set(record: PendingHandshakeRecord, ttlMs?: number): Promise<void>;
  consume(
    sessionIdHex: string,
    nowMs?: number,
  ): Promise<PendingHandshakeRecord | null>;
}

export class InMemoryPendingHandshakeStore implements PendingHandshakeStore {
  private readonly records = new Map<string, PendingHandshakeRecord>();

  public async set(
    record: PendingHandshakeRecord,
    ttlMs: number = PENDING_HANDSHAKE_TTL_MS,
  ): Promise<void> {
    const expiresAtMs =
      record.expiresAtMs > 0 ? record.expiresAtMs : Date.now() + ttlMs;
    this.records.set(record.sessionIdHex, {
      ...record,
      transcriptHash: record.transcriptHash.slice(),
      initiatorSignPublicKey: record.initiatorSignPublicKey.slice(),
      expiresAtMs,
    });
  }

  public async consume(
    sessionIdHex: string,
    nowMs: number = Date.now(),
  ): Promise<PendingHandshakeRecord | null> {
    const record = this.records.get(sessionIdHex);
    if (!record) return null;
    this.records.delete(sessionIdHex);
    if (record.expiresAtMs <= nowMs) return null;
    return record;
  }
}

export class RedisPendingHandshakeStore implements PendingHandshakeStore {
  private readonly redis: RedisLikeClient;
  private readonly prefix: string;

  constructor(redis: RedisLikeClient, prefix = 'n2n:pending:') {
    this.redis = redis;
    this.prefix = prefix;
  }

  public async set(
    record: PendingHandshakeRecord,
    ttlMs: number = PENDING_HANDSHAKE_TTL_MS,
  ): Promise<void> {
    const key = `${this.prefix}${record.sessionIdHex}`;
    const ttlSeconds = Math.max(1, Math.ceil(ttlMs / 1000));
    const serialized: SerializedPendingHandshake = {
      sessionIdHex: record.sessionIdHex,
      profile: record.profile,
      transcriptHash: toBase64Url(record.transcriptHash),
      initiatorNodeId: record.initiatorNodeId,
      initiatorKeyId: record.initiatorKeyId,
      initiatorSignPublicKey: toBase64Url(record.initiatorSignPublicKey),
      expiresAtMs: record.expiresAtMs,
    };
    await this.redis.set(key, JSON.stringify(serialized), { EX: ttlSeconds });
  }

  public async consume(
    sessionIdHex: string,
    nowMs: number = Date.now(),
  ): Promise<PendingHandshakeRecord | null> {
    const key = `${this.prefix}${sessionIdHex}`;
    let raw: string | null;
    if (typeof this.redis.getdel === 'function') {
      // Atomic single-use read-and-delete (Redis 6.2+ / Dragonfly).
      raw = await this.redis.getdel(key);
      if (!raw) return null;
    } else {
      // Fallback for older clients without GETDEL.
      raw = await this.redis.get(key);
      if (!raw) return null;
      const deleted = await this.redis.del(key);
      if (deleted !== 1) return null;
    }
    const parsed = JSON.parse(raw) as SerializedPendingHandshake;
    if (parsed.expiresAtMs <= nowMs) return null;
    return {
      sessionIdHex: parsed.sessionIdHex,
      profile: parsed.profile,
      transcriptHash: fromBase64Url(parsed.transcriptHash),
      initiatorNodeId: parsed.initiatorNodeId,
      initiatorKeyId: parsed.initiatorKeyId,
      initiatorSignPublicKey: fromBase64Url(parsed.initiatorSignPublicKey),
      expiresAtMs: parsed.expiresAtMs,
    };
  }
}

/* -------------------------------------------------------------------------- */
/*                               Session Store                                */
/* -------------------------------------------------------------------------- */

export interface StoredSession {
  session: SessionKeys;
  initiatorNodeId: string;
  initiatorKeyId: string;
  initiatorSignPublicKey: Uint8Array;
  receiverNodeId: string;
  createdAtMs: number;
}

interface SerializedSession {
  sessionId: string;
  profile: CryptoProfileId;
  kTx: string;
  kRx: string;
  kTicket: string;
  framesUsed: number;
  initiatorNodeId: string;
  initiatorKeyId: string;
  initiatorSignPublicKey: string;
  receiverNodeId: string;
  createdAtMs: number;
}

export interface SessionStore {
  get(sessionIdHex: string): Promise<StoredSession | null>;
  set(record: StoredSession, ttlMs?: number): Promise<void>;
  consumeFrame(sessionIdHex: string, nowMs?: number): Promise<StoredSession>;
  delete(sessionIdHex: string): Promise<void>;
}

export class InMemorySessionStore implements SessionStore {
  private readonly sessions = new Map<string, StoredSession>();

  public async get(sessionIdHex: string): Promise<StoredSession | null> {
    return this.sessions.get(sessionIdHex) ?? null;
  }

  public async set(record: StoredSession): Promise<void> {
    this.sessions.set(toHex(record.session.sessionId), {
      ...record,
      session: {
        ...record.session,
        sessionId: record.session.sessionId.slice(),
        kTx: record.session.kTx.slice(),
        kRx: record.session.kRx.slice(),
        kTicket: record.session.kTicket.slice(),
      },
      initiatorSignPublicKey: record.initiatorSignPublicKey.slice(),
    });
  }

  public async consumeFrame(
    sessionIdHex: string,
    nowMs: number = Date.now(),
  ): Promise<StoredSession> {
    const record = this.sessions.get(sessionIdHex);
    if (!record) {
      throw new N2NPqcError(
        PqcErrorCode.SESSION_EXPIRED,
        'ERR_SESSION_EXPIRED_OR_RESYNC',
      );
    }
    if (nowMs - record.createdAtMs > TICKET_MAX_AGE_MS) {
      this.sessions.delete(sessionIdHex);
      throw new N2NPqcError(
        PqcErrorCode.SESSION_EXPIRED,
        'ERR_SESSION_EXPIRED_OR_RESYNC',
      );
    }
    const nextCount = record.session.framesUsed + 1;
    if (nextCount > TICKET_MAX_FRAMES) {
      this.sessions.delete(sessionIdHex);
      throw new N2NPqcError(
        PqcErrorCode.SESSION_EXPIRED,
        'ERR_SESSION_EXPIRED_OR_RESYNC',
      );
    }
    record.session.framesUsed = nextCount;
    return record;
  }

  public async delete(sessionIdHex: string): Promise<void> {
    this.sessions.delete(sessionIdHex);
  }
}

export class RedisSessionStore implements SessionStore {
  private readonly redis: RedisLikeClient;
  private readonly prefix: string;
  private readonly framePrefix: string;

  constructor(
    redis: RedisLikeClient,
    prefix = 'n2n:session:',
    framePrefix = 'n2n:session_frames:',
  ) {
    this.redis = redis;
    this.prefix = prefix;
    this.framePrefix = framePrefix;
  }

  public async get(sessionIdHex: string): Promise<StoredSession | null> {
    const raw = await this.redis.get(`${this.prefix}${sessionIdHex}`);
    if (!raw) return null;
    const frameRaw = await this.redis.get(`${this.framePrefix}${sessionIdHex}`);
    const parsed = JSON.parse(raw) as SerializedSession;
    const framesUsed =
      frameRaw !== null ? Number.parseInt(frameRaw, 10) : parsed.framesUsed;
    return {
      session: {
        sessionId: fromBase64Url(parsed.sessionId),
        profile: parsed.profile,
        kTx: fromBase64Url(parsed.kTx),
        kRx: fromBase64Url(parsed.kRx),
        kTicket: fromBase64Url(parsed.kTicket),
        createdAtMs: parsed.createdAtMs,
        framesUsed,
      },
      initiatorNodeId: parsed.initiatorNodeId,
      initiatorKeyId: parsed.initiatorKeyId,
      initiatorSignPublicKey: fromBase64Url(parsed.initiatorSignPublicKey),
      receiverNodeId: parsed.receiverNodeId,
      createdAtMs: parsed.createdAtMs,
    };
  }

  public async set(
    record: StoredSession,
    ttlMs: number = TICKET_MAX_AGE_MS,
  ): Promise<void> {
    const sessionIdHex = toHex(record.session.sessionId);
    const ttlSeconds = Math.max(1, Math.ceil(ttlMs / 1000));
    const serialized: SerializedSession = {
      sessionId: toBase64Url(record.session.sessionId),
      profile: record.session.profile,
      kTx: toBase64Url(record.session.kTx),
      kRx: toBase64Url(record.session.kRx),
      kTicket: toBase64Url(record.session.kTicket),
      framesUsed: record.session.framesUsed,
      initiatorNodeId: record.initiatorNodeId,
      initiatorKeyId: record.initiatorKeyId,
      initiatorSignPublicKey: toBase64Url(record.initiatorSignPublicKey),
      receiverNodeId: record.receiverNodeId,
      createdAtMs: record.createdAtMs,
    };
    await this.redis.set(`${this.prefix}${sessionIdHex}`, JSON.stringify(serialized), {
      EX: ttlSeconds,
    });
    await this.redis.set(
      `${this.framePrefix}${sessionIdHex}`,
      String(record.session.framesUsed),
      { EX: ttlSeconds },
    );
  }

  public async consumeFrame(
    sessionIdHex: string,
    nowMs: number = Date.now(),
  ): Promise<StoredSession> {
    const record = await this.get(sessionIdHex);
    if (!record) {
      throw new N2NPqcError(
        PqcErrorCode.SESSION_EXPIRED,
        'ERR_SESSION_EXPIRED_OR_RESYNC',
      );
    }
    if (nowMs - record.createdAtMs > TICKET_MAX_AGE_MS) {
      await this.delete(sessionIdHex);
      throw new N2NPqcError(
        PqcErrorCode.SESSION_EXPIRED,
        'ERR_SESSION_EXPIRED_OR_RESYNC',
      );
    }
    const frameKey = `${this.framePrefix}${sessionIdHex}`;
    const count = await this.redis.incr(frameKey);
    if (count === 1) {
      await this.redis.expire(
        frameKey,
        Math.max(1, Math.ceil(TICKET_MAX_AGE_MS / 1000)),
      );
    }
    if (count > TICKET_MAX_FRAMES) {
      await this.delete(sessionIdHex);
      throw new N2NPqcError(
        PqcErrorCode.SESSION_EXPIRED,
        'ERR_SESSION_EXPIRED_OR_RESYNC',
      );
    }
    record.session.framesUsed = count;
    return record;
  }

  public async delete(sessionIdHex: string): Promise<void> {
    await this.redis.del(`${this.prefix}${sessionIdHex}`);
    await this.redis.del(`${this.framePrefix}${sessionIdHex}`);
  }
}

/* -------------------------------------------------------------------------- */
/*                             Manifest Pin Store                             */
/* -------------------------------------------------------------------------- */

export interface ManifestPinRecord {
  nodeId: string;
  minProfile: CryptoProfileId;
  signPublicKey: Uint8Array;
  kemPublicKey?: Uint8Array;
}

interface SerializedManifestPin {
  nodeId: string;
  minProfile: CryptoProfileId;
  signPublicKey: string;
  kemPublicKey?: string;
}

export interface ManifestPinStore {
  get(nodeId: string): Promise<ManifestPinRecord | null>;
  pin(record: ManifestPinRecord): Promise<void>;
}

function assertMonotonicPin(
  existing: ManifestPinRecord | null,
  incoming: ManifestPinRecord,
): void {
  if (!existing) return;
  if (incoming.minProfile < existing.minProfile) {
    throw new N2NPqcError(
      PqcErrorCode.DOWNGRADE_DETECTED,
      'ERR_CRYPTO_DOWNGRADE_DETECTED',
    );
  }
  if (!bytesEqual(existing.signPublicKey, incoming.signPublicKey)) {
    throw new N2NPqcError(
      PqcErrorCode.DOWNGRADE_DETECTED,
      'ERR_CRYPTO_DOWNGRADE_DETECTED',
    );
  }
  if (
    existing.minProfile === ProfileId.HYBRID_PQC &&
    incoming.minProfile !== ProfileId.HYBRID_PQC
  ) {
    throw new N2NPqcError(
      PqcErrorCode.DOWNGRADE_DETECTED,
      'ERR_CRYPTO_DOWNGRADE_DETECTED',
    );
  }
}

export class InMemoryManifestPinStore implements ManifestPinStore {
  private readonly pins = new Map<string, ManifestPinRecord>();

  public async get(nodeId: string): Promise<ManifestPinRecord | null> {
    return this.pins.get(nodeId) ?? null;
  }

  public async pin(record: ManifestPinRecord): Promise<void> {
    const existing = this.pins.get(record.nodeId) ?? null;
    assertMonotonicPin(existing, record);
    this.pins.set(record.nodeId, {
      nodeId: record.nodeId,
      minProfile: existing
        ? (Math.max(existing.minProfile, record.minProfile) as CryptoProfileId)
        : record.minProfile,
      signPublicKey: record.signPublicKey.slice(),
      ...(record.kemPublicKey
        ? { kemPublicKey: record.kemPublicKey.slice() }
        : {}),
    });
  }
}

export class RedisManifestPinStore implements ManifestPinStore {
  private readonly redis: RedisLikeClient;
  private readonly prefix: string;

  constructor(redis: RedisLikeClient, prefix = 'node:metadata:') {
    this.redis = redis;
    this.prefix = prefix;
  }

  public async get(nodeId: string): Promise<ManifestPinRecord | null> {
    const raw = await this.redis.get(`${this.prefix}${nodeId}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as SerializedManifestPin;
    return {
      nodeId: parsed.nodeId,
      minProfile: parsed.minProfile,
      signPublicKey: fromBase64Url(parsed.signPublicKey),
      ...(parsed.kemPublicKey
        ? { kemPublicKey: fromBase64Url(parsed.kemPublicKey) }
        : {}),
    };
  }

  public async pin(record: ManifestPinRecord): Promise<void> {
    const existing = await this.get(record.nodeId);
    assertMonotonicPin(existing, record);
    const serialized: SerializedManifestPin = {
      nodeId: record.nodeId,
      minProfile: existing
        ? (Math.max(existing.minProfile, record.minProfile) as CryptoProfileId)
        : record.minProfile,
      signPublicKey: toBase64Url(record.signPublicKey),
      ...(record.kemPublicKey
        ? { kemPublicKey: toBase64Url(record.kemPublicKey) }
        : {}),
    };
    await this.redis.set(
      `${this.prefix}${record.nodeId}`,
      JSON.stringify(serialized),
    );
  }
}

function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}
