/**
 * N2N-PQC v2.0 HTTP Transport (N2NPqcServer & N2NPqcClient)
 *
 * Pure node:http transport implementing RFC-001 Profile 0x02 / 0x01 over:
 * - POST /v1/pqc/hello (JSON capability negotiation + T_neg signature)
 * - POST /v1/pqc/rpc   (48B Sign-then-Encrypt binary envelope, full + ticket + symmetric-only)
 */

import { randomBytes } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  canonicalizeJcs,
  NobleCryptoProvider,
  zeroize,
} from './crypto-provider.ts';
import {
  makeNonce,
  openEnvelope,
  parseEnvelopeHeader,
  sealEnvelope,
} from './envelope.ts';
import {
  fromBase64Url,
  InMemoryManifestPinStore,
  PENDING_HANDSHAKE_TTL_MS,
  toBase64Url,
  type AsyncReplayStore,
  type ManifestPinStore,
  type PendingHandshakeStore,
  type SessionStore,
} from './stores.ts';
import {
  Direction,
  Flags,
  N2NPqcError,
  PqcErrorCode,
  ProfileId,
  TICKET_MAX_AGE_MS,
  type AttestMeta,
  type CryptoProfileId,
  type CryptoProvider,
  type KemKeyPair,
  type ReplayStore,
  type SessionKeys,
  type SignKeyPair,
} from './types.ts';

export const MAX_BODY_BYTES = 1_048_576; // 1 MiB
export const PQC_HELLO_PATH = '/v1/pqc/hello';
export const PQC_RPC_PATH = '/v1/pqc/rpc';

export interface InitiatorHelloPayload {
  nodeId: string;
  keyId: string;
  nonce: string; // base64url
  timestampMs: number;
  supportedProfiles: CryptoProfileId[];
  minProfile: CryptoProfileId;
  signPublicKey: string; // base64url
}

export interface ResponderHelloPayload {
  nodeId: string;
  keyId: string;
  sessionId: string; // base64url (16B)
  nonce: string; // base64url
  timestampMs: number;
  selectedProfile: CryptoProfileId;
  kemPublicKey: string; // base64url
  signPublicKey: string; // base64url
}

export interface HelloResponsePayload {
  responder_hello: ResponderHelloPayload;
  transcript_signature: string; // base64url
}

export interface N2NPqcServerStores {
  replay: AsyncReplayStore | ReplayStore;
  pendingHandshakes: PendingHandshakeStore;
  sessions: SessionStore;
  pins: ManifestPinStore;
}

export interface ToolCallContext {
  sessionIdHex: string;
  profile: CryptoProfileId;
  initiatorNodeId: string;
  initiatorKeyId: string;
  resumed: boolean;
  attested: boolean;
}

export interface N2NPqcServerConfig {
  nodeId: string;
  keyId: string;
  kemKeyPair: KemKeyPair;
  signKeyPair: SignKeyPair;
  stores: N2NPqcServerStores;
  cryptoProvider?: CryptoProvider;
  minProfile?: CryptoProfileId;
  allowSymmetricOnly?: boolean;
  now?: () => number;
  onToolCall: (payload: unknown, ctx: ToolCallContext) => Promise<unknown>;
}

class PayloadTooLargeError extends Error {
  constructor() {
    super('Payload Too Large');
    this.name = 'PayloadTooLargeError';
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

function selectProfile(
  a: CryptoProfileId[],
  b: CryptoProfileId[],
  minRequired: CryptoProfileId,
): CryptoProfileId {
  let selected: CryptoProfileId | undefined;
  if (a.includes(ProfileId.HYBRID_PQC) && b.includes(ProfileId.HYBRID_PQC)) {
    selected = ProfileId.HYBRID_PQC;
  } else if (
    a.includes(ProfileId.CLASSICAL) &&
    b.includes(ProfileId.CLASSICAL)
  ) {
    selected = ProfileId.CLASSICAL;
  }
  if (selected === undefined || selected < minRequired) {
    throw new N2NPqcError(
      PqcErrorCode.DOWNGRADE_DETECTED,
      'ERR_CRYPTO_DOWNGRADE_DETECTED',
    );
  }
  return selected;
}

function errorHttpStatus(code: number): number {
  switch (code) {
    case PqcErrorCode.DOWNGRADE_DETECTED:
      return 403;
    case PqcErrorCode.SIGNATURE_INVALID:
    case PqcErrorCode.SESSION_EXPIRED:
      return 401;
    case PqcErrorCode.REPLAY_DETECTED:
    case PqcErrorCode.TIMESTAMP_SKEW:
    case PqcErrorCode.KEM_DECAPSULATION_FAILED:
    default:
      return 400;
  }
}

function writeJson(
  res: ServerResponse,
  status: number,
  body: unknown,
): void {
  const raw = Buffer.from(JSON.stringify(body), 'utf8');
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': raw.byteLength,
  });
  res.end(raw);
}

function writeBinary(res: ServerResponse, status: number, body: Uint8Array): void {
  res.writeHead(status, {
    'content-type': 'application/octet-stream',
    'content-length': body.byteLength,
  });
  res.end(body);
}

function writeRpcError(res: ServerResponse, err: N2NPqcError): void {
  writeJson(res, errorHttpStatus(err.code), {
    jsonrpc: '2.0',
    error: { code: err.code, message: err.symbol },
    id: null,
  });
}

async function readBody(
  req: IncomingMessage,
  maxBytes: number = MAX_BODY_BYTES,
): Promise<Uint8Array> {
  const contentLengthHeader = req.headers['content-length'];
  if (typeof contentLengthHeader === 'string') {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      req.pause();
      throw new PayloadTooLargeError();
    }
  }

  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      req.pause();
      throw new PayloadTooLargeError();
    }
    chunks.push(buf);
  }
  return new Uint8Array(Buffer.concat(chunks, total));
}

function parseInitiatorHello(raw: Uint8Array): InitiatorHelloPayload {
  let obj: unknown;
  try {
    obj = JSON.parse(Buffer.from(raw).toString('utf8'));
  } catch {
    throw new N2NPqcError(
      PqcErrorCode.SIGNATURE_INVALID,
      'ERR_SIGNATURE_INVALID',
    );
  }
  if (!obj || typeof obj !== 'object') {
    throw new N2NPqcError(
      PqcErrorCode.SIGNATURE_INVALID,
      'ERR_SIGNATURE_INVALID',
    );
  }
  const h = obj as Record<string, unknown>;
  if (
    typeof h.nodeId !== 'string' ||
    h.nodeId.length === 0 ||
    typeof h.keyId !== 'string' ||
    h.keyId.length === 0 ||
    typeof h.nonce !== 'string' ||
    typeof h.timestampMs !== 'number' ||
    !Array.isArray(h.supportedProfiles) ||
    typeof h.minProfile !== 'number' ||
    typeof h.signPublicKey !== 'string'
  ) {
    throw new N2NPqcError(
      PqcErrorCode.SIGNATURE_INVALID,
      'ERR_SIGNATURE_INVALID',
    );
  }
  return {
    nodeId: h.nodeId,
    keyId: h.keyId,
    nonce: h.nonce,
    timestampMs: h.timestampMs,
    supportedProfiles: h.supportedProfiles as CryptoProfileId[],
    minProfile: h.minProfile as CryptoProfileId,
    signPublicKey: h.signPublicKey,
  };
}

export class N2NPqcServer {
  private readonly cfg: N2NPqcServerConfig;
  private readonly provider: CryptoProvider;
  private readonly minProfile: CryptoProfileId;
  private readonly allowSymmetricOnly: boolean;
  private readonly now: () => number;

  constructor(config: N2NPqcServerConfig) {
    this.cfg = config;
    this.provider = config.cryptoProvider ?? new NobleCryptoProvider();
    this.minProfile = config.minProfile ?? ProfileId.HYBRID_PQC;
    this.allowSymmetricOnly = config.allowSymmetricOnly ?? false;
    this.now = config.now ?? (() => Date.now());
  }

  public createHttpHandler(): (
    req: IncomingMessage,
    res: ServerResponse,
  ) => void {
    return (req, res) => {
      void this.handleRequest(req, res);
    };
  }

  public async handleRequest(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const pathname = (req.url ?? '/').split('?')[0];
    if (req.method !== 'POST') {
      writeJson(res, 405, {
        jsonrpc: '2.0',
        error: { code: -32600, message: 'METHOD_NOT_ALLOWED' },
        id: null,
      });
      return;
    }

    try {
      if (pathname === PQC_HELLO_PATH) {
        const body = await readBody(req, MAX_BODY_BYTES);
        await this.handleHello(body, res);
        return;
      }
      if (pathname === PQC_RPC_PATH) {
        const body = await readBody(req, MAX_BODY_BYTES);
        await this.handleRpc(body, res);
        return;
      }
      writeJson(res, 404, {
        jsonrpc: '2.0',
        error: { code: -32601, message: 'NOT_FOUND' },
        id: null,
      });
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        const raw = Buffer.from(
          JSON.stringify({
            jsonrpc: '2.0',
            error: { code: -32600, message: 'PAYLOAD_TOO_LARGE' },
            id: null,
          }),
          'utf8',
        );
        res.writeHead(413, {
          'content-type': 'application/json; charset=utf-8',
          'content-length': raw.byteLength,
          connection: 'close',
        });
        res.end(raw, () => {
          req.socket?.end();
          // Safety net for half-open clients that never send FIN.
          setTimeout(() => req.socket?.destroy(), 1000).unref();
        });
        return;
      }
      if (err instanceof N2NPqcError) {
        writeRpcError(res, err);
        return;
      }
      writeJson(res, 500, {
        jsonrpc: '2.0',
        error: { code: -32603, message: 'INTERNAL_ERROR' },
        id: null,
      });
    }
  }

  private async handleHello(
    body: Uint8Array,
    res: ServerResponse,
  ): Promise<void> {
    const initiatorHello = parseInitiatorHello(body);
    const initiatorSignPk = fromBase64Url(initiatorHello.signPublicKey);
    const serverSupported: CryptoProfileId[] = [this.cfg.kemKeyPair.profile];
    if (this.cfg.kemKeyPair.profile === ProfileId.HYBRID_PQC) {
      serverSupported.push(ProfileId.CLASSICAL);
    }

    const existingPin = await this.cfg.stores.pins.get(initiatorHello.nodeId);
    const effectiveMin = (
      existingPin
        ? Math.max(
            this.minProfile,
            initiatorHello.minProfile,
            existingPin.minProfile,
          )
        : Math.max(this.minProfile, initiatorHello.minProfile)
    ) as CryptoProfileId;

    const selectedProfile = selectProfile(
      initiatorHello.supportedProfiles,
      serverSupported,
      effectiveMin,
    );

    if (existingPin && !bytesEqual(existingPin.signPublicKey, initiatorSignPk)) {
      throw new N2NPqcError(
        PqcErrorCode.DOWNGRADE_DETECTED,
        'ERR_CRYPTO_DOWNGRADE_DETECTED',
      );
    }

    await this.cfg.stores.pins.pin({
      nodeId: initiatorHello.nodeId,
      minProfile: selectedProfile,
      signPublicKey: initiatorSignPk,
    });

    const nowMs = this.now();
    const sessionId = randomBytes(16);
    const sessionIdHex = toHex(sessionId);

    const responderHello: ResponderHelloPayload = {
      nodeId: this.cfg.nodeId,
      keyId: this.cfg.keyId,
      sessionId: toBase64Url(sessionId),
      nonce: toBase64Url(randomBytes(16)),
      timestampMs: nowMs,
      selectedProfile,
      kemPublicKey: toBase64Url(this.cfg.kemKeyPair.publicKey),
      signPublicKey: toBase64Url(this.cfg.signKeyPair.publicKey),
    };

    const transcriptHash = this.provider.computeNegotiationTranscript(
      initiatorHello,
      responderHello,
      selectedProfile,
    );

    const meta: AttestMeta = {
      profile: selectedProfile,
      canonicalizationId: 0x01,
      sessionId,
      timestampMs: nowMs,
      keyId: this.cfg.keyId,
      receiverNodeId: initiatorHello.nodeId,
    };

    const transcriptSig = this.provider.signAttestation(
      transcriptHash,
      meta,
      this.cfg.signKeyPair,
    );

    await this.cfg.stores.pendingHandshakes.set(
      {
        sessionIdHex,
        profile: selectedProfile,
        transcriptHash,
        initiatorNodeId: initiatorHello.nodeId,
        initiatorKeyId: initiatorHello.keyId,
        initiatorSignPublicKey: initiatorSignPk,
        expiresAtMs: nowMs + PENDING_HANDSHAKE_TTL_MS,
      },
      PENDING_HANDSHAKE_TTL_MS,
    );

    const response: HelloResponsePayload = {
      responder_hello: responderHello,
      transcript_signature: toBase64Url(transcriptSig),
    };
    writeJson(res, 200, response);
  }

  private async handleRpc(
    frame: Uint8Array,
    res: ServerResponse,
  ): Promise<void> {
    const nowMs = this.now();
    const parsed = parseEnvelopeHeader(frame, nowMs);
    const sessionIdHex = toHex(parsed.sessionId);
    const nonceHex = toHex(parsed.nonce);

    const inserted = await this.cfg.stores.replay.recordIfAbsent(
      sessionIdHex,
      nonceHex,
      TICKET_MAX_AGE_MS,
      nowMs,
    );
    if (!inserted) {
      throw new N2NPqcError(
        PqcErrorCode.REPLAY_DETECTED,
        'ERR_REPLAY_DETECTED',
      );
    }

    if (parsed.kemCtLen > 0) {
      await this.handleInitialFrame(parsed, sessionIdHex, nowMs, res);
      return;
    }

    if ((parsed.flags & Flags.SESSION_TICKET) !== 0 && parsed.kemCtLen === 0) {
      await this.handleResumedFrame(parsed, sessionIdHex, nowMs, res);
      return;
    }

    throw new N2NPqcError(
      PqcErrorCode.SIGNATURE_INVALID,
      'ERR_SIGNATURE_INVALID',
    );
  }

  private async handleInitialFrame(
    parsed: ReturnType<typeof parseEnvelopeHeader>,
    sessionIdHex: string,
    nowMs: number,
    res: ServerResponse,
  ): Promise<void> {
    const pending = await this.cfg.stores.pendingHandshakes.consume(
      sessionIdHex,
      nowMs,
    );
    if (!pending) {
      throw new N2NPqcError(
        PqcErrorCode.SESSION_EXPIRED,
        'ERR_SESSION_EXPIRED_OR_RESYNC',
      );
    }
    if (parsed.profile !== pending.profile || parsed.sigLen === 0) {
      throw new N2NPqcError(
        PqcErrorCode.SIGNATURE_INVALID,
        'ERR_SIGNATURE_INVALID',
      );
    }

    const session = this.provider.decapsulateSession(
      parsed.kemCiphertext,
      this.cfg.kemKeyPair,
      {
        profile: pending.profile,
        sessionId: parsed.sessionId,
        senderNodeId: pending.initiatorNodeId,
        receiverNodeId: this.cfg.nodeId,
        transcriptHash: pending.transcriptHash,
      },
      nowMs,
    );

    const opened = openEnvelope(parsed, session.kTx);
    const reqMeta: AttestMeta = {
      profile: pending.profile,
      canonicalizationId: 0x01,
      sessionId: parsed.sessionId,
      timestampMs: parsed.timestampMs,
      keyId: pending.initiatorKeyId,
      receiverNodeId: this.cfg.nodeId,
    };
    const valid = this.provider.verifyAttestation(
      opened.canonicalPayload,
      opened.signature,
      reqMeta,
      pending.initiatorSignPublicKey,
    );
    if (!valid) {
      throw new N2NPqcError(
        PqcErrorCode.SIGNATURE_INVALID,
        'ERR_SIGNATURE_INVALID',
      );
    }

    await this.cfg.stores.sessions.set(
      {
        session,
        initiatorNodeId: pending.initiatorNodeId,
        initiatorKeyId: pending.initiatorKeyId,
        initiatorSignPublicKey: pending.initiatorSignPublicKey,
        receiverNodeId: this.cfg.nodeId,
        createdAtMs: nowMs,
      },
      TICKET_MAX_AGE_MS,
    );

    const requestObj = JSON.parse(
      Buffer.from(opened.canonicalPayload).toString('utf8'),
    );
    const resultObj = await this.cfg.onToolCall(requestObj, {
      sessionIdHex,
      profile: pending.profile,
      initiatorNodeId: pending.initiatorNodeId,
      initiatorKeyId: pending.initiatorKeyId,
      resumed: false,
      attested: true,
    });

    const respPayload = canonicalizeJcs(resultObj);
    const respTs = this.now();
    const respNonce = makeNonce(Direction.RX, 0n);
    const respMeta: AttestMeta = {
      profile: pending.profile,
      canonicalizationId: 0x01,
      sessionId: parsed.sessionId,
      timestampMs: respTs,
      keyId: this.cfg.keyId,
      receiverNodeId: pending.initiatorNodeId,
    };
    const respSig = this.provider.signAttestation(
      respPayload,
      respMeta,
      this.cfg.signKeyPair,
    );

    const respFrame = sealEnvelope({
      profile: pending.profile,
      flags: Flags.NONE,
      sessionId: parsed.sessionId,
      nonce: respNonce,
      timestampMs: respTs,
      aeadKey: session.kRx,
      canonicalPayload: respPayload,
      signature: respSig,
    });
    writeBinary(res, 200, respFrame);
  }

  private async handleResumedFrame(
    parsed: ReturnType<typeof parseEnvelopeHeader>,
    sessionIdHex: string,
    nowMs: number,
    res: ServerResponse,
  ): Promise<void> {
    const stored = await this.cfg.stores.sessions.consumeFrame(
      sessionIdHex,
      nowMs,
    );
    if (parsed.profile !== stored.session.profile) {
      throw new N2NPqcError(
        PqcErrorCode.DOWNGRADE_DETECTED,
        'ERR_CRYPTO_DOWNGRADE_DETECTED',
      );
    }

    let kTxMsg: Uint8Array | undefined;
    let opened: { canonicalPayload: Uint8Array; signature: Uint8Array };
    try {
      kTxMsg = this.provider.deriveResumedFrameKey(
        stored.session,
        Direction.TX,
        parsed.nonce,
        nowMs,
      );
      opened = openEnvelope(parsed, kTxMsg);
    } finally {
      zeroize(kTxMsg);
    }

    const reqAttested = parsed.sigLen > 0;
    if (!reqAttested && !this.allowSymmetricOnly) {
      throw new N2NPqcError(
        PqcErrorCode.SIGNATURE_INVALID,
        'ERR_SIGNATURE_INVALID',
      );
    }
    if (reqAttested) {
      const reqMeta: AttestMeta = {
        profile: stored.session.profile,
        canonicalizationId: 0x01,
        sessionId: parsed.sessionId,
        timestampMs: parsed.timestampMs,
        keyId: stored.initiatorKeyId,
        receiverNodeId: this.cfg.nodeId,
      };
      const valid = this.provider.verifyAttestation(
        opened.canonicalPayload,
        opened.signature,
        reqMeta,
        stored.initiatorSignPublicKey,
      );
      if (!valid) {
        throw new N2NPqcError(
          PqcErrorCode.SIGNATURE_INVALID,
          'ERR_SIGNATURE_INVALID',
        );
      }
    }

    const requestObj = JSON.parse(
      Buffer.from(opened.canonicalPayload).toString('utf8'),
    );
    const resultObj = await this.cfg.onToolCall(requestObj, {
      sessionIdHex,
      profile: stored.session.profile,
      initiatorNodeId: stored.initiatorNodeId,
      initiatorKeyId: stored.initiatorKeyId,
      resumed: true,
      attested: reqAttested,
    });

    const respPayload = canonicalizeJcs(resultObj);
    const respTs = this.now();
    const respNonce = makeNonce(Direction.RX, BigInt(stored.session.framesUsed));
    let respSig: Uint8Array | undefined;
    if (reqAttested) {
      const respMeta: AttestMeta = {
        profile: stored.session.profile,
        canonicalizationId: 0x01,
        sessionId: parsed.sessionId,
        timestampMs: respTs,
        keyId: this.cfg.keyId,
        receiverNodeId: stored.initiatorNodeId,
      };
      respSig = this.provider.signAttestation(
        respPayload,
        respMeta,
        this.cfg.signKeyPair,
      );
    }

    let kRxMsg: Uint8Array | undefined;
    try {
      kRxMsg = this.provider.deriveResumedFrameKey(
        stored.session,
        Direction.RX,
        respNonce,
        respTs,
      );
      const respFrame = sealEnvelope({
        profile: stored.session.profile,
        flags: Flags.SESSION_TICKET,
        sessionId: parsed.sessionId,
        nonce: respNonce,
        timestampMs: respTs,
        aeadKey: kRxMsg,
        canonicalPayload: respPayload,
        ...(respSig ? { signature: respSig } : {}),
      });
      writeBinary(res, 200, respFrame);
    } finally {
      zeroize(kRxMsg);
    }
  }
}

/* -------------------------------------------------------------------------- */
/*                               N2NPqcClient                                 */
/* -------------------------------------------------------------------------- */

export interface N2NPqcClientConfig {
  baseUrl: string;
  nodeId: string;
  keyId: string;
  signKeyPair: SignKeyPair;
  serverNodeId: string;
  cryptoProvider?: CryptoProvider;
  pinStore?: ManifestPinStore;
  minProfile?: CryptoProfileId;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

interface ActiveClientSession {
  session: SessionKeys;
  kemCiphertext: Uint8Array;
  peerKeyId: string;
  peerSignPublicKey: Uint8Array;
  handshakeSent: boolean;
  seq: bigint;
}

export interface CallToolOptions {
  attest?: boolean;
}

export interface CallToolResult<T = unknown> {
  result: T;
  requestHeader: {
    profile: CryptoProfileId;
    flags: number;
    kemCtLen: number;
    sigLen: number;
    sessionIdHex: string;
  };
}

export class N2NPqcClient {
  private readonly cfg: N2NPqcClientConfig;
  private readonly provider: CryptoProvider;
  private readonly pinStore: ManifestPinStore;
  private readonly minProfile: CryptoProfileId;
  private readonly fetchFn: typeof fetch;
  private readonly now: () => number;
  private active: ActiveClientSession | null = null;

  constructor(config: N2NPqcClientConfig) {
    this.cfg = config;
    this.provider = config.cryptoProvider ?? new NobleCryptoProvider();
    this.pinStore = config.pinStore ?? new InMemoryManifestPinStore();
    this.minProfile = config.minProfile ?? ProfileId.HYBRID_PQC;
    this.fetchFn = config.fetchImpl ?? globalThis.fetch;
    this.now = config.now ?? (() => Date.now());
  }

  public getActiveSessionIdHex(): string | null {
    return this.active ? toHex(this.active.session.sessionId) : null;
  }

  public async connect(): Promise<void> {
    const nowMs = this.now();
    const supportedProfiles: CryptoProfileId[] =
      this.cfg.signKeyPair.profile === ProfileId.HYBRID_PQC
        ? [ProfileId.HYBRID_PQC, ProfileId.CLASSICAL]
        : [ProfileId.CLASSICAL];

    // Local initiator_hello kept in memory so T_neg is strictly computed locally.
    const localInitiatorHello: InitiatorHelloPayload = {
      nodeId: this.cfg.nodeId,
      keyId: this.cfg.keyId,
      nonce: toBase64Url(randomBytes(16)),
      timestampMs: nowMs,
      supportedProfiles,
      minProfile: this.minProfile,
      signPublicKey: toBase64Url(this.cfg.signKeyPair.publicKey),
    };

    const url = `${this.cfg.baseUrl.replace(/\/$/, '')}${PQC_HELLO_PATH}`;
    const res = await this.fetchFn(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(localInitiatorHello),
    });

    if (!res.ok) {
      const errBody = (await res.json().catch(() => null)) as {
        error?: { code?: number; message?: string };
      } | null;
      if (errBody?.error?.code && errBody?.error?.message) {
        throw new N2NPqcError(
          errBody.error.code as N2NPqcError['code'],
          errBody.error.message,
        );
      }
      throw new N2NPqcError(
        PqcErrorCode.DOWNGRADE_DETECTED,
        'ERR_CRYPTO_DOWNGRADE_DETECTED',
      );
    }

    const helloRes = (await res.json()) as HelloResponsePayload;
    const responderHello = helloRes.responder_hello;
    if (
      !responderHello ||
      typeof responderHello.selectedProfile !== 'number' ||
      typeof responderHello.sessionId !== 'string' ||
      typeof responderHello.kemPublicKey !== 'string' ||
      typeof responderHello.signPublicKey !== 'string' ||
      typeof helloRes.transcript_signature !== 'string'
    ) {
      throw new N2NPqcError(
        PqcErrorCode.DOWNGRADE_DETECTED,
        'ERR_CRYPTO_DOWNGRADE_DETECTED',
      );
    }

    const existingPin = await this.pinStore.get(responderHello.nodeId);
    const requiredMin = (
      existingPin
        ? Math.max(this.minProfile, existingPin.minProfile)
        : this.minProfile
    ) as CryptoProfileId;

    if (responderHello.selectedProfile < requiredMin) {
      throw new N2NPqcError(
        PqcErrorCode.DOWNGRADE_DETECTED,
        'ERR_CRYPTO_DOWNGRADE_DETECTED',
      );
    }

    const peerSignPk = fromBase64Url(responderHello.signPublicKey);
    const peerKemPk = fromBase64Url(responderHello.kemPublicKey);
    const sessionId = fromBase64Url(responderHello.sessionId);
    const transcriptSig = fromBase64Url(helloRes.transcript_signature);

    const expectedTranscript = this.provider.computeNegotiationTranscript(
      localInitiatorHello,
      responderHello,
      responderHello.selectedProfile,
    );

    const verifyMeta: AttestMeta = {
      profile: responderHello.selectedProfile,
      canonicalizationId: 0x01,
      sessionId,
      timestampMs: responderHello.timestampMs,
      keyId: responderHello.keyId,
      receiverNodeId: this.cfg.nodeId,
    };

    const valid = this.provider.verifyAttestation(
      expectedTranscript,
      transcriptSig,
      verifyMeta,
      peerSignPk,
    );
    if (!valid) {
      throw new N2NPqcError(
        PqcErrorCode.DOWNGRADE_DETECTED,
        'ERR_CRYPTO_DOWNGRADE_DETECTED',
      );
    }

    await this.pinStore.pin({
      nodeId: responderHello.nodeId,
      minProfile: responderHello.selectedProfile,
      signPublicKey: peerSignPk,
      kemPublicKey: peerKemPk,
    });

    const { ciphertext, session } = this.provider.encapsulateSession(
      peerKemPk,
      {
        profile: responderHello.selectedProfile,
        sessionId,
        senderNodeId: this.cfg.nodeId,
        receiverNodeId: responderHello.nodeId,
        transcriptHash: expectedTranscript,
      },
      nowMs,
    );

    this.active = {
      session,
      kemCiphertext: ciphertext,
      peerKeyId: responderHello.keyId,
      peerSignPublicKey: peerSignPk,
      handshakeSent: false,
      seq: 0n,
    };
  }

  public async callTool<T = unknown>(
    mcpPayload: unknown,
    opts: CallToolOptions = {},
    _retried = false,
  ): Promise<CallToolResult<T>> {
    if (!this.active) {
      await this.connect();
    }
    const active = this.active!;
    const isInitial = !active.handshakeSent;
    const attest = isInitial ? true : (opts.attest ?? true);
    const nowMs = this.now();
    const payloadBytes = canonicalizeJcs(mcpPayload);
    const seq = isInitial ? 0n : active.seq;
    const nonce = makeNonce(Direction.TX, seq);

    let signature: Uint8Array | undefined;
    if (attest) {
      const meta: AttestMeta = {
        profile: active.session.profile,
        canonicalizationId: 0x01,
        sessionId: active.session.sessionId,
        timestampMs: nowMs,
        keyId: this.cfg.keyId,
        receiverNodeId: this.cfg.serverNodeId,
      };
      signature = this.provider.signAttestation(
        payloadBytes,
        meta,
        this.cfg.signKeyPair,
      );
    }

    let requestFrame: Uint8Array;
    if (isInitial) {
      requestFrame = sealEnvelope({
        profile: active.session.profile,
        flags: Flags.NONE,
        sessionId: active.session.sessionId,
        nonce,
        timestampMs: nowMs,
        aeadKey: active.session.kTx,
        canonicalPayload: payloadBytes,
        signature,
        kemCiphertext: active.kemCiphertext,
      });
    } else {
      let kTxMsg: Uint8Array | undefined;
      try {
        kTxMsg = this.provider.deriveResumedFrameKey(
          active.session,
          Direction.TX,
          nonce,
          nowMs,
        );
        requestFrame = sealEnvelope({
          profile: active.session.profile,
          flags: Flags.SESSION_TICKET,
          sessionId: active.session.sessionId,
          nonce,
          timestampMs: nowMs,
          aeadKey: kTxMsg,
          canonicalPayload: payloadBytes,
          ...(signature ? { signature } : {}),
        });
      } finally {
        zeroize(kTxMsg);
      }
    }

    const parsedReq = parseEnvelopeHeader(requestFrame, nowMs);
    const url = `${this.cfg.baseUrl.replace(/\/$/, '')}${PQC_RPC_PATH}`;
    const res = await this.fetchFn(url, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: Buffer.from(requestFrame),
    });

    if (!res.ok) {
      const errBody = (await res.json().catch(() => null)) as {
        error?: { code?: number; message?: string };
      } | null;
      const errCode = errBody?.error?.code;
      const errSymbol = errBody?.error?.message ?? 'ERR_SIGNATURE_INVALID';
      if (errCode === PqcErrorCode.SESSION_EXPIRED && !_retried) {
        this.active = null;
        return this.callTool<T>(mcpPayload, opts, true);
      }
      throw new N2NPqcError(
        (errCode ?? PqcErrorCode.SIGNATURE_INVALID) as N2NPqcError['code'],
        errSymbol,
      );
    }

    const respBytes = new Uint8Array(await res.arrayBuffer());
    const respNowMs = this.now();
    const parsedResp = parseEnvelopeHeader(respBytes, respNowMs);

    let opened: { canonicalPayload: Uint8Array; signature: Uint8Array };
    if (isInitial) {
      opened = openEnvelope(parsedResp, active.session.kRx);
    } else {
      let kRxMsg: Uint8Array | undefined;
      try {
        kRxMsg = this.provider.deriveResumedFrameKey(
          active.session,
          Direction.RX,
          parsedResp.nonce,
          respNowMs,
        );
        opened = openEnvelope(parsedResp, kRxMsg);
      } finally {
        zeroize(kRxMsg);
      }
    }

    if (attest) {
      const respMeta: AttestMeta = {
        profile: active.session.profile,
        canonicalizationId: 0x01,
        sessionId: active.session.sessionId,
        timestampMs: parsedResp.timestampMs,
        keyId: active.peerKeyId,
        receiverNodeId: this.cfg.nodeId,
      };
      const valid = this.provider.verifyAttestation(
        opened.canonicalPayload,
        opened.signature,
        respMeta,
        active.peerSignPublicKey,
      );
      if (!valid) {
        throw new N2NPqcError(
          PqcErrorCode.SIGNATURE_INVALID,
          'ERR_SIGNATURE_INVALID',
        );
      }
    }

    active.handshakeSent = true;
    active.seq = seq + 1n;

    return {
      result: JSON.parse(
        Buffer.from(opened.canonicalPayload).toString('utf8'),
      ) as T,
      requestHeader: {
        profile: parsedReq.profile,
        flags: parsedReq.flags,
        kemCtLen: parsedReq.kemCtLen,
        sigLen: parsedReq.sigLen,
        sessionIdHex: toHex(parsedReq.sessionId),
      },
    };
  }
}
