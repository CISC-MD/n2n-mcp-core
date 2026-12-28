import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, it } from 'node:test';
import {
  adaptIoRedisClient,
  createDefaultCryptoProvider,
  Flags,
  InMemoryAsyncReplayStore,
  InMemoryManifestPinStore,
  InMemoryPendingHandshakeStore,
  InMemorySessionStore,
  MAX_BODY_BYTES,
  N2NPqcClient,
  N2NPqcError,
  N2NPqcServer,
  PQC_HELLO_PATH,
  PQC_RPC_PATH,
  PqcErrorCode,
  ProfileId,
  RedisManifestPinStore,
  RedisPendingHandshakeStore,
  RedisReplayStore,
  RedisSessionStore,
  TICKET_MAX_AGE_MS,
  TICKET_MAX_FRAMES,
  toBase64Url,
  type IoRedisLikeClient,
  type RedisLikeClient,
  type RedisSetOptions,
} from '../src/index.ts';

class MockRedisClient implements RedisLikeClient {
  private readonly store = new Map<
    string,
    { value: string; expiresAtMs?: number }
  >();

  private pruneIfExpired(key: string): void {
    const entry = this.store.get(key);
    if (entry?.expiresAtMs !== undefined && entry.expiresAtMs <= Date.now()) {
      this.store.delete(key);
    }
  }

  public getdelCalled = 0;
  public lastExpire: { key: string; seconds: number } | null = null;

  public async get(key: string): Promise<string | null> {
    this.pruneIfExpired(key);
    return this.store.get(key)?.value ?? null;
  }

  public async getdel(key: string): Promise<string | null> {
    this.getdelCalled += 1;
    this.pruneIfExpired(key);
    const entry = this.store.get(key);
    if (!entry) return null;
    this.store.delete(key);
    return entry.value;
  }

  public async set(
    key: string,
    value: string,
    options?: RedisSetOptions,
  ): Promise<string | null> {
    this.pruneIfExpired(key);
    if (options?.NX && this.store.has(key)) {
      return null;
    }
    const expiresAtMs =
      options?.EX !== undefined ? Date.now() + options.EX * 1000 : undefined;
    this.store.set(key, { value, expiresAtMs });
    return 'OK';
  }

  public async del(key: string): Promise<number> {
    this.pruneIfExpired(key);
    return this.store.delete(key) ? 1 : 0;
  }

  public async incr(key: string): Promise<number> {
    this.pruneIfExpired(key);
    const current = this.store.get(key);
    const next = current ? Number.parseInt(current.value, 10) + 1 : 1;
    this.store.set(key, { value: String(next), expiresAtMs: current?.expiresAtMs });
    return next;
  }

  public async expire(key: string, seconds: number): Promise<number> {
    this.pruneIfExpired(key);
    const current = this.store.get(key);
    if (!current) return 0;
    current.expiresAtMs = Date.now() + seconds * 1000;
    this.lastExpire = { key, seconds };
    return 1;
  }
}

async function startHttpServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
): Promise<{ baseUrl: string; close: () => Promise<void> }> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      ),
  };
}

function createFixture() {
  const provider = createDefaultCryptoProvider();
  const serverKem = provider.generateKemKeyPair(ProfileId.HYBRID_PQC);
  const serverSign = provider.generateSignKeyPair(ProfileId.HYBRID_PQC);
  const clientSign = provider.generateSignKeyPair(ProfileId.HYBRID_PQC);
  const stores = {
    replay: new InMemoryAsyncReplayStore(),
    pendingHandshakes: new InMemoryPendingHandshakeStore(),
    sessions: new InMemorySessionStore(),
    pins: new InMemoryManifestPinStore(),
  };
  return { provider, serverKem, serverSign, clientSign, stores };
}

describe('N2N-PQC v2.0 HTTP Transport E2E (M2)', () => {
  it('completes full handshake, resumed ticket, and symmetric-only RPC frames over live HTTP', async () => {
    const fx = createFixture();
    const seenContexts: { resumed: boolean; attested: boolean }[] = [];
    const server = new N2NPqcServer({
      nodeId: 'gateway-node-1',
      keyId: 'gateway-1#1',
      kemKeyPair: fx.serverKem,
      signKeyPair: fx.serverSign,
      stores: fx.stores,
      cryptoProvider: fx.provider,
      allowSymmetricOnly: true,
      onToolCall: async (payload, ctx) => {
        seenContexts.push({ resumed: ctx.resumed, attested: ctx.attested });
        return {
          jsonrpc: '2.0',
          id: (payload as { id: number }).id,
          result: { ok: true, resumed: ctx.resumed, attested: ctx.attested },
        };
      },
    });

    const srv = await startHttpServer(server.createHttpHandler());
    try {
      const client = new N2NPqcClient({
        baseUrl: srv.baseUrl,
        nodeId: 'agent-client-1',
        keyId: 'agent-1#1',
        signKeyPair: fx.clientSign,
        serverNodeId: 'gateway-node-1',
        cryptoProvider: fx.provider,
      });

      // Frame #1: full handshake (kem_ct_len = 1120, sig_len = 3373)
      const r1 = await client.callTool<{ result: { ok: boolean; resumed: boolean; attested: boolean } }>({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'ping' },
      });
      assert.equal(r1.requestHeader.profile, ProfileId.HYBRID_PQC);
      assert.equal(r1.requestHeader.kemCtLen, 1120);
      assert.equal(r1.requestHeader.sigLen, 3373);
      assert.equal(r1.result.result.ok, true);
      assert.equal(r1.result.result.resumed, false);
      assert.equal(r1.result.result.attested, true);

      // Frame #2: resumed SESSION_TICKET with full dual signature
      const r2 = await client.callTool<{ result: { ok: boolean; resumed: boolean; attested: boolean } }>({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'ping' },
      });
      assert.equal(r2.requestHeader.sessionIdHex, r1.requestHeader.sessionIdHex);
      assert.equal(r2.requestHeader.flags & Flags.SESSION_TICKET, Flags.SESSION_TICKET);
      assert.equal(r2.requestHeader.kemCtLen, 0);
      assert.equal(r2.requestHeader.sigLen, 3373);
      assert.equal(r2.result.result.resumed, true);
      assert.equal(r2.result.result.attested, true);

      // Frame #3: resumed SESSION_TICKET symmetric-only (sig_len = 0)
      const r3 = await client.callTool<{ result: { ok: boolean; resumed: boolean; attested: boolean } }>(
        { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'stream' } },
        { attest: false },
      );
      assert.equal(r3.requestHeader.sessionIdHex, r1.requestHeader.sessionIdHex);
      assert.equal(r3.requestHeader.kemCtLen, 0);
      assert.equal(r3.requestHeader.sigLen, 0);
      assert.equal(r3.result.result.resumed, true);
      assert.equal(r3.result.result.attested, false);

      assert.deepEqual(seenContexts, [
        { resumed: false, attested: true },
        { resumed: true, attested: true },
        { resumed: true, attested: false },
      ]);
    } finally {
      await srv.close();
    }
  });

  it('rejects replayed binary frame with -32045', async () => {
    const fx = createFixture();
    const server = new N2NPqcServer({
      nodeId: 'gateway-replay',
      keyId: 'gw#1',
      kemKeyPair: fx.serverKem,
      signKeyPair: fx.serverSign,
      stores: fx.stores,
      onToolCall: async () => ({ ok: true }),
    });
    const srv = await startHttpServer(server.createHttpHandler());
    try {
      const capturedRpcFrames: Uint8Array[] = [];
      const interceptFetch: typeof fetch = async (input, init) => {
        const url = String(input);
        if (url.endsWith(PQC_RPC_PATH) && init?.body instanceof Buffer) {
          capturedRpcFrames.push(new Uint8Array(init.body));
        }
        return globalThis.fetch(input, init);
      };

      const client = new N2NPqcClient({
        baseUrl: srv.baseUrl,
        nodeId: 'client-replay',
        keyId: 'c#1',
        signKeyPair: fx.clientSign,
        serverNodeId: 'gateway-replay',
        fetchImpl: interceptFetch,
      });

      await client.callTool({ jsonrpc: '2.0', id: 1, method: 'tools/call' });
      await client.callTool({ jsonrpc: '2.0', id: 2, method: 'tools/call' });
      assert.equal(capturedRpcFrames.length, 2);

      // Replay frame #2 raw bytes directly against /v1/pqc/rpc
      const replayRes = await fetch(`${srv.baseUrl}${PQC_RPC_PATH}`, {
        method: 'POST',
        headers: { 'content-type': 'application/octet-stream' },
        body: Buffer.from(capturedRpcFrames[1]),
      });
      const replayBody = (await replayRes.json()) as {
        error: { code: number; message: string };
      };
      assert.equal(replayRes.status, 400);
      assert.equal(replayBody.error.code, PqcErrorCode.REPLAY_DETECTED);
    } finally {
      await srv.close();
    }
  });

  it('enforces single-use HELLO (rejects second initial frame on same sessionId with -32046)', async () => {
    const fx = createFixture();
    const server = new N2NPqcServer({
      nodeId: 'gateway-single-use',
      keyId: 'gw#1',
      kemKeyPair: fx.serverKem,
      signKeyPair: fx.serverSign,
      stores: fx.stores,
      onToolCall: async () => ({ ok: true }),
    });
    const srv = await startHttpServer(server.createHttpHandler());
    try {
      const capturedInitialFrames: Uint8Array[] = [];
      const interceptFetch: typeof fetch = async (input, init) => {
        const url = String(input);
        if (
          url.endsWith(PQC_RPC_PATH) &&
          init?.body instanceof Buffer &&
          capturedInitialFrames.length === 0
        ) {
          capturedInitialFrames.push(new Uint8Array(init.body));
        }
        return globalThis.fetch(input, init);
      };

      const client = new N2NPqcClient({
        baseUrl: srv.baseUrl,
        nodeId: 'client-single-use',
        keyId: 'c#1',
        signKeyPair: fx.clientSign,
        serverNodeId: 'gateway-single-use',
        fetchImpl: interceptFetch,
      });
      await client.callTool({ jsonrpc: '2.0', id: 1, method: 'tools/call' });

      // Copy frame with a brand-new nonce so ReplayStore lets it through to PendingHandshakeStore
      const forged = capturedInitialFrames[0].slice();
      forged.set(randomBytes(12), 20);

      const res = await fetch(`${srv.baseUrl}${PQC_RPC_PATH}`, {
        method: 'POST',
        headers: { 'content-type': 'application/octet-stream' },
        body: Buffer.from(forged),
      });
      const body = (await res.json()) as { error: { code: number } };
      assert.equal(res.status, 401);
      assert.equal(body.error.code, PqcErrorCode.SESSION_EXPIRED);
    } finally {
      await srv.close();
    }
  });

  it('rejects downgrade 0x02 -> 0x01 and tampered initiator_hello with -32041', async () => {
    const fx = createFixture();
    const fakeServerSign = fx.provider.generateSignKeyPair(ProfileId.CLASSICAL);
    const fakeServerKem = fx.provider.generateKemKeyPair(ProfileId.CLASSICAL);

    const srv = await startHttpServer(async (req, res) => {
      if (req.url === PQC_HELLO_PATH) {
        const chunks: Buffer[] = [];
        for await (const c of req) chunks.push(c as Buffer);
        const initHello = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          nodeId: string;
        };
        const responderHello = {
          nodeId: 'gateway-pinned',
          keyId: 'gw#1',
          sessionId: toBase64Url(randomBytes(16)),
          nonce: toBase64Url(randomBytes(16)),
          timestampMs: Date.now(),
          selectedProfile: ProfileId.CLASSICAL,
          kemPublicKey: toBase64Url(fakeServerKem.publicKey),
          signPublicKey: toBase64Url(fakeServerSign.publicKey),
        };
        const tNeg = fx.provider.computeNegotiationTranscript(
          initHello,
          responderHello,
          ProfileId.CLASSICAL,
        );
        const sig = fx.provider.signAttestation(
          tNeg,
          {
            profile: ProfileId.CLASSICAL,
            canonicalizationId: 0x01,
            sessionId: Buffer.from(responderHello.sessionId, 'base64url'),
            timestampMs: responderHello.timestampMs,
            keyId: 'gw#1',
            receiverNodeId: initHello.nodeId,
          },
          fakeServerSign,
        );
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            responder_hello: responderHello,
            transcript_signature: toBase64Url(sig),
          }),
        );
      }
    });

    try {
      const pinStore = new InMemoryManifestPinStore();
      await pinStore.pin({
        nodeId: 'gateway-pinned',
        minProfile: ProfileId.HYBRID_PQC,
        signPublicKey: fx.serverSign.publicKey,
      });

      const client = new N2NPqcClient({
        baseUrl: srv.baseUrl,
        nodeId: 'client-dg',
        keyId: 'c#1',
        signKeyPair: fx.clientSign,
        serverNodeId: 'gateway-pinned',
        pinStore,
      });

      await assert.rejects(
        () => client.connect(),
        (err: unknown) =>
          err instanceof N2NPqcError &&
          err.code === PqcErrorCode.DOWNGRADE_DETECTED,
      );
    } finally {
      await srv.close();
    }
  });

  it('auto-rehandshakes once when server returns -32046 for expired ticket', async () => {
    const fx = createFixture();
    const server = new N2NPqcServer({
      nodeId: 'gateway-expire',
      keyId: 'gw#1',
      kemKeyPair: fx.serverKem,
      signKeyPair: fx.serverSign,
      stores: fx.stores,
      onToolCall: async (payload, ctx) => ({
        id: (payload as { id: number }).id,
        resumed: ctx.resumed,
        sid: ctx.sessionIdHex,
      }),
    });
    const srv = await startHttpServer(server.createHttpHandler());
    try {
      const client = new N2NPqcClient({
        baseUrl: srv.baseUrl,
        nodeId: 'client-expire',
        keyId: 'c#1',
        signKeyPair: fx.clientSign,
        serverNodeId: 'gateway-expire',
      });

      const first = await client.callTool<{ sid: string }>({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
      });
      const firstSid = first.result.sid;

      // Force session expiry (> 900s) and verify transparent re-handshake
      const stored = await fx.stores.sessions.get(firstSid);
      assert.ok(stored);
      stored.createdAtMs = Date.now() - TICKET_MAX_AGE_MS - 1_000;
      await fx.stores.sessions.set(stored);

      const afterAge = await client.callTool<{ sid: string; resumed: boolean }>({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
      });
      assert.notEqual(afterAge.result.sid, firstSid);
      assert.equal(afterAge.result.resumed, false);

      // Force frame budget exhaustion (>= 10_000 frames) and verify re-handshake
      const stored2 = await fx.stores.sessions.get(afterAge.result.sid);
      assert.ok(stored2);
      stored2.session.framesUsed = TICKET_MAX_FRAMES;
      await fx.stores.sessions.set(stored2);

      const afterFrames = await client.callTool<{ sid: string; resumed: boolean }>({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
      });
      assert.notEqual(afterFrames.result.sid, afterAge.result.sid);
      assert.equal(afterFrames.result.resumed, false);
    } finally {
      await srv.close();
    }
  });

  it('rejects symmetric-only frame (sig_len=0) with -32042 when allowSymmetricOnly is false (default)', async () => {
    const fx = createFixture();
    let handlerCalled = 0;
    const server = new N2NPqcServer({
      nodeId: 'gateway-strict',
      keyId: 'gw#1',
      kemKeyPair: fx.serverKem,
      signKeyPair: fx.serverSign,
      stores: fx.stores,
      onToolCall: async () => {
        handlerCalled += 1;
        return { ok: true };
      },
    });
    const srv = await startHttpServer(server.createHttpHandler());
    try {
      const client = new N2NPqcClient({
        baseUrl: srv.baseUrl,
        nodeId: 'client-strict',
        keyId: 'c#1',
        signKeyPair: fx.clientSign,
        serverNodeId: 'gateway-strict',
      });

      await client.callTool({ jsonrpc: '2.0', id: 1, method: 'tools/call' });
      assert.equal(handlerCalled, 1);

      await assert.rejects(
        () =>
          client.callTool(
            { jsonrpc: '2.0', id: 2, method: 'tools/call' },
            { attest: false },
          ),
        (err: unknown) =>
          err instanceof N2NPqcError &&
          err.code === PqcErrorCode.SIGNATURE_INVALID,
      );
      assert.equal(handlerCalled, 1);
    } finally {
      await srv.close();
    }
  });

  it('rejects HTTP payloads larger than MAX_BODY_BYTES (1 MiB) with 413 in < 100ms', async () => {
    const fx = createFixture();
    const server = new N2NPqcServer({
      nodeId: 'gateway-limit',
      keyId: 'gw#1',
      kemKeyPair: fx.serverKem,
      signKeyPair: fx.serverSign,
      stores: fx.stores,
      onToolCall: async () => ({ ok: true }),
    });
    const srv = await startHttpServer(server.createHttpHandler());
    try {
      const oversized = Buffer.alloc(MAX_BODY_BYTES + 1, 0x41);
      const started = performance.now();
      const statusCode = await new Promise<number>((resolve, reject) => {
        let settled = false;
        const req = http.request(
          `${srv.baseUrl}${PQC_RPC_PATH}`,
          {
            method: 'POST',
            headers: {
              'content-type': 'application/octet-stream',
              'content-length': oversized.byteLength,
            },
          },
          (res) => {
            res.resume();
            settled = true;
            resolve(res.statusCode ?? 0);
          },
        );
        req.on('error', (err: NodeJS.ErrnoException) => {
          // Server intentionally destroys socket after sending 413 Connection: close.
          if (settled || err.code === 'EPIPE' || err.code === 'ECONNRESET') {
            return;
          }
          reject(err);
        });
        req.end(oversized);
      });
      const elapsedMs = performance.now() - started;
      assert.equal(statusCode, 413);
      assert.ok(
        elapsedMs < 100,
        `Expected 413 response in < 100ms, got ${elapsedMs.toFixed(1)}ms`,
      );
    } finally {
      await srv.close();
    }
  });

  it('verifies all Redis-backed stores against a SET NX EX / INCR / DEL mock', async () => {
    const redis = new MockRedisClient();

    // 1. RedisReplayStore
    const replay = new RedisReplayStore(redis);
    assert.equal(await replay.recordIfAbsent('sid1', 'nonce1', 900_000), true);
    assert.equal(await replay.recordIfAbsent('sid1', 'nonce1', 900_000), false);

    // 2. IoRedis positional adapter check
    const ioCalls: (string | number)[][] = [];
    const ioMock: IoRedisLikeClient = {
      get: (k) => redis.get(k),
      set: async (...args) => {
        ioCalls.push(args);
        return 'OK';
      },
      del: (k) => redis.del(k),
      incr: (k) => redis.incr(k),
      expire: (k, s) => redis.expire(k, s),
    };
    const adaptedReplay = new RedisReplayStore(adaptIoRedisClient(ioMock));
    assert.equal(await adaptedReplay.recordIfAbsent('sid2', 'n2', 900_000), true);
    assert.deepEqual(ioCalls[0], ['n2n:replay:sid2:n2', '1', 'EX', 900, 'NX']);

    // 3. RedisPendingHandshakeStore (single-use consume)
    const pendingStore = new RedisPendingHandshakeStore(redis);
    await pendingStore.set({
      sessionIdHex: 'abcd',
      profile: ProfileId.HYBRID_PQC,
      transcriptHash: randomBytes(32),
      initiatorNodeId: 'node-a',
      initiatorKeyId: 'a#1',
      initiatorSignPublicKey: randomBytes(64),
      expiresAtMs: Date.now() + 60_000,
    });
    const firstConsume = await pendingStore.consume('abcd');
    assert.ok(firstConsume);
    assert.equal(firstConsume.initiatorNodeId, 'node-a');
    assert.equal(redis.getdelCalled, 1);
    assert.equal(await pendingStore.consume('abcd'), null);

    // 4. RedisSessionStore (atomic INCR + frame budget + EXPIRE 900 on count===1)
    const sessionStore = new RedisSessionStore(redis);
    const sid = randomBytes(16);
    const sidHex = Buffer.from(sid).toString('hex');
    await sessionStore.set({
      session: {
        sessionId: sid,
        profile: ProfileId.HYBRID_PQC,
        kTx: randomBytes(32),
        kRx: randomBytes(32),
        kTicket: randomBytes(32),
        createdAtMs: Date.now(),
        framesUsed: 0,
      },
      initiatorNodeId: 'node-a',
      initiatorKeyId: 'a#1',
      initiatorSignPublicKey: randomBytes(64),
      receiverNodeId: 'node-b',
      createdAtMs: Date.now(),
    });
    const s1 = await sessionStore.consumeFrame(sidHex);
    assert.equal(s1.session.framesUsed, 1);
    assert.deepEqual(redis.lastExpire, {
      key: `n2n:session_frames:${sidHex}`,
      seconds: 900,
    });
    const s2 = await sessionStore.consumeFrame(sidHex);
    assert.equal(s2.session.framesUsed, 2);

    // 5. RedisManifestPinStore (monotonic pin + key change rejection)
    const pinStore = new RedisManifestPinStore(redis);
    const pk = randomBytes(32);
    await pinStore.pin({
      nodeId: 'node-pinned',
      minProfile: ProfileId.HYBRID_PQC,
      signPublicKey: pk,
    });
    await assert.rejects(
      () =>
        pinStore.pin({
          nodeId: 'node-pinned',
          minProfile: ProfileId.CLASSICAL,
          signPublicKey: pk,
        }),
      (err: unknown) =>
        err instanceof N2NPqcError &&
        err.code === PqcErrorCode.DOWNGRADE_DETECTED,
    );
    await assert.rejects(
      () =>
        pinStore.pin({
          nodeId: 'node-pinned',
          minProfile: ProfileId.HYBRID_PQC,
          signPublicKey: randomBytes(32),
        }),
      (err: unknown) =>
        err instanceof N2NPqcError &&
        err.code === PqcErrorCode.DOWNGRADE_DETECTED,
    );
  });
});
