/**
 * Live N2NPqcServer test runner for cross-language interop tests.
 * Prints one JSON line on stdout: { url, nodeId, signPublicKey, kemPublicKey }.
 * Env: ALLOW_SYMMETRIC_ONLY=1 enables unattested resumed frames.
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createHash } from 'node:crypto';
import {
  canonicalizeJcs,
  InMemoryAsyncReplayStore,
  InMemoryManifestPinStore,
  InMemoryPendingHandshakeStore,
  InMemorySessionStore,
  N2NPqcServer,
  NobleCryptoProvider,
  ProfileId,
  toBase64Url,
} from '../../src/index.ts';

const provider = new NobleCryptoProvider();
const nodeId = 'interop-node-server';
const kemKeyPair = provider.generateKemKeyPair(ProfileId.HYBRID_PQC);
const signKeyPair = provider.generateSignKeyPair(ProfileId.HYBRID_PQC);

const server = new N2NPqcServer({
  nodeId,
  keyId: 'interop-server-key-1',
  kemKeyPair,
  signKeyPair,
  allowSymmetricOnly: process.env.ALLOW_SYMMETRIC_ONLY === '1',
  stores: {
    replay: new InMemoryAsyncReplayStore(),
    pendingHandshakes: new InMemoryPendingHandshakeStore(),
    sessions: new InMemorySessionStore(),
    pins: new InMemoryManifestPinStore(),
  },
  onToolCall: async (payload, ctx) => {
    // Re-canonicalize the parsed request in Node: Python compares this digest
    // with its own RFC 8785 output to prove JCS parity.
    const jcsSha256 = createHash('sha256')
      .update(canonicalizeJcs(payload))
      .digest('hex');
    return {
      jsonrpc: '2.0',
      id: (payload as { id?: unknown }).id ?? null,
      result: {
        echo: payload,
        jcsSha256,
        resumed: ctx.resumed,
        attested: ctx.attested,
        profile: ctx.profile,
      },
    };
  },
});

const httpServer = http.createServer(server.createHttpHandler());
httpServer.listen(0, '127.0.0.1', () => {
  const { port } = httpServer.address() as AddressInfo;
  process.stdout.write(
    `${JSON.stringify({
      url: `http://127.0.0.1:${port}`,
      nodeId,
      signPublicKey: toBase64Url(signKeyPair.publicKey),
      kemPublicKey: toBase64Url(kemKeyPair.publicKey),
    })}\n`,
  );
});

const shutdown = (): void => {
  httpServer.closeAllConnections();
  httpServer.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1000).unref();
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
