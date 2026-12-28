/**
 * Real Microbenchmark for src/pqc (NobleCryptoProvider + 48B Sign-then-Encrypt Envelope)
 *
 * Compares Profile 0x01 (Classical) vs Profile 0x02 (Hybrid PQC) with zero mocks.
 */

import { randomBytes } from 'node:crypto';
import os from 'node:os';
import { performance } from 'node:perf_hooks';
import {
  canonicalizeJcs,
  createDefaultCryptoProvider,
  Direction,
  Flags,
  makeNonce,
  openEnvelope,
  parseEnvelopeHeader,
  ProfileId,
  sealEnvelope,
  type AttestMeta,
  type CryptoProfileId,
} from '../src/pqc/index.ts';

const ITERATIONS = 100;
const WARMUP = 10;

function avgMs(fn: () => void, iterations = ITERATIONS, warmup = WARMUP): number {
  for (let i = 0; i < warmup; i += 1) fn();
  const start = performance.now();
  for (let i = 0; i < iterations; i += 1) fn();
  return (performance.now() - start) / iterations;
}

interface BenchResult {
  kemKeygen: number;
  kemEncap: number;
  kemDecap: number;
  signKeygen: number;
  sign: number;
  verify: number;
  fullEnvelopeSeal: number;
  fullEnvelopeOpen: number;
  resumedFrameSeal: number;
  resumedFrameOpen: number;
  resumedSymSeal: number;
  resumedSymOpen: number;
}

function benchProfile(profile: CryptoProfileId): BenchResult {
  const provider = createDefaultCryptoProvider();
  const sessionId = randomBytes(16);
  const transcriptHash = randomBytes(32);
  const nowMs = Date.now();
  const ctx = {
    profile,
    sessionId,
    senderNodeId: 'node-bench-a',
    receiverNodeId: 'node-bench-b',
    transcriptHash,
  };
  const payload = canonicalizeJcs({
    jsonrpc: '2.0',
    id: 'bench-1',
    method: 'tools/call',
    params: { name: 'verify_invoice', arguments: { id: 'INV-2027-0042' } },
  });
  const meta: AttestMeta = {
    profile,
    canonicalizationId: 0x01,
    sessionId,
    timestampMs: nowMs,
    keyId: 'bench-a#1',
    receiverNodeId: 'node-bench-b',
  };

  const kemKeys = provider.generateKemKeyPair(profile);
  const signKeys = provider.generateSignKeyPair(profile);
  const encSample = provider.encapsulateSession(kemKeys.publicKey, ctx, nowMs);
  const sigSample = provider.signAttestation(payload, meta, signKeys);
  const nonce = makeNonce(Direction.TX, 1n);

  const fullFrame = sealEnvelope({
    profile,
    flags: Flags.NONE,
    sessionId,
    nonce,
    timestampMs: nowMs,
    aeadKey: encSample.session.kTx,
    canonicalPayload: payload,
    signature: sigSample,
    kemCiphertext: encSample.ciphertext,
  });

  const resumedKey = provider.deriveResumedFrameKey(
    encSample.session,
    Direction.TX,
    nonce,
    nowMs,
  );
  const resumedFrame = sealEnvelope({
    profile,
    flags: Flags.SESSION_TICKET,
    sessionId,
    nonce,
    timestampMs: nowMs,
    aeadKey: resumedKey,
    canonicalPayload: payload,
    signature: sigSample,
  });
  const resumedSymFrame = sealEnvelope({
    profile,
    flags: Flags.SESSION_TICKET,
    sessionId,
    nonce,
    timestampMs: nowMs,
    aeadKey: resumedKey,
    canonicalPayload: payload,
  });

  return {
    kemKeygen: avgMs(() => provider.generateKemKeyPair(profile)),
    kemEncap: avgMs(() => provider.encapsulateSession(kemKeys.publicKey, ctx, nowMs)),
    kemDecap: avgMs(() =>
      provider.decapsulateSession(encSample.ciphertext, kemKeys, ctx, nowMs),
    ),
    signKeygen: avgMs(() => provider.generateSignKeyPair(profile)),
    sign: avgMs(() => provider.signAttestation(payload, meta, signKeys)),
    verify: avgMs(() => {
      if (!provider.verifyAttestation(payload, sigSample, meta, signKeys.publicKey)) {
        throw new Error('Verification failed in benchmark');
      }
    }),
    fullEnvelopeSeal: avgMs(() => {
      const { ciphertext, session } = provider.encapsulateSession(
        kemKeys.publicKey,
        ctx,
        nowMs,
      );
      const signature = provider.signAttestation(payload, meta, signKeys);
      sealEnvelope({
        profile,
        flags: Flags.NONE,
        sessionId,
        nonce,
        timestampMs: nowMs,
        aeadKey: session.kTx,
        canonicalPayload: payload,
        signature,
        kemCiphertext: ciphertext,
      });
    }),
    fullEnvelopeOpen: avgMs(() => {
      const parsed = parseEnvelopeHeader(fullFrame, nowMs);
      const session = provider.decapsulateSession(
        parsed.kemCiphertext,
        kemKeys,
        ctx,
        nowMs,
      );
      const opened = openEnvelope(parsed, session.kTx);
      if (
        !provider.verifyAttestation(
          opened.canonicalPayload,
          opened.signature,
          meta,
          signKeys.publicKey,
        )
      ) {
        throw new Error('Envelope verification failed');
      }
    }),
    resumedFrameSeal: avgMs(() => {
      const k = provider.deriveResumedFrameKey(
        encSample.session,
        Direction.TX,
        nonce,
        nowMs,
      );
      const signature = provider.signAttestation(payload, meta, signKeys);
      sealEnvelope({
        profile,
        flags: Flags.SESSION_TICKET,
        sessionId,
        nonce,
        timestampMs: nowMs,
        aeadKey: k,
        canonicalPayload: payload,
        signature,
      });
    }),
    resumedFrameOpen: avgMs(() => {
      const parsed = parseEnvelopeHeader(resumedFrame, nowMs);
      const k = provider.deriveResumedFrameKey(
        encSample.session,
        Direction.TX,
        parsed.nonce,
        nowMs,
      );
      const opened = openEnvelope(parsed, k);
      if (
        !provider.verifyAttestation(
          opened.canonicalPayload,
          opened.signature,
          meta,
          signKeys.publicKey,
        )
      ) {
        throw new Error('Resumed verification failed');
      }
    }),
    resumedSymSeal: avgMs(() => {
      const k = provider.deriveResumedFrameKey(
        encSample.session,
        Direction.TX,
        nonce,
        nowMs,
      );
      sealEnvelope({
        profile,
        flags: Flags.SESSION_TICKET,
        sessionId,
        nonce,
        timestampMs: nowMs,
        aeadKey: k,
        canonicalPayload: payload,
      });
    }),
    resumedSymOpen: avgMs(() => {
      const parsed = parseEnvelopeHeader(resumedSymFrame, nowMs);
      const k = provider.deriveResumedFrameKey(
        encSample.session,
        Direction.TX,
        parsed.nonce,
        nowMs,
      );
      openEnvelope(parsed, k);
    }),
  };
}

function fmt(n: number): string {
  return `${n.toFixed(3)} ms`;
}

function fmtDelta(a: number, b: number): string {
  const d = b - a;
  return `${d >= 0 ? '+' : ''}${d.toFixed(3)} ms`;
}

function main(): void {
  const c = benchProfile(ProfileId.CLASSICAL);
  const h = benchProfile(ProfileId.HYBRID_PQC);
  const cpu = os.cpus()[0]?.model ?? 'Unknown CPU';

  console.log(`# N2N-PQC v2.0 Core Microbenchmark (src/pqc)`);
  console.log(`- Runtime: Node.js ${process.version} | ${process.platform}/${process.arch} | ${cpu}`);
  console.log(`- Iterations: ${ITERATIONS} (warmup: ${WARMUP})\n`);
  console.log('| Operation | Classical `0x01` | Hybrid PQC `0x02` | Delta |');
  console.log('| :--- | ---: | ---: | ---: |');
  const rows: [string, number, number][] = [
    ['KEM KeyGen', c.kemKeygen, h.kemKeygen],
    ['KEM Encapsulate + HKDF', c.kemEncap, h.kemEncap],
    ['KEM Decapsulate + HKDF', c.kemDecap, h.kemDecap],
    ['Sign KeyGen', c.signKeygen, h.signKeygen],
    ['Attestation Sign (JCS)', c.sign, h.sign],
    ['Attestation Verify (JCS)', c.verify, h.verify],
    ['Full Envelope Seal (48B)', c.fullEnvelopeSeal, h.fullEnvelopeSeal],
    ['Full Envelope Open (48B)', c.fullEnvelopeOpen, h.fullEnvelopeOpen],
    ['Resumed Frame Seal (Ticket)', c.resumedFrameSeal, h.resumedFrameSeal],
    ['Resumed Frame Open (Ticket)', c.resumedFrameOpen, h.resumedFrameOpen],
    ['Resumed Symmetric-Only Seal (AEAD, sig=0)', c.resumedSymSeal, h.resumedSymSeal],
    ['Resumed Symmetric-Only Open (AEAD, sig=0)', c.resumedSymOpen, h.resumedSymOpen],
  ];
  for (const [label, v1, v2] of rows) {
    console.log(`| ${label} | ${fmt(v1)} | ${fmt(v2)} | ${fmtDelta(v1, v2)} |`);
  }
  console.log('');
  console.log(
    '> **Note:** In pure JavaScript (`@noble/post-quantum`), `ML-DSA-65 Sign` is CPU-bound by rejection sampling (~11.5 ms on Apple Silicon). Streaming frames using `Resumed Symmetric-Only (sig_len=0)` run in sub-millisecond time (`HKDF + AES-256-GCM`). For high-throughput signed gateways, a native backend (`OpenSSL 3.5+` / Rust N-API) plugs into the existing `CryptoProvider` interface in milestone M5.',
  );
}

main();
