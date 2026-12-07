/**
 * Reproducible Microbenchmark: Classical (0x01) vs Hybrid PQC (0x02)
 *
 * Measures KeyGen, KEM Encap/Decap, Sign, Verify latency (ms) and
 * wire byte sizes for keys, ciphertexts, signatures, and signed MCP envelopes.
 */

import os from 'node:os';
import { performance } from 'node:perf_hooks';
import {
  CryptoProfileId,
  getCryptoProvider,
  type CryptoProvider,
  type UnsignedMcpEnvelope,
} from '../src/crypto/index.ts';

const ITERATIONS = 100;
const WARMUP = 10;

const CONTEXT_INFO = new TextEncoder().encode(
  'n2n-mcp-bench:session-context:v1',
);

interface ProfileMetrics {
  readonly kemKeygenMs: number;
  readonly kemEncapMs: number;
  readonly kemDecapMs: number;
  readonly sigKeygenMs: number;
  readonly sigSignMs: number;
  readonly sigVerifyMs: number;
  readonly kemPublicKeyBytes: number;
  readonly kemCiphertextBytes: number;
  readonly sigPublicKeyBytes: number;
  readonly sigBytes: number;
  readonly signedEnvelopeBytes: number;
}

function measureAvgMs(fn: () => void, iterations: number, warmup: number): number {
  for (let i = 0; i < warmup; i += 1) {
    fn();
  }
  const start = performance.now();
  for (let i = 0; i < iterations; i += 1) {
    fn();
  }
  const elapsed = performance.now() - start;
  return elapsed / iterations;
}

function benchmarkProfile(provider: CryptoProvider): ProfileMetrics {
  const sampleEnvelope: UnsignedMcpEnvelope = {
    version: 'n2n-pqc/1',
    crypto_profile_id: provider.profileId,
    message_type: 'tool_call',
    message_id: 'bench-call-0001',
    timestamp: '2026-12-07T19:00:00Z',
    sender_id: 'did:n2n:bench-agent-01',
    payload: {
      tool: 'mcp.compute.verify',
      args: {
        dataset_id: 'ds-2027-pqc',
        max_tokens: 512,
        deterministic: true,
      },
    },
  };

  const kemKeys = provider.kem.generateKeyPair();
  const encapSample = provider.kem.encapsulate(kemKeys.publicKey, CONTEXT_INFO);

  const sigKeys = provider.signature.generateKeyPair();
  const signedSample = provider.signEnvelope(sampleEnvelope, sigKeys.secretKey);
  const signedEnvelopeBytes = Buffer.byteLength(
    JSON.stringify(signedSample),
    'utf8',
  );

  const kemKeygenMs = measureAvgMs(
    () => {
      provider.kem.generateKeyPair();
    },
    ITERATIONS,
    WARMUP,
  );

  const kemEncapMs = measureAvgMs(
    () => {
      provider.kem.encapsulate(kemKeys.publicKey, CONTEXT_INFO);
    },
    ITERATIONS,
    WARMUP,
  );

  const kemDecapMs = measureAvgMs(
    () => {
      provider.kem.decapsulate(
        encapSample.ciphertext,
        kemKeys.secretKey,
        CONTEXT_INFO,
      );
    },
    ITERATIONS,
    WARMUP,
  );

  const sigKeygenMs = measureAvgMs(
    () => {
      provider.signature.generateKeyPair();
    },
    ITERATIONS,
    WARMUP,
  );

  const sigSignMs = measureAvgMs(
    () => {
      provider.signEnvelope(sampleEnvelope, sigKeys.secretKey);
    },
    ITERATIONS,
    WARMUP,
  );

  const sigVerifyMs = measureAvgMs(
    () => {
      const ok = provider.verifyEnvelope(signedSample, sigKeys.publicKey);
      if (!ok) {
        throw new Error(`Verification failed during benchmark for ${provider.name}`);
      }
    },
    ITERATIONS,
    WARMUP,
  );

  return {
    kemKeygenMs,
    kemEncapMs,
    kemDecapMs,
    sigKeygenMs,
    sigSignMs,
    sigVerifyMs,
    kemPublicKeyBytes: kemKeys.publicKey.length,
    kemCiphertextBytes: encapSample.ciphertext.length,
    sigPublicKeyBytes: sigKeys.publicKey.length,
    sigBytes: provider.signature.signatureBytes,
    signedEnvelopeBytes,
  };
}

function fmtMs(val: number): string {
  return `${val.toFixed(3)} ms`;
}

function fmtDeltaMs(classical: number, hybrid: number): string {
  const diff = hybrid - classical;
  const sign = diff >= 0 ? '+' : '';
  return `${sign}${diff.toFixed(3)} ms`;
}

function fmtBytes(val: number): string {
  return `${val.toLocaleString('en-US')} B`;
}

function fmtRatioBytes(classical: number, hybrid: number): string {
  const diff = hybrid - classical;
  const ratio = hybrid / classical;
  return `+${diff.toLocaleString('en-US')} B (${ratio.toFixed(1)}x)`;
}

function main(): void {
  const classicalProvider = getCryptoProvider(CryptoProfileId.CLASSICAL);
  const hybridProvider = getCryptoProvider(CryptoProfileId.HYBRID_PQC);

  const classical = benchmarkProfile(classicalProvider);
  const hybrid = benchmarkProfile(hybridProvider);

  const cpuModel = os.cpus()[0]?.model ?? 'Unknown CPU';
  console.log(
    `# N2N Hybrid Post-Quantum Cryptography (PQC) Microbenchmark\n` +
      `- Environment: Node.js ${process.version} | ${process.platform}/${process.arch} | ${cpuModel}\n` +
      `- Iterations: ${ITERATIONS} (warmup: ${WARMUP})\n` +
      `- Libraries: Node.js \`node:crypto\` (X25519, Ed25519) + \`@noble/post-quantum\` (ML-KEM-768, ML-DSA-65) + \`@noble/hashes\` (HKDF-SHA3-256)\n`,
  );

  const rows: readonly [string, string, string, string][] = [
    [
      'KEM KeyGen Latency',
      fmtMs(classical.kemKeygenMs),
      fmtMs(hybrid.kemKeygenMs),
      fmtDeltaMs(classical.kemKeygenMs, hybrid.kemKeygenMs),
    ],
    [
      'KEM Encapsulate Latency',
      fmtMs(classical.kemEncapMs),
      fmtMs(hybrid.kemEncapMs),
      fmtDeltaMs(classical.kemEncapMs, hybrid.kemEncapMs),
    ],
    [
      'KEM Decapsulate Latency',
      fmtMs(classical.kemDecapMs),
      fmtMs(hybrid.kemDecapMs),
      fmtDeltaMs(classical.kemDecapMs, hybrid.kemDecapMs),
    ],
    [
      'Signature KeyGen Latency',
      fmtMs(classical.sigKeygenMs),
      fmtMs(hybrid.sigKeygenMs),
      fmtDeltaMs(classical.sigKeygenMs, hybrid.sigKeygenMs),
    ],
    [
      'MCP Envelope Sign Latency (JCS)',
      fmtMs(classical.sigSignMs),
      fmtMs(hybrid.sigSignMs),
      fmtDeltaMs(classical.sigSignMs, hybrid.sigSignMs),
    ],
    [
      'MCP Envelope Verify Latency (JCS)',
      fmtMs(classical.sigVerifyMs),
      fmtMs(hybrid.sigVerifyMs),
      fmtDeltaMs(classical.sigVerifyMs, hybrid.sigVerifyMs),
    ],
    [
      'KEM Public Key Size',
      fmtBytes(classical.kemPublicKeyBytes),
      fmtBytes(hybrid.kemPublicKeyBytes),
      fmtRatioBytes(classical.kemPublicKeyBytes, hybrid.kemPublicKeyBytes),
    ],
    [
      'KEM Ciphertext Size',
      fmtBytes(classical.kemCiphertextBytes),
      fmtBytes(hybrid.kemCiphertextBytes),
      fmtRatioBytes(classical.kemCiphertextBytes, hybrid.kemCiphertextBytes),
    ],
    [
      'Signature Public Key Size',
      fmtBytes(classical.sigPublicKeyBytes),
      fmtBytes(hybrid.sigPublicKeyBytes),
      fmtRatioBytes(classical.sigPublicKeyBytes, hybrid.sigPublicKeyBytes),
    ],
    [
      'Raw Signature Size',
      fmtBytes(classical.sigBytes),
      fmtBytes(hybrid.sigBytes),
      fmtRatioBytes(classical.sigBytes, hybrid.sigBytes),
    ],
    [
      'Signed MCP Envelope JSON Size',
      fmtBytes(classical.signedEnvelopeBytes),
      fmtBytes(hybrid.signedEnvelopeBytes),
      fmtRatioBytes(classical.signedEnvelopeBytes, hybrid.signedEnvelopeBytes),
    ],
  ];

  console.log(
    '| Metric | Classical (`0x01`: X25519 + Ed25519) | Hybrid PQC (`0x02`: X25519+ML-KEM-768 / Ed25519+ML-DSA-65) | Overhead / Delta |',
  );
  console.log('| --- | ---: | ---: | ---: |');
  for (const [metric, cVal, hVal, delta] of rows) {
    console.log(`| ${metric} | ${cVal} | ${hVal} | ${delta} |`);
  }
}

main();
