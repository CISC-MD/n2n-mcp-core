import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { describe, it } from 'node:test';
import {
  canonicalizeJcs,
  createDefaultCryptoProvider,
  Direction,
  Flags,
  GCM_TAG_LEN,
  HEADER_LEN,
  makeNonce,
  MAX_CLOCK_SKEW_MS,
  N2NPqcError,
  NegotiationGuard,
  openEnvelope,
  parseEnvelopeHeader,
  PqcErrorCode,
  ProfileId,
  ReplayCache,
  sealEnvelope,
  TICKET_MAX_AGE_MS,
  TICKET_MAX_FRAMES,
  type AttestMeta,
  type HelloMessage,
} from '../src/pqc/index.ts';

function flipBit(buf: Uint8Array, index: number, mask = 0x01): Uint8Array {
  const copy = buf.slice();
  copy[index] ^= mask;
  return copy;
}

function assertPqcError(fn: () => unknown, expectedCode: number): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(err instanceof N2NPqcError, `Expected N2NPqcError, got ${err}`);
    assert.equal(
      err.code,
      expectedCode,
      `Expected code ${expectedCode}, got ${err.code} (${err.symbol})`,
    );
    return true;
  });
}

describe('N2N-PQC v2.0 Wire Size Budget (byte-for-byte)', () => {
  const provider = createDefaultCryptoProvider();

  it('matches exact key, ciphertext, signature, and envelope overhead sizes', () => {
    const kem01 = provider.generateKemKeyPair(ProfileId.CLASSICAL);
    const sig01 = provider.generateSignKeyPair(ProfileId.CLASSICAL);
    assert.equal(kem01.publicKey.length, 32);
    assert.equal(kem01.secretKey.length, 32);
    assert.equal(sig01.publicKey.length, 32);
    assert.equal(sig01.secretKey.length, 32);

    const kem02 = provider.generateKemKeyPair(ProfileId.HYBRID_PQC);
    const sig02 = provider.generateSignKeyPair(ProfileId.HYBRID_PQC);
    assert.equal(kem02.publicKey.length, 1216);
    assert.equal(kem02.secretKey.length, 2432);
    assert.equal(sig02.publicKey.length, 1984);
    assert.equal(sig02.secretKey.length, 4064);

    const sessionId = randomBytes(16);
    const nowMs = Date.now();
    const transcriptHash = randomBytes(32);
    const emptyPayload = new Uint8Array(0);

    // 0x01 handshake overhead = 48 (hdr) + 32 (ct) + 64 (sig) + 16 (tag) = 160B
    const enc01 = provider.encapsulateSession(
      kem01.publicKey,
      {
        profile: ProfileId.CLASSICAL,
        sessionId,
        senderNodeId: 'node-a',
        receiverNodeId: 'node-b',
        transcriptHash,
      },
      nowMs,
    );
    assert.equal(enc01.ciphertext.length, 32);
    const meta01: AttestMeta = {
      profile: ProfileId.CLASSICAL,
      canonicalizationId: 0x01,
      sessionId,
      timestampMs: nowMs,
      keyId: 'node-a#k1',
      receiverNodeId: 'node-b',
    };
    const signature01 = provider.signAttestation(emptyPayload, meta01, sig01);
    assert.equal(signature01.length, 64);
    const frame01 = sealEnvelope({
      profile: ProfileId.CLASSICAL,
      flags: Flags.NONE,
      sessionId,
      nonce: makeNonce(Direction.TX, 1n),
      timestampMs: nowMs,
      aeadKey: enc01.session.kTx,
      canonicalPayload: emptyPayload,
      signature: signature01,
      kemCiphertext: enc01.ciphertext,
    });
    assert.equal(frame01.length, 160);

    // 0x02 handshake overhead = 48 (hdr) + 1120 (ct) + 3373 (sig) + 16 (tag) = 4557B
    const enc02 = provider.encapsulateSession(
      kem02.publicKey,
      {
        profile: ProfileId.HYBRID_PQC,
        sessionId,
        senderNodeId: 'node-a',
        receiverNodeId: 'node-b',
        transcriptHash,
      },
      nowMs,
    );
    assert.equal(enc02.ciphertext.length, 1120);
    const meta02: AttestMeta = {
      profile: ProfileId.HYBRID_PQC,
      canonicalizationId: 0x01,
      sessionId,
      timestampMs: nowMs,
      keyId: 'node-a#k2',
      receiverNodeId: 'node-b',
    };
    const signature02 = provider.signAttestation(emptyPayload, meta02, sig02);
    assert.equal(signature02.length, 3373);
    const frame02 = sealEnvelope({
      profile: ProfileId.HYBRID_PQC,
      flags: Flags.NONE,
      sessionId,
      nonce: makeNonce(Direction.TX, 1n),
      timestampMs: nowMs,
      aeadKey: enc02.session.kTx,
      canonicalPayload: emptyPayload,
      signature: signature02,
      kemCiphertext: enc02.ciphertext,
    });
    assert.equal(frame02.length, 4557);

    // 0x02 resumed session-ticket frame (no KEM ct, dual sig retained) = 48 + 3373 + 16 = 3437B
    const resumedFrame = sealEnvelope({
      profile: ProfileId.HYBRID_PQC,
      flags: Flags.SESSION_TICKET,
      sessionId,
      nonce: makeNonce(Direction.TX, 2n),
      timestampMs: nowMs,
      aeadKey: provider.deriveResumedFrameKey(
        enc02.session,
        Direction.TX,
        makeNonce(Direction.TX, 2n),
        nowMs,
      ),
      canonicalPayload: emptyPayload,
      signature: signature02,
    });
    assert.equal(resumedFrame.length, 3437);

    // Symmetric-only frame = 48 (hdr) + 16 (tag) = 64B
    const symFrame = sealEnvelope({
      profile: ProfileId.HYBRID_PQC,
      flags: Flags.SESSION_TICKET | Flags.DETACHED_SIG,
      sessionId,
      nonce: makeNonce(Direction.TX, 3n),
      timestampMs: nowMs,
      aeadKey: enc02.session.kTx,
      canonicalPayload: emptyPayload,
    });
    assert.equal(symFrame.length, HEADER_LEN + GCM_TAG_LEN);
    assert.equal(symFrame.length, 64);
  });
});

describe('N2N-PQC v2.0 Full Round-Trip (0x01 and 0x02)', () => {
  for (const profile of [ProfileId.CLASSICAL, ProfileId.HYBRID_PQC]) {
    it(`completes handshake, tools/call, tool_result, and resumed frames for profile 0x0${profile}`, () => {
      const provider = createDefaultCryptoProvider();
      const guardA = new NegotiationGuard(provider);
      const guardB = new NegotiationGuard(provider);

      const kemB = provider.generateKemKeyPair(profile);
      const signA = provider.generateSignKeyPair(profile);
      const signB = provider.generateSignKeyPair(profile);
      const sessionId = randomBytes(16);
      const nowMs = Date.now();

      const helloA: HelloMessage = {
        nodeId: 'node-initiator',
        supportedProfiles:
          profile === ProfileId.HYBRID_PQC
            ? [ProfileId.HYBRID_PQC, ProfileId.CLASSICAL]
            : [ProfileId.CLASSICAL],
        nonceHex: randomBytes(16).toString('hex'),
        timestampMs: nowMs,
      };
      const helloB: HelloMessage = {
        nodeId: 'node-responder',
        supportedProfiles:
          profile === ProfileId.HYBRID_PQC
            ? [ProfileId.HYBRID_PQC, ProfileId.CLASSICAL]
            : [ProfileId.CLASSICAL],
        nonceHex: randomBytes(16).toString('hex'),
        timestampMs: nowMs,
      };

      const ack = guardB.respondToHello(helloA, helloB, sessionId, 'b#k1', signB);
      const transcriptHash = guardA.verifyHelloAck(
        helloA,
        ack,
        sessionId,
        'b#k1',
        signB.publicKey,
      );
      assert.equal(ack.selectedProfile, profile);

      // Encapsulate / decapsulate
      const { ciphertext, session: sessionA } = provider.encapsulateSession(
        kemB.publicKey,
        {
          profile,
          sessionId,
          senderNodeId: helloA.nodeId,
          receiverNodeId: helloB.nodeId,
          transcriptHash,
        },
        nowMs,
      );
      const sessionB = provider.decapsulateSession(
        ciphertext,
        kemB,
        {
          profile,
          sessionId,
          senderNodeId: helloA.nodeId,
          receiverNodeId: helloB.nodeId,
          transcriptHash,
        },
        nowMs,
      );
      assert.deepEqual(sessionA.kTx, sessionB.kTx);
      assert.deepEqual(sessionA.kRx, sessionB.kRx);
      assert.deepEqual(sessionA.kTicket, sessionB.kTicket);

      // tools/call (Initiator -> Responder)
      const callPayload = canonicalizeJcs({
        jsonrpc: '2.0',
        id: 'req-1',
        method: 'tools/call',
        params: { name: 'verify_invoice', arguments: { id: 'INV-42' } },
      });
      const callMeta: AttestMeta = {
        profile,
        canonicalizationId: 0x01,
        sessionId,
        timestampMs: nowMs,
        keyId: 'a#k1',
        receiverNodeId: helloB.nodeId,
      };
      const callSig = provider.signAttestation(callPayload, callMeta, signA);
      const callNonce = makeNonce(Direction.TX, 1n);
      const callFrame = sealEnvelope({
        profile,
        flags: Flags.NONE,
        sessionId,
        nonce: callNonce,
        timestampMs: nowMs,
        aeadKey: sessionA.kTx,
        canonicalPayload: callPayload,
        signature: callSig,
        kemCiphertext: ciphertext,
      });

      const replayB = new ReplayCache();
      const parsedCall = parseEnvelopeHeader(callFrame, nowMs);
      replayB.checkAndRecord(parsedCall.sessionId, parsedCall.nonce, nowMs);
      const openedCall = openEnvelope(parsedCall, sessionB.kTx);
      assert.deepEqual(openedCall.canonicalPayload, callPayload);
      assert.equal(
        provider.verifyAttestation(
          openedCall.canonicalPayload,
          openedCall.signature,
          callMeta,
          signA.publicKey,
        ),
        true,
      );

      // tool_result (Responder -> Initiator) via stateless resumed session ticket
      const resNonce = makeNonce(Direction.RX, 1n);
      const kMsgResA = provider.deriveResumedFrameKey(
        sessionA,
        Direction.RX,
        resNonce,
        nowMs,
      );
      const kMsgResB = provider.deriveResumedFrameKey(
        sessionB,
        Direction.RX,
        resNonce,
        nowMs,
      );
      assert.deepEqual(kMsgResA, kMsgResB);

      const resPayload = canonicalizeJcs({
        jsonrpc: '2.0',
        id: 'req-1',
        result: { verified: true, score: 0.99 },
      });
      const resMeta: AttestMeta = {
        profile,
        canonicalizationId: 0x01,
        sessionId,
        timestampMs: nowMs,
        keyId: 'b#k1',
        receiverNodeId: helloA.nodeId,
      };
      const resSig = provider.signAttestation(resPayload, resMeta, signB);
      const resFrame = sealEnvelope({
        profile,
        flags: Flags.SESSION_TICKET,
        sessionId,
        nonce: resNonce,
        timestampMs: nowMs,
        aeadKey: kMsgResB,
        canonicalPayload: resPayload,
        signature: resSig,
      });

      const parsedRes = parseEnvelopeHeader(resFrame, nowMs);
      const openedRes = openEnvelope(parsedRes, kMsgResA);
      assert.deepEqual(openedRes.canonicalPayload, resPayload);
      assert.equal(
        provider.verifyAttestation(
          openedRes.canonicalPayload,
          openedRes.signature,
          resMeta,
          signB.publicKey,
        ),
        true,
      );
    });
  }
});

describe('RFC 8785 JCS Determinism', () => {
  it('verifies signatures identically regardless of JSON key ordering', () => {
    const provider = createDefaultCryptoProvider();
    const signKeys = provider.generateSignKeyPair(ProfileId.HYBRID_PQC);
    const meta: AttestMeta = {
      profile: ProfileId.HYBRID_PQC,
      canonicalizationId: 0x01,
      sessionId: randomBytes(16),
      timestampMs: Date.now(),
      keyId: 'node-jcs#1',
      receiverNodeId: 'node-target',
    };

    const p1 = canonicalizeJcs({ z: 1, a: { c: true, b: [2, 1] } });
    const p2 = canonicalizeJcs({ a: { b: [2, 1], c: true }, z: 1 });
    assert.deepEqual(p1, p2);

    const sig = provider.signAttestation(p1, meta, signKeys);
    assert.equal(
      provider.verifyAttestation(p2, sig, meta, signKeys.publicKey),
      true,
    );
  });
});

describe('N2N-PQC v2.0 Negative Security Tests', () => {
  const provider = createDefaultCryptoProvider();

  it('rejects 1-bit flip in sig_ed25519 when sig_mldsa65 is valid (-32042)', () => {
    const signKeys = provider.generateSignKeyPair(ProfileId.HYBRID_PQC);
    const payload = canonicalizeJcs({ cmd: 'transfer', amount: 100 });
    const meta: AttestMeta = {
      profile: ProfileId.HYBRID_PQC,
      canonicalizationId: 0x01,
      sessionId: randomBytes(16),
      timestampMs: Date.now(),
      keyId: 'a#1',
      receiverNodeId: 'b',
    };
    const sig = provider.signAttestation(payload, meta, signKeys);
    const tamperedEd = flipBit(sig, 5);
    assert.equal(
      provider.verifyAttestation(payload, tamperedEd, meta, signKeys.publicKey),
      false,
    );
  });

  it('rejects 1-bit flip in sig_mldsa65 when sig_ed25519 is valid (-32042)', () => {
    const signKeys = provider.generateSignKeyPair(ProfileId.HYBRID_PQC);
    const payload = canonicalizeJcs({ cmd: 'transfer', amount: 100 });
    const meta: AttestMeta = {
      profile: ProfileId.HYBRID_PQC,
      canonicalizationId: 0x01,
      sessionId: randomBytes(16),
      timestampMs: Date.now(),
      keyId: 'a#1',
      receiverNodeId: 'b',
    };
    const sig = provider.signAttestation(payload, meta, signKeys);
    const tamperedMl = flipBit(sig, 64 + 100);
    assert.equal(
      provider.verifyAttestation(payload, tamperedMl, meta, signKeys.publicKey),
      false,
    );
  });

  it('rejects header tampering of crypto_profile_id or flags via AEAD AAD (-32042)', () => {
    const sessionId = randomBytes(16);
    const nowMs = Date.now();
    const key = randomBytes(32);
    const payload = canonicalizeJcs({ ok: true });
    const frame = sealEnvelope({
      profile: ProfileId.HYBRID_PQC,
      flags: Flags.SESSION_TICKET,
      sessionId,
      nonce: makeNonce(Direction.TX, 1n),
      timestampMs: nowMs,
      aeadKey: key,
      canonicalPayload: payload,
    });

    // Tamper crypto_profile_id (byte 1): 0x02 -> 0x01
    const badProfile = frame.slice();
    badProfile[1] = ProfileId.CLASSICAL;
    assertPqcError(
      () => openEnvelope(parseEnvelopeHeader(badProfile, nowMs), key),
      PqcErrorCode.SIGNATURE_INVALID,
    );

    // Tamper flags (byte 2)
    const badFlags = frame.slice();
    badFlags[2] = Flags.CBOR_PAYLOAD;
    assertPqcError(
      () => openEnvelope(parseEnvelopeHeader(badFlags, nowMs), key),
      PqcErrorCode.SIGNATURE_INVALID,
    );
  });

  it('rejects forwarding a valid tool_result to another receiver_node_id or session_id (-32042)', () => {
    const signKeys = provider.generateSignKeyPair(ProfileId.HYBRID_PQC);
    const payload = canonicalizeJcs({ result: 'approved' });
    const sessionId = randomBytes(16);
    const meta: AttestMeta = {
      profile: ProfileId.HYBRID_PQC,
      canonicalizationId: 0x01,
      sessionId,
      timestampMs: Date.now(),
      keyId: 'b#1',
      receiverNodeId: 'node-alice',
    };
    const sig = provider.signAttestation(payload, meta, signKeys);

    // Different receiver_node_id
    assert.equal(
      provider.verifyAttestation(
        payload,
        sig,
        { ...meta, receiverNodeId: 'node-mallory' },
        signKeys.publicKey,
      ),
      false,
    );

    // Different session_id
    assert.equal(
      provider.verifyAttestation(
        payload,
        sig,
        { ...meta, sessionId: randomBytes(16) },
        signKeys.publicKey,
      ),
      false,
    );
  });

  it('rejects low-order X25519 point (all-zero public key / shared secret) (-32044)', () => {
    const kemKeys = provider.generateKemKeyPair(ProfileId.HYBRID_PQC);
    const lowOrderPk = kemKeys.publicKey.slice();
    lowOrderPk.fill(0, 0, 32); // all-zero X25519 point

    assertPqcError(
      () =>
        provider.encapsulateSession(lowOrderPk, {
          profile: ProfileId.HYBRID_PQC,
          sessionId: randomBytes(16),
          senderNodeId: 'a',
          receiverNodeId: 'b',
          transcriptHash: randomBytes(32),
        }),
      PqcErrorCode.KEM_DECAPSULATION_FAILED,
    );
  });

  it('rejects downgrade 0x02 -> 0x01 for pinned node and tampered initiator_hello (-32041)', () => {
    const guardA = new NegotiationGuard(provider);
    const guardB = new NegotiationGuard(provider);
    const signB = provider.generateSignKeyPair(ProfileId.CLASSICAL);
    const sessionId = randomBytes(16);
    const nowMs = Date.now();

    // Pin responder to 0x02
    guardA.pinPeerProfile('node-b', ProfileId.HYBRID_PQC);

    const helloA: HelloMessage = {
      nodeId: 'node-a',
      supportedProfiles: [ProfileId.HYBRID_PQC, ProfileId.CLASSICAL],
      nonceHex: 'aa'.repeat(16),
      timestampMs: nowMs,
    };
    const downgradedHelloB: HelloMessage = {
      nodeId: 'node-b',
      supportedProfiles: [ProfileId.CLASSICAL],
      nonceHex: 'bb'.repeat(16),
      timestampMs: nowMs,
    };
    const forgedAck = guardB.respondToHello(
      { ...helloA, supportedProfiles: [ProfileId.CLASSICAL] },
      downgradedHelloB,
      sessionId,
      'b#1',
      signB,
    );

    assertPqcError(
      () =>
        guardA.verifyHelloAck(helloA, forgedAck, sessionId, 'b#1', signB.publicKey),
      PqcErrorCode.DOWNGRADE_DETECTED,
    );

    // Tampered initiator_hello on unpinned peer
    const freshGuard = new NegotiationGuard(provider);
    const signB2 = provider.generateSignKeyPair(ProfileId.HYBRID_PQC);
    const helloB2: HelloMessage = {
      nodeId: 'node-b2',
      supportedProfiles: [ProfileId.HYBRID_PQC, ProfileId.CLASSICAL],
      nonceHex: 'cc'.repeat(16),
      timestampMs: nowMs,
    };
    const ack2 = guardB.respondToHello(
      { ...helloA, nonceHex: 'ff'.repeat(16) }, // MITM altered nonce
      helloB2,
      sessionId,
      'b2#1',
      signB2,
    );
    assertPqcError(
      () =>
        freshGuard.verifyHelloAck(helloA, ack2, sessionId, 'b2#1', signB2.publicKey),
      PqcErrorCode.DOWNGRADE_DETECTED,
    );
  });

  it('rejects timestamp_ms outside +/- 30_000 ms skew window (-32043)', () => {
    const nowMs = Date.now();
    const key = randomBytes(32);
    const sessionId = randomBytes(16);

    const oldFrame = sealEnvelope({
      profile: ProfileId.HYBRID_PQC,
      flags: Flags.SESSION_TICKET,
      sessionId,
      nonce: makeNonce(Direction.TX, 1n),
      timestampMs: nowMs - MAX_CLOCK_SKEW_MS - 1,
      aeadKey: key,
      canonicalPayload: new Uint8Array(0),
    });
    assertPqcError(
      () => parseEnvelopeHeader(oldFrame, nowMs),
      PqcErrorCode.TIMESTAMP_SKEW,
    );

    const futureFrame = sealEnvelope({
      profile: ProfileId.HYBRID_PQC,
      flags: Flags.SESSION_TICKET,
      sessionId,
      nonce: makeNonce(Direction.TX, 2n),
      timestampMs: nowMs + MAX_CLOCK_SKEW_MS + 1,
      aeadKey: key,
      canonicalPayload: new Uint8Array(0),
    });
    assertPqcError(
      () => parseEnvelopeHeader(futureFrame, nowMs),
      PqcErrorCode.TIMESTAMP_SKEW,
    );
  });

  it('rejects replayed (session_id, nonce) pairs (-32045)', () => {
    const cache = new ReplayCache();
    const sessionId = randomBytes(16);
    const nonce = makeNonce(Direction.TX, 42n);
    const nowMs = Date.now();

    cache.checkAndRecord(sessionId, nonce, nowMs);
    assertPqcError(
      () => cache.checkAndRecord(sessionId, nonce, nowMs + 100),
      PqcErrorCode.REPLAY_DETECTED,
    );
  });

  it('rejects expired session ticket (> 900s or >= 10_000 frames) (-32046)', () => {
    const nowMs = Date.now();
    const session = {
      sessionId: randomBytes(16),
      profile: ProfileId.HYBRID_PQC,
      kTx: randomBytes(32),
      kRx: randomBytes(32),
      kTicket: randomBytes(32),
      createdAtMs: nowMs,
      framesUsed: 0,
    };
    const nonce = makeNonce(Direction.TX, 1n);

    // Exceeds 900s
    assertPqcError(
      () =>
        provider.deriveResumedFrameKey(
          session,
          Direction.TX,
          nonce,
          nowMs + TICKET_MAX_AGE_MS + 1,
        ),
      PqcErrorCode.SESSION_EXPIRED,
    );

    // Exceeds 10_000 frames
    assertPqcError(
      () =>
        provider.deriveResumedFrameKey(
          { ...session, framesUsed: TICKET_MAX_FRAMES },
          Direction.TX,
          nonce,
          nowMs,
        ),
      PqcErrorCode.SESSION_EXPIRED,
    );
  });
});
