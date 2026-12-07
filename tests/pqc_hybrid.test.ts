import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  canonicalizeJson,
  CryptoProfileId,
  ED25519_SIGNATURE_BYTES,
  getCryptoProvider,
  HYBRID_KEM_CIPHERTEXT_BYTES,
  HYBRID_KEM_PUBLIC_KEY_BYTES,
  HYBRID_KEM_SECRET_KEY_BYTES,
  HYBRID_SIG_PUBLIC_KEY_BYTES,
  HYBRID_SIG_SECRET_KEY_BYTES,
  HYBRID_SIG_SIGNATURE_BYTES,
  listSupportedCryptoProfiles,
  SHARED_SECRET_BYTES,
  type JsonObject,
  type SignedMcpEnvelope,
  type UnsignedMcpEnvelope,
} from '../src/crypto/index.ts';

const textEncoder = new TextEncoder();

function flipOneBit(bytes: Uint8Array, byteIndex: number, bitMask = 0x01): Uint8Array {
  const mutated = new Uint8Array(bytes);
  mutated[byteIndex] ^= bitMask;
  return mutated;
}

describe('N2N Crypto-Agility Registry', () => {
  it('exposes Classical (0x01) and Hybrid PQC (0x02) profiles', () => {
    const profiles = listSupportedCryptoProfiles();
    assert.deepEqual(profiles, [
      CryptoProfileId.CLASSICAL,
      CryptoProfileId.HYBRID_PQC,
    ]);

    const classical = getCryptoProvider(CryptoProfileId.CLASSICAL);
    const hybrid = getCryptoProvider(CryptoProfileId.HYBRID_PQC);

    assert.equal(classical.profileId, 0x01);
    assert.equal(hybrid.profileId, 0x02);
  });
});

describe('RFC 8785 JCS Canonicalization', () => {
  it('produces identical canonical JSON regardless of object key order', () => {
    const a: JsonObject = {
      z: 1,
      a: { y: true, x: [3, 2, 1] },
      m: 'n2n-mcp',
    };
    const b: JsonObject = {
      m: 'n2n-mcp',
      a: { x: [3, 2, 1], y: true },
      z: 1,
    };

    assert.equal(canonicalizeJson(a), canonicalizeJson(b));
    assert.equal(
      canonicalizeJson(a),
      '{"a":{"x":[3,2,1],"y":true},"m":"n2n-mcp","z":1}',
    );
  });

  it('normalizes -0 to 0 and rejects non-finite numbers', () => {
    assert.equal(canonicalizeJson({ zero: -0 }), '{"zero":0}');
    assert.throws(() => canonicalizeJson({ bad: Number.NaN }), RangeError);
    assert.throws(
      () => canonicalizeJson({ bad: Number.POSITIVE_INFINITY }),
      RangeError,
    );
  });
});

describe('Profile 0x01 (Classical X25519 + Ed25519)', () => {
  const provider = getCryptoProvider(CryptoProfileId.CLASSICAL);

  it('encapsulates and decapsulates identical shared secrets with context binding', () => {
    const recipient = provider.kem.generateKeyPair();
    assert.equal(recipient.publicKey.length, 32);
    assert.equal(recipient.secretKey.length, 32);

    const ctx = textEncoder.encode('n2n-session:node-a->node-b:v1');
    const otherCtx = textEncoder.encode('n2n-session:node-a->node-c:v1');

    const { ciphertext, sharedSecret } = provider.kem.encapsulate(
      recipient.publicKey,
      ctx,
    );
    assert.equal(ciphertext.length, 32);
    assert.equal(sharedSecret.length, SHARED_SECRET_BYTES);

    const decapsulated = provider.kem.decapsulate(
      ciphertext,
      recipient.secretKey,
      ctx,
    );
    assert.deepEqual(decapsulated, sharedSecret);

    const wrongCtxSecret = provider.kem.decapsulate(
      ciphertext,
      recipient.secretKey,
      otherCtx,
    );
    assert.notDeepEqual(wrongCtxSecret, sharedSecret);
  });

  it('signs and verifies MCP tool_call envelopes', () => {
    const signer = provider.signature.generateKeyPair();
    const envelope: UnsignedMcpEnvelope = {
      version: 'n2n-pqc/1',
      crypto_profile_id: CryptoProfileId.CLASSICAL,
      message_type: 'tool_call',
      message_id: 'msg-classical-001',
      timestamp: '2026-12-07T19:00:00Z',
      sender_id: 'did:n2n:agent-alpha',
      payload: {
        tool: 'weather.lookup',
        args: { city: 'Chisinau', units: 'metric' },
      },
    };

    const signed = provider.signEnvelope(envelope, signer.secretKey);
    assert.equal(provider.verifyEnvelope(signed, signer.publicKey), true);
  });
});

describe('Profile 0x02 (Hybrid PQC: X25519+ML-KEM-768 & Ed25519+ML-DSA-65)', () => {
  const provider = getCryptoProvider(CryptoProfileId.HYBRID_PQC);

  it('generates hybrid KEM and Signature keypairs with exact NIST FIPS 203/204 sizes', () => {
    const kemKeys = provider.kem.generateKeyPair();
    assert.equal(kemKeys.profileId, CryptoProfileId.HYBRID_PQC);
    assert.equal(kemKeys.publicKey.length, HYBRID_KEM_PUBLIC_KEY_BYTES);
    assert.equal(kemKeys.secretKey.length, HYBRID_KEM_SECRET_KEY_BYTES);

    const sigKeys = provider.signature.generateKeyPair();
    assert.equal(sigKeys.profileId, CryptoProfileId.HYBRID_PQC);
    assert.equal(sigKeys.publicKey.length, HYBRID_SIG_PUBLIC_KEY_BYTES);
    assert.equal(sigKeys.secretKey.length, HYBRID_SIG_SECRET_KEY_BYTES);
  });

  it('encapsulates and decapsulates identical hybrid shared secrets with context binding', () => {
    const recipient = provider.kem.generateKeyPair();
    const context = textEncoder.encode(
      'n2n-mcp-transport:peer-md-01:peer-eu-02:epoch-42',
    );
    const wrongContext = textEncoder.encode(
      'n2n-mcp-transport:peer-md-01:peer-eu-02:epoch-43',
    );

    const { ciphertext, sharedSecret } = provider.kem.encapsulate(
      recipient.publicKey,
      context,
    );
    assert.equal(ciphertext.length, HYBRID_KEM_CIPHERTEXT_BYTES);
    assert.equal(sharedSecret.length, SHARED_SECRET_BYTES);

    const recovered = provider.kem.decapsulate(
      ciphertext,
      recipient.secretKey,
      context,
    );
    assert.deepEqual(recovered, sharedSecret);

    // Context binding: different contextInfo MUST derive a distinct session key
    const mismatchedContextSecret = provider.kem.decapsulate(
      ciphertext,
      recipient.secretKey,
      wrongContext,
    );
    assert.notDeepEqual(mismatchedContextSecret, sharedSecret);

    // Mutating 1 bit in ML-KEM-768 ciphertext triggers implicit rejection -> different secret
    const mutatedCt = flipOneBit(ciphertext, 64);
    const mutatedSecret = provider.kem.decapsulate(
      mutatedCt,
      recipient.secretKey,
      context,
    );
    assert.notDeepEqual(mutatedSecret, sharedSecret);
  });

  it('produces and verifies dual signatures on MCP tool_call and tool_result envelopes with JCS', () => {
    const signer = provider.signature.generateKeyPair();

    const toolCall: UnsignedMcpEnvelope = {
      version: 'n2n-pqc/1',
      crypto_profile_id: CryptoProfileId.HYBRID_PQC,
      message_type: 'tool_call',
      message_id: 'call-9f8e7d6c',
      timestamp: '2026-12-07T19:05:00Z',
      sender_id: 'did:n2n:sovereign-orchestrator-01',
      payload: {
        tool: 'cbom.audit_server',
        params: {
          endpoint: 'https://mcp.example.md/v1',
          strict_pqc: true,
          depth: 3,
        },
      },
    };

    const signedCall = provider.signEnvelope(toolCall, signer.secretKey);
    const rawSig = Buffer.from(signedCall.signature_b64, 'base64');
    assert.equal(rawSig.length, HYBRID_SIG_SIGNATURE_BYTES);
    assert.equal(provider.verifyEnvelope(signedCall, signer.publicKey), true);

    // Reordered JSON keys inside payload must still verify identically under RFC 8785 JCS
    const reorderedSignedCall: SignedMcpEnvelope = {
      ...signedCall,
      payload: {
        params: {
          depth: 3,
          strict_pqc: true,
          endpoint: 'https://mcp.example.md/v1',
        },
        tool: 'cbom.audit_server',
      },
    };
    assert.equal(
      provider.verifyEnvelope(reorderedSignedCall, signer.publicKey),
      true,
    );

    // Also verify tool_result envelope
    const toolResult: UnsignedMcpEnvelope = {
      version: 'n2n-pqc/1',
      crypto_profile_id: CryptoProfileId.HYBRID_PQC,
      message_type: 'tool_result',
      message_id: 'res-9f8e7d6c',
      timestamp: '2026-12-07T19:05:01Z',
      sender_id: 'did:n2n:auditor-worker-02',
      payload: {
        call_id: 'call-9f8e7d6c',
        status: 'ok',
        findings: [],
      },
    };

    const signedResult = provider.signEnvelope(toolResult, signer.secretKey);
    assert.equal(provider.verifyEnvelope(signedResult, signer.publicKey), true);
  });

  it('NEGATIVE: 1-bit mutation in Ed25519 signature component fails conjunctive verification', () => {
    const signer = provider.signature.generateKeyPair();
    const message = textEncoder.encode('n2n-pqc-conjunctive-test-payload');
    const sig = provider.signature.sign(message, signer.secretKey);
    assert.equal(provider.signature.verify(sig, message, signer.publicKey), true);

    // Flip 1 bit inside Ed25519 region [0..63]
    const mutatedEdSig = flipOneBit(sig, 10, 0x01);
    assert.equal(
      provider.signature.verify(mutatedEdSig, message, signer.publicKey),
      false,
    );
  });

  it('NEGATIVE: 1-bit mutation in ML-DSA-65 signature component fails conjunctive verification', () => {
    const signer = provider.signature.generateKeyPair();
    const message = textEncoder.encode('n2n-pqc-conjunctive-test-payload');
    const sig = provider.signature.sign(message, signer.secretKey);
    assert.equal(provider.signature.verify(sig, message, signer.publicKey), true);

    // Flip 1 bit inside ML-DSA-65 region [64..3372]
    const mutatedMlDsaSig = flipOneBit(sig, ED25519_SIGNATURE_BYTES + 128, 0x01);
    assert.equal(
      provider.signature.verify(mutatedMlDsaSig, message, signer.publicKey),
      false,
    );
  });

  it('NEGATIVE: 1-bit mutation in envelope payload fails verification', () => {
    const signer = provider.signature.generateKeyPair();
    const envelope: UnsignedMcpEnvelope<{ amount: number; action: string }> = {
      version: 'n2n-pqc/1',
      crypto_profile_id: CryptoProfileId.HYBRID_PQC,
      message_type: 'tool_call',
      message_id: 'call-tamper-payload',
      timestamp: '2026-12-07T19:10:00Z',
      sender_id: 'did:n2n:agent-01',
      payload: { amount: 100, action: 'transfer' },
    };

    const signed = provider.signEnvelope(envelope, signer.secretKey);
    assert.equal(provider.verifyEnvelope(signed, signer.publicKey), true);

    // 1-bit flip in numeric payload (100 -> 101)
    const tamperedPayload: SignedMcpEnvelope<{ amount: number; action: string }> = {
      ...signed,
      payload: { amount: 101, action: 'transfer' },
    };
    assert.equal(provider.verifyEnvelope(tamperedPayload, signer.publicKey), false);
  });

  it('NEGATIVE: 1-bit mutation / downgrade in crypto_profile_id fails verification', () => {
    const signer = provider.signature.generateKeyPair();
    const envelope: UnsignedMcpEnvelope = {
      version: 'n2n-pqc/1',
      crypto_profile_id: CryptoProfileId.HYBRID_PQC,
      message_type: 'tool_call',
      message_id: 'call-tamper-profile',
      timestamp: '2026-12-07T19:11:00Z',
      sender_id: 'did:n2n:agent-01',
      payload: { tool: 'sandbox.exec', cmd: 'status' },
    };

    const signed = provider.signEnvelope(envelope, signer.secretKey);
    assert.equal(provider.verifyEnvelope(signed, signer.publicKey), true);

    // Downgrade profile ID from 0x02 (Hybrid PQC) to 0x01 (Classical)
    const downgraded: SignedMcpEnvelope = {
      ...signed,
      crypto_profile_id: CryptoProfileId.CLASSICAL,
    };
    assert.equal(provider.verifyEnvelope(downgraded, signer.publicKey), false);

    // Even if dispatched to the Classical provider, it must fail verification
    const classicalProvider = getCryptoProvider(CryptoProfileId.CLASSICAL);
    assert.equal(
      classicalProvider.verifyEnvelope(downgraded, signer.publicKey),
      false,
    );
  });
});
