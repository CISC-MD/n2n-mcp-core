/**
 * NegotiationGuard — Downgrade-Resistant HELLO / HELLO_ACK Handshake
 *
 * - Initiator computes T_neg strictly from its locally transmitted initiator_hello.
 * - Monotonic pinning per peer nodeId: once a peer advertises/uses 0x02,
 *   any attempt to select 0x01 throws N2NPqcError(-32041, ERR_CRYPTO_DOWNGRADE_DETECTED).
 */

import {
  N2NPqcError,
  PqcErrorCode,
  ProfileId,
  type AttestMeta,
  type CryptoProfileId,
  type CryptoProvider,
  type SignKeyPair,
} from './types.ts';

export interface HelloMessage {
  nodeId: string;
  supportedProfiles: CryptoProfileId[];
  nonceHex: string;
  timestampMs: number;
}

export interface HelloAckMessage {
  responderHello: HelloMessage;
  selectedProfile: CryptoProfileId;
  transcriptHash: Uint8Array;
  signature: Uint8Array;
}

export class NegotiationGuard {
  private readonly provider: CryptoProvider;
  private readonly pinnedMinProfile = new Map<string, CryptoProfileId>();

  constructor(provider: CryptoProvider) {
    this.provider = provider;
  }

  public pinPeerProfile(nodeId: string, profile: CryptoProfileId): void {
    const current = this.pinnedMinProfile.get(nodeId) ?? ProfileId.CLASSICAL;
    if (profile > current) {
      this.pinnedMinProfile.set(nodeId, profile);
    }
  }

  public getPinnedProfile(nodeId: string): CryptoProfileId | undefined {
    return this.pinnedMinProfile.get(nodeId);
  }

  public respondToHello(
    initiatorHello: HelloMessage,
    responderHello: HelloMessage,
    sessionId: Uint8Array,
    responderKeyId: string,
    responderSignKeyPair: SignKeyPair,
  ): HelloAckMessage {
    const selectedProfile = this.selectHighestCommonProfile(
      initiatorHello.supportedProfiles,
      responderHello.supportedProfiles,
    );

    const pinned = this.pinnedMinProfile.get(initiatorHello.nodeId);
    if (pinned !== undefined && selectedProfile < pinned) {
      throw new N2NPqcError(
        PqcErrorCode.DOWNGRADE_DETECTED,
        'ERR_CRYPTO_DOWNGRADE_DETECTED',
      );
    }
    this.pinPeerProfile(initiatorHello.nodeId, selectedProfile);

    const transcriptHash = this.provider.computeNegotiationTranscript(
      initiatorHello,
      responderHello,
      selectedProfile,
    );

    const meta: AttestMeta = {
      profile: selectedProfile,
      canonicalizationId: 0x01,
      sessionId,
      timestampMs: responderHello.timestampMs,
      keyId: responderKeyId,
      receiverNodeId: initiatorHello.nodeId,
    };

    const signature = this.provider.signAttestation(
      transcriptHash,
      meta,
      responderSignKeyPair,
    );

    return {
      responderHello,
      selectedProfile,
      transcriptHash,
      signature,
    };
  }

  public verifyHelloAck(
    localInitiatorHello: HelloMessage,
    ack: HelloAckMessage,
    sessionId: Uint8Array,
    responderKeyId: string,
    responderSignPublicKey: Uint8Array,
  ): Uint8Array {
    const responderNodeId = ack.responderHello.nodeId;
    const pinned = this.pinnedMinProfile.get(responderNodeId);

    if (pinned !== undefined && ack.selectedProfile < pinned) {
      throw new N2NPqcError(
        PqcErrorCode.DOWNGRADE_DETECTED,
        'ERR_CRYPTO_DOWNGRADE_DETECTED',
      );
    }

    if (
      localInitiatorHello.supportedProfiles.includes(ProfileId.HYBRID_PQC) &&
      ack.responderHello.supportedProfiles.includes(ProfileId.HYBRID_PQC) &&
      ack.selectedProfile !== ProfileId.HYBRID_PQC
    ) {
      throw new N2NPqcError(
        PqcErrorCode.DOWNGRADE_DETECTED,
        'ERR_CRYPTO_DOWNGRADE_DETECTED',
      );
    }

    // Recompute T_neg strictly from our locally transmitted initiatorHello
    const expectedTranscript = this.provider.computeNegotiationTranscript(
      localInitiatorHello,
      ack.responderHello,
      ack.selectedProfile,
    );

    if (!bytesEqual(expectedTranscript, ack.transcriptHash)) {
      throw new N2NPqcError(
        PqcErrorCode.DOWNGRADE_DETECTED,
        'ERR_CRYPTO_DOWNGRADE_DETECTED',
      );
    }

    const meta: AttestMeta = {
      profile: ack.selectedProfile,
      canonicalizationId: 0x01,
      sessionId,
      timestampMs: ack.responderHello.timestampMs,
      keyId: responderKeyId,
      receiverNodeId: localInitiatorHello.nodeId,
    };

    const valid = this.provider.verifyAttestation(
      expectedTranscript,
      ack.signature,
      meta,
      responderSignPublicKey,
    );
    if (!valid) {
      throw new N2NPqcError(
        PqcErrorCode.DOWNGRADE_DETECTED,
        'ERR_CRYPTO_DOWNGRADE_DETECTED',
      );
    }

    this.pinPeerProfile(responderNodeId, ack.selectedProfile);
    return expectedTranscript;
  }

  private selectHighestCommonProfile(
    a: CryptoProfileId[],
    b: CryptoProfileId[],
  ): CryptoProfileId {
    if (a.includes(ProfileId.HYBRID_PQC) && b.includes(ProfileId.HYBRID_PQC)) {
      return ProfileId.HYBRID_PQC;
    }
    if (a.includes(ProfileId.CLASSICAL) && b.includes(ProfileId.CLASSICAL)) {
      return ProfileId.CLASSICAL;
    }
    throw new N2NPqcError(
      PqcErrorCode.DOWNGRADE_DETECTED,
      'ERR_CRYPTO_DOWNGRADE_DETECTED',
    );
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
