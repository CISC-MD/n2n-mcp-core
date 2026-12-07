/**
 * Crypto-Agility Provider Registry
 *
 * Dispatches profile IDs (0x01 Classical, 0x02 Hybrid PQC) to their
 * corresponding CryptoProvider implementation.
 */

import { ClassicalCryptoProvider } from './classical.ts';
import { HybridPqcCryptoProvider } from './hybrid_pqc.ts';
import { CryptoProfileId, type CryptoProvider } from './types.ts';

const providers: ReadonlyMap<CryptoProfileId, CryptoProvider> = new Map<
  CryptoProfileId,
  CryptoProvider
>([
  [CryptoProfileId.CLASSICAL, new ClassicalCryptoProvider()],
  [CryptoProfileId.HYBRID_PQC, new HybridPqcCryptoProvider()],
]);

export function getCryptoProvider(profileId: CryptoProfileId): CryptoProvider {
  const provider = providers.get(profileId);
  if (!provider) {
    throw new RangeError(
      `Unsupported crypto_profile_id: 0x${Number(profileId).toString(16).padStart(2, '0')}`,
    );
  }
  return provider;
}

export function listSupportedCryptoProfiles(): readonly CryptoProfileId[] {
  return [CryptoProfileId.CLASSICAL, CryptoProfileId.HYBRID_PQC];
}
