export * from './types.ts';
export * from './crypto-provider.ts';
export * from './envelope.ts';
export * from './handshake.ts';

import { NobleCryptoProvider } from './crypto-provider.ts';
import type { CryptoProvider } from './types.ts';

export function createDefaultCryptoProvider(): CryptoProvider {
  return new NobleCryptoProvider();
}
