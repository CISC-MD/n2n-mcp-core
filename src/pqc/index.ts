export * from './types.ts';
export * from './crypto-provider.ts';
export * from './envelope.ts';
export * from './handshake.ts';
export * from './stores.ts';
export * from './transport.ts';

import { NobleCryptoProvider } from './crypto-provider.ts';
import type { CryptoProvider } from './types.ts';

export function createDefaultCryptoProvider(): CryptoProvider {
  return new NobleCryptoProvider();
}
