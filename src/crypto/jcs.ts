/**
 * Deterministic JSON Canonicalization Scheme (RFC 8785 JCS)
 *
 * Produces canonical UTF-8 JSON representation suitable for
 * cryptographic signing and verification of MCP envelopes.
 */

import type { JsonValue } from './types.ts';

const textEncoder = new TextEncoder();

function serializeJcs(value: JsonValue): string {
  if (value === null) {
    return 'null';
  }

  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number': {
      if (!Number.isFinite(value)) {
        throw new RangeError('RFC 8785 JCS does not permit NaN or Infinity');
      }
      // Normalize -0 to 0 per RFC 8785 §3.2.2.3
      return Object.is(value, -0) ? '0' : JSON.stringify(value);
    }
    case 'string':
      return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) {
        const items: string[] = [];
        for (let i = 0; i < value.length; i += 1) {
          const item = value[i];
          items.push(item === undefined ? 'null' : serializeJcs(item));
        }
        return `[${items.join(',')}]`;
      }

      // RFC 8785 §3.2.3: Sort object property names by UTF-16 code units
      const record = value as Record<string, JsonValue | undefined>;
      const keys = Object.keys(record).sort();
      const entries: string[] = [];
      for (const key of keys) {
        const propVal = record[key];
        if (propVal === undefined) {
          continue;
        }
        entries.push(`${JSON.stringify(key)}:${serializeJcs(propVal)}`);
      }
      return `{${entries.join(',')}}`;
    }
    default:
      throw new TypeError(`Unsupported JSON value type: ${typeof value}`);
  }
}

export function canonicalizeJson(value: JsonValue): string {
  return serializeJcs(value);
}

export function canonicalizeJsonBytes(value: JsonValue): Uint8Array {
  return textEncoder.encode(serializeJcs(value));
}
