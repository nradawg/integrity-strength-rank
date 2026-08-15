import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';

import { bytesEqual, decodeDigest, decodeHex, toBase64, toHex } from '../src/index.js';

const encode = (text: string): Uint8Array => new TextEncoder().encode(text);

function failure(value: string): string {
  const result = decodeDigest(value);
  if (result.ok) throw new Error(`expected ${JSON.stringify(value)} to be rejected`);
  return result.failure;
}

function bytes(value: string): Uint8Array {
  const result = decodeDigest(value);
  if (!result.ok) throw new Error(`expected ${JSON.stringify(value)} to decode: ${result.detail}`);
  return result.value.bytes;
}

describe('strict base64 decoding', () => {
  it('decodes a padded standard digest', () => {
    expect([...bytes('c2hh')]).toEqual([...encode('sha')]);
  });

  it('decodes the same bytes from the standard and URL alphabets', () => {
    const digest = createHash('sha512').update(encode('tarball')).digest();
    const standard = digest.toString('base64');
    const url = digest.toString('base64url');

    // The point of the pair: the two strings are not equal, so any comparison
    // done on the text rather than the bytes reports a mismatch here.
    expect(standard).not.toEqual(url);
    expect([...bytes(standard)]).toEqual([...bytes(url)]);
  });

  it('reports which alphabet was used and whether padding was present', () => {
    const digest = createHash('sha256').update(encode('tarball')).digest();
    const standard = decodeDigest(digest.toString('base64'));
    const url = decodeDigest(digest.toString('base64url'));
    expect(standard.ok && standard.value.padded).toBe(true);
    expect(url.ok && url.value.padded).toBe(false);
  });

  it('rejects a value that mixes the two alphabets', () => {
    expect(failure('ab-c+d')).toBe('mixed-alphabets');
  });

  it('rejects a character outside both alphabets', () => {
    expect(failure('ab*cd')).toBe('illegal-character');
  });

  it('rejects a non-breaking space by code point rather than ignoring it', () => {
    const result = decodeDigest('ab\u00a0cd');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.failure).toBe('illegal-character');
      expect(result.detail).toContain('160');
    }
  });

  it('rejects a body length that no byte string can produce', () => {
    expect(failure('abcde')).toBe('impossible-length');
  });

  it('rejects padding that is not a trailing run', () => {
    expect(failure('ab=cd')).toBe('bad-padding');
  });

  it('rejects more than two padding characters', () => {
    expect(failure('ab====')).toBe('bad-padding');
  });

  it('rejects padding that does not round the body up to a multiple of four', () => {
    expect(failure('abcde=')).toBe('impossible-length');
    expect(failure('abcdef=')).toBe('bad-padding');
  });

  it('rejects a three character group whose final bits are not zero', () => {
    expect(bytes('c2g')).toHaveLength(2);
    expect(failure('c2h')).toBe('non-canonical-tail');
  });

  it('rejects a two character group whose final bits are not zero', () => {
    expect(bytes('cQ')).toHaveLength(1);
    expect(failure('c2')).toBe('non-canonical-tail');
  });

  it('rejects an empty digest and a digest made only of padding', () => {
    expect(failure('')).toBe('empty');
    expect(failure('==')).toBe('empty');
  });

  it('round trips arbitrary bytes through toBase64', () => {
    expect(toBase64(new Uint8Array(0))).toBe('');
    for (const length of [1, 2, 3, 16, 20, 32, 48, 64]) {
      const source = createHash('sha512').update(encode(`length-${length}`)).digest().subarray(0, length);
      const text = toBase64(new Uint8Array(source));
      expect([...bytes(text)]).toEqual([...source]);
    }
  });
});

describe('byte comparison', () => {
  it('treats a prefix as unequal rather than as a match', () => {
    const digest = new Uint8Array(createHash('sha512').update(encode('tarball')).digest());
    const prefix = digest.subarray(0, 9);
    expect(bytesEqual(digest, new Uint8Array(prefix))).toBe(false);
  });

  it('returns true only for identical byte strings', () => {
    const a = new Uint8Array([1, 2, 3, 4]);
    expect(bytesEqual(a, new Uint8Array([1, 2, 3, 4]))).toBe(true);
    expect(bytesEqual(a, new Uint8Array([1, 2, 3, 5]))).toBe(false);
    expect(bytesEqual(a, new Uint8Array([]))).toBe(false);
  });

  it('renders hex in lowercase and fixed width', () => {
    expect(toHex(new Uint8Array([0, 15, 16, 255]))).toBe('000f10ff');
  });
});

describe('hex decoding', () => {
  it('accepts uppercase and lowercase at the exact expected length', () => {
    const lower = decodeHex('00ff', 2);
    const upper = decodeHex('00FF', 2);
    expect(lower.ok && [...lower.bytes]).toEqual([0, 255]);
    expect(upper.ok && [...upper.bytes]).toEqual([0, 255]);
  });

  it('rejects the wrong length instead of truncating or padding', () => {
    const result = decodeHex('00ff00', 2);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.detail).toContain('exactly 4');
  });

  it('rejects non-hexadecimal characters', () => {
    const result = decodeHex('00zz', 2);
    expect(result.ok).toBe(false);
  });
});
