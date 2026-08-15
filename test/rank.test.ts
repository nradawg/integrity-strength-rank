import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';

import {
  IntegrityError,
  algorithmInfo,
  compareStrength,
  describeParse,
  meetsMinimum,
  parseIntegrity,
  rankAlgorithms,
  strongestAlgorithm,
} from '../src/index.js';

const encode = (text: string): Uint8Array => new TextEncoder().encode(text);

const NBSP = '\u00a0';

function sri(algorithm: string, text: string): string {
  return `${algorithm}-${createHash(algorithm).update(encode(text)).digest('base64')}`;
}

describe('strength ranking', () => {
  it('orders the algorithm table weakest to strongest', () => {
    expect(compareStrength('md5', 'sha1')).toBeLessThan(0);
    expect(compareStrength('sha1', 'sha256')).toBeLessThan(0);
    expect(compareStrength('sha256', 'sha384')).toBeLessThan(0);
    expect(compareStrength('sha384', 'sha512')).toBeLessThan(0);
    expect(compareStrength('sha512', 'sha512')).toBe(0);
  });

  it('ranks a list strongest first, dropping unknown names and duplicates', () => {
    expect(rankAlgorithms(['sha1', 'sha512', 'blake3', 'sha256', 'sha512'])).toEqual([
      'sha512',
      'sha256',
      'sha1',
    ]);
  });

  it('returns the strongest known name and undefined when none is known', () => {
    expect(strongestAlgorithm(['sha1', 'sha384'])).toBe('sha384');
    expect(strongestAlgorithm(['blake3', 'whirlpool'])).toBeUndefined();
    expect(strongestAlgorithm([])).toBeUndefined();
  });

  it('answers minimum questions relative to the floor', () => {
    expect(meetsMinimum('sha512', 'sha256')).toBe(true);
    expect(meetsMinimum('sha256', 'sha256')).toBe(true);
    expect(meetsMinimum('sha1', 'sha256')).toBe(false);
  });

  it('folds case when looking an algorithm up', () => {
    expect(algorithmInfo('SHA512')?.name).toBe('sha512');
    expect(algorithmInfo('Sha256')?.digestBytes).toBe(32);
    expect(algorithmInfo('sha3')).toBeUndefined();
  });
});

describe('parsing well formed metadata', () => {
  it('accepts a single strong entry and makes it authoritative', () => {
    const parsed = parseIntegrity(sri('sha512', 'tarball'));
    expect(parsed.entries).toHaveLength(1);
    expect(parsed.rejected).toHaveLength(0);
    expect(parsed.authoritative).toBe('sha512');
    expect(parsed.candidates).toHaveLength(1);
    expect(parsed.distinctCandidateDigests).toBe(1);
  });

  it('promotes the strongest entry no matter where it appears in the list', () => {
    const weakFirst = parseIntegrity(`${sri('sha1', 'tarball')} ${sri('sha512', 'tarball')}`);
    const strongFirst = parseIntegrity(`${sri('sha512', 'tarball')} ${sri('sha1', 'tarball')}`);

    for (const parsed of [weakFirst, strongFirst]) {
      expect(parsed.strongest).toBe('sha512');
      expect(parsed.authoritative).toBe('sha512');
      expect(parsed.candidates).toHaveLength(1);
      expect(parsed.candidates[0]?.algorithm).toBe('sha512');
      expect(parsed.ignored.map((e) => e.algorithm)).toEqual(['sha1']);
    }
  });

  it('separates entries at three strengths into one candidate and two ignored', () => {
    const parsed = parseIntegrity(
      [sri('sha256', 'tarball'), sri('sha384', 'tarball'), sri('sha512', 'tarball')].join(' '),
    );
    expect(parsed.entries).toHaveLength(3);
    expect(parsed.authoritative).toBe('sha512');
    expect(parsed.candidates).toHaveLength(1);
    expect(parsed.ignored).toHaveLength(2);
  });

  it('leaves a lone weak entry parsed but without an authoritative algorithm', () => {
    const parsed = parseIntegrity(sri('sha1', 'tarball'));
    expect(parsed.entries).toHaveLength(1);
    expect(parsed.strongest).toBe('sha1');
    expect(parsed.authoritative).toBeUndefined();
    expect(parsed.candidates).toHaveLength(0);
    expect(parsed.ignored).toHaveLength(1);
  });

  it('accepts the same weak entry once the floor is lowered explicitly', () => {
    const parsed = parseIntegrity(sri('sha1', 'tarball'), { minimumAlgorithm: 'sha1' });
    expect(parsed.authoritative).toBe('sha1');
    expect(parsed.candidates).toHaveLength(1);
  });

  it('splits on ASCII whitespace of every kind', () => {
    const parsed = parseIntegrity(
      `${sri('sha256', 'a')}\t${sri('sha384', 'a')}\n  ${sri('sha512', 'a')}\r\n`,
    );
    expect(parsed.entries).toHaveLength(3);
    expect(parsed.rejected).toHaveLength(0);
  });

  it('normalises an uppercase algorithm prefix', () => {
    const digest = createHash('sha512').update(encode('tarball')).digest('base64');
    const parsed = parseIntegrity(`SHA512-${digest}`);
    expect(parsed.entries[0]?.algorithm).toBe('sha512');
    expect(parsed.entries[0]?.source.startsWith('SHA512-')).toBe(true);
  });

  it('splits at the first hyphen so a base64url digest keeps its hyphens', () => {
    let content = '';
    for (let i = 0; i < 500; i += 1) {
      const candidate = `payload-${i}`;
      if (createHash('sha512').update(encode(candidate)).digest('base64url').includes('-')) {
        content = candidate;
        break;
      }
    }
    expect(content).not.toBe('');

    const digest = createHash('sha512').update(encode(content)).digest('base64url');
    const parsed = parseIntegrity(`sha512-${digest}`);
    expect(parsed.rejected).toHaveLength(0);
    expect(parsed.entries[0]?.algorithm).toBe('sha512');
    expect(parsed.entries[0]?.alphabet).toBe('url');
    expect(parsed.entries[0]?.digest).toHaveLength(64);
  });

  it('strips an SRI option string and keeps it on the entry', () => {
    const parsed = parseIntegrity(`${sri('sha512', 'tarball')}?ct=application/gzip`);
    expect(parsed.entries).toHaveLength(1);
    expect(parsed.entries[0]?.options).toBe('ct=application/gzip');
    expect(parsed.entries[0]?.digest).toHaveLength(64);
  });

  it('counts distinct candidate digests rather than candidate entries', () => {
    const one = sri('sha512', 'tarball');
    const other = sri('sha512', 'a different tarball');
    expect(parseIntegrity(`${one} ${one}`).distinctCandidateDigests).toBe(1);
    expect(parseIntegrity(`${one} ${other}`).distinctCandidateDigests).toBe(2);
  });
});

describe('parsing malformed metadata', () => {
  it('rejects a token with no hyphen', () => {
    const parsed = parseIntegrity('notanintegrityvalue');
    expect(parsed.entries).toHaveLength(0);
    expect(parsed.rejected[0]?.reason).toBe('missing-separator');
  });

  it('rejects a token that begins with the separator', () => {
    const parsed = parseIntegrity('-abcd');
    expect(parsed.rejected[0]?.reason).toBe('empty-algorithm');
  });

  it('rejects a bare algorithm prefix with no digest', () => {
    const parsed = parseIntegrity('sha512-');
    expect(parsed.entries).toHaveLength(0);
    expect(parsed.rejected[0]?.reason).toBe('empty-digest');
    expect(parsed.rejected[0]?.detail).toContain('no evidence at all');
  });

  it('rejects a digest whose length disagrees with its algorithm prefix', () => {
    const sha512Digest = createHash('sha512').update(encode('tarball')).digest('base64');
    const parsed = parseIntegrity(`sha256-${sha512Digest}`);
    expect(parsed.entries).toHaveLength(0);
    expect(parsed.rejected[0]?.reason).toBe('digest-length-mismatch');
    expect(parsed.rejected[0]?.detail).toContain('32 bytes');
  });

  it('rejects a truncated digest rather than treating it as a prefix match', () => {
    const digest = createHash('sha512').update(encode('tarball')).digest('base64');
    const parsed = parseIntegrity(`sha512-${digest.slice(0, 12)}`);
    expect(parsed.entries).toHaveLength(0);
    expect(parsed.rejected[0]?.reason).toBe('digest-length-mismatch');
  });

  it('records an unknown algorithm as unsupported without letting it outrank anything', () => {
    const parsed = parseIntegrity(`blake3-${'A'.repeat(43)}= ${sri('sha256', 'tarball')}`);
    expect(parsed.unsupported).toEqual(['blake3']);
    expect(parsed.authoritative).toBe('sha256');
    expect(parsed.rejected[0]?.reason).toBe('unsupported-algorithm');
  });

  it('reads sha3-512 as the unknown algorithm sha3', () => {
    const parsed = parseIntegrity('sha3-512-abcd');
    expect(parsed.unsupported).toEqual(['sha3']);
    expect(parsed.entries).toHaveLength(0);
  });

  it('keeps a good entry usable when a sibling entry is malformed', () => {
    const good = sri('sha512', 'tarball');
    const parsed = parseIntegrity(`sha512-!!!! ${good}`);
    expect(parsed.entries).toHaveLength(1);
    expect(parsed.rejected).toHaveLength(1);
    expect(parsed.rejected[0]?.reason).toBe('malformed-digest');
    expect(parsed.authoritative).toBe('sha512');
  });

  it('does not split a token on a non-breaking space', () => {
    const digest = createHash('sha512').update(encode('tarball')).digest('base64');
    const parsed = parseIntegrity(`sha512-${digest.slice(0, 40)}${NBSP}${digest.slice(40)}`);
    expect(parsed.entries).toHaveLength(0);
    expect(parsed.rejected).toHaveLength(1);
    expect(parsed.rejected[0]?.reason).toBe('malformed-digest');
  });

  it('throws rather than returning a verdict when the metadata is not a string', () => {
    expect(() => parseIntegrity(undefined as unknown as string)).toThrow(IntegrityError);
    try {
      parseIntegrity(42 as unknown as string);
      throw new Error('expected a throw');
    } catch (error) {
      expect(error).toBeInstanceOf(IntegrityError);
      expect((error as IntegrityError).code).toBe('badInput');
      expect((error as IntegrityError).message).toContain('the number 42');
    }
  });

  it('throws on a minimumAlgorithm this module does not rank', () => {
    try {
      parseIntegrity('sha512-x', { minimumAlgorithm: 'sha3' as never });
      throw new Error('expected a throw');
    } catch (error) {
      expect(error).toBeInstanceOf(IntegrityError);
      expect((error as IntegrityError).code).toBe('badOption');
    }
  });
});

describe('describeParse', () => {
  it('names the authoritative algorithm when there is one', () => {
    expect(describeParse(parseIntegrity(sri('sha512', 'tarball')))).toContain(
      'authoritative algorithm sha512',
    );
  });

  it('says the floor was the problem when the strongest entry is too weak', () => {
    expect(describeParse(parseIntegrity(sri('sha1', 'tarball')))).toContain('below the sha256 floor');
  });

  it('says there was no rankable algorithm when nothing parsed', () => {
    expect(describeParse(parseIntegrity('garbage'))).toContain('no rankable algorithm');
  });
});
