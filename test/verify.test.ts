import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';

import {
  IntegrityError,
  assertVerified,
  describeReport,
  parseIntegrity,
  verifyContent,
  verifyDigests,
  type IntegrityReport,
} from '../src/index.js';

const encode = (text: string): Uint8Array => new TextEncoder().encode(text);

const TARBALL = encode('the bytes of package-1.2.3.tgz');
const IMPOSTOR = encode('the bytes of a different tarball entirely');

function sriOf(algorithm: string, content: Uint8Array, encoding: 'base64' | 'base64url' = 'base64'): string {
  return `${algorithm}-${createHash(algorithm).update(content).digest(encoding)}`;
}

function digestOf(algorithm: string, content: Uint8Array): Uint8Array {
  return new Uint8Array(createHash(algorithm).update(content).digest());
}

describe('the happy path', () => {
  it('verifies content against a single correct sha512 entry', () => {
    const report = verifyContent(sriOf('sha512', TARBALL), TARBALL);
    expect(report.verdict).toBe('verified');
    if (report.verdict !== 'verified') return;
    expect(report.algorithm).toBe('sha512');
    expect(report.checked).toBe(1);
    expect(report.conflicting).toBe(false);
    expect(report.matched.digest).toHaveLength(64);
  });

  it('accepts a Buffer, which is already a Uint8Array', () => {
    const buffer = Buffer.from('the bytes of package-1.2.3.tgz', 'utf8');
    expect(verifyContent(sriOf('sha512', TARBALL), buffer).verdict).toBe('verified');
  });

  it('verifies at sha256 and sha384 as well when those are the strongest present', () => {
    expect(verifyContent(sriOf('sha256', TARBALL), TARBALL).verdict).toBe('verified');
    expect(verifyContent(sriOf('sha384', TARBALL), TARBALL).verdict).toBe('verified');
  });
});

describe('the vacuous pass', () => {
  // Each of these is a case where a verifier written as
  //   `for (const e of parse(x)) if (!match(e)) return false; return true;`
  // returns true after hashing nothing at all.
  const vacuous: Array<[string, string]> = [
    ['an empty string', ''],
    ['whitespace only', '   \t\n '],
    ['a bare algorithm prefix', 'sha512-'],
    ['two bare prefixes', 'sha512- sha256-'],
    ['a token with no separator', 'deadbeefdeadbeef'],
    ['digests that are not base64', 'sha512-!!!! sha256-@@@@'],
    ['a digest of the wrong length for its prefix', `sha512-${createHash('sha256').update(TARBALL).digest('base64')}`],
    ['algorithms nobody here knows', 'blake3-AAAA whirlpool-BBBB'],
  ];

  for (const [label, metadata] of vacuous) {
    it(`returns no-usable-hash rather than verified for ${label}`, () => {
      const report = verifyContent(metadata, TARBALL);
      expect(report.verdict).toBe('no-usable-hash');
      expect(report.checked).toBe(0);
      expect(report.message.length).toBeGreaterThan(80);
    });
  }

  it('names empty metadata as its own reason', () => {
    const report = verifyContent('', TARBALL);
    expect(report.verdict === 'no-usable-hash' && report.reason).toBe('empty-metadata');
  });

  it('names unparsable entries as their own reason and quotes the first problem', () => {
    const report = verifyContent('sha512-!!!!', TARBALL);
    expect(report.verdict === 'no-usable-hash' && report.reason).toBe('no-parsable-entries');
    expect(report.message).toContain('not a canonical base64');
  });

  it('names an all-unsupported algorithm set as its own reason', () => {
    const report = verifyContent('blake3-AAAA whirlpool-BBBB', TARBALL);
    expect(report.verdict === 'no-usable-hash' && report.reason).toBe('all-unsupported');
    expect(report.message).toContain('blake3');
  });

  it('refuses a lone weak entry even when its digest is correct', () => {
    // This is the trap in its purest form. The sha1 value below is genuinely
    // the sha1 of the content. An implementation that filters weak entries out
    // and then loops over what is left finds an empty list and returns true.
    const metadata = sriOf('sha1', TARBALL);
    expect(digestOf('sha1', TARBALL)).toHaveLength(20);

    const report = verifyContent(metadata, TARBALL);
    expect(report.verdict).toBe('no-usable-hash');
    expect(report.verdict === 'no-usable-hash' && report.reason).toBe('all-below-minimum');
    expect(report.checked).toBe(0);
    expect(report.message).toContain('collision');
  });

  it('verifies that same weak entry only when the caller lowers the floor on purpose', () => {
    const report = verifyContent(sriOf('sha1', TARBALL), TARBALL, { minimumAlgorithm: 'sha1' });
    expect(report.verdict).toBe('verified');
    expect(report.checked).toBe(1);
  });

  it('refuses md5 metadata by default and accepts it only when asked to', () => {
    expect(verifyContent(sriOf('md5', TARBALL), TARBALL).verdict).toBe('no-usable-hash');
    expect(verifyContent(sriOf('md5', TARBALL), TARBALL, { minimumAlgorithm: 'md5' }).verdict).toBe(
      'verified',
    );
  });
});

describe('which entry decides', () => {
  it('does not let a weak first entry decide the outcome', () => {
    // Naive "take the first list element" verifies this, because the sha1 is
    // correct. The sha512 is the digest of something else entirely.
    const metadata = `${sriOf('sha1', TARBALL)} ${sriOf('sha512', IMPOSTOR)}`;
    const report = verifyContent(metadata, TARBALL);
    expect(report.verdict).toBe('refused');
    expect(report.verdict === 'refused' && report.reason).toBe('digest-mismatch');
    expect(report.verdict === 'refused' && report.algorithm).toBe('sha512');
    expect(report.checked).toBe(1);
  });

  it('does not let a weak first entry veto a correct strong one', () => {
    // Naive "take the first list element" refuses this, because the sha1 is
    // wrong. The authoritative sha512 is correct, so the content is fine.
    const metadata = `${sriOf('sha1', IMPOSTOR)} ${sriOf('sha512', TARBALL)}`;
    const report = verifyContent(metadata, TARBALL);
    expect(report.verdict).toBe('verified');
    expect(report.verdict === 'verified' && report.algorithm).toBe('sha512');
    expect(report.checked).toBe(1);
  });

  it('never compares the weaker entries at all', () => {
    const metadata = `${sriOf('sha256', IMPOSTOR)} ${sriOf('sha384', IMPOSTOR)} ${sriOf('sha512', TARBALL)}`;
    const report = verifyContent(metadata, TARBALL);
    expect(report.verdict).toBe('verified');
    expect(report.checked).toBe(1);
    expect(report.parsed.ignored).toHaveLength(2);
  });

  it('does not require every listed algorithm to match', () => {
    // Naive "all entries must match" refuses this. The sha256 entry is stale,
    // the sha512 entry is authoritative and correct, and SRI says the strongest
    // one decides.
    const metadata = `${sriOf('sha256', IMPOSTOR)} ${sriOf('sha512', TARBALL)}`;
    expect(verifyContent(metadata, TARBALL).verdict).toBe('verified');
  });

  it('accepts a match on any entry at the strongest strength, not just the first', () => {
    const metadata = `${sriOf('sha512', IMPOSTOR)} ${sriOf('sha512', TARBALL)}`;
    const report = verifyContent(metadata, TARBALL);
    expect(report.verdict).toBe('verified');
    expect(report.checked).toBe(2);
    expect(report.verdict === 'verified' && report.conflicting).toBe(true);
  });

  it('mentions the unconsulted weak entries when it refuses', () => {
    const metadata = `${sriOf('sha1', TARBALL)} ${sriOf('sha512', IMPOSTOR)}`;
    const report = verifyContent(metadata, TARBALL);
    expect(report.message).toContain('deliberately not consulted');
  });
});

describe('digest encoding', () => {
  it('verifies a base64url digest against the same content as a standard one', () => {
    const standard = sriOf('sha512', TARBALL, 'base64');
    const url = sriOf('sha512', TARBALL, 'base64url');
    // The two strings differ, at minimum in padding, so string comparison of
    // the digest text reports a mismatch for one of them.
    expect(standard).not.toBe(url);
    expect(verifyContent(standard, TARBALL).verdict).toBe('verified');
    expect(verifyContent(url, TARBALL).verdict).toBe('verified');
  });

  it('verifies a base64url digest that actually contains URL alphabet characters', () => {
    let content: Uint8Array | undefined;
    for (let i = 0; i < 500; i += 1) {
      const candidate = encode(`artifact-${i}`);
      const digest = createHash('sha512').update(candidate).digest('base64url');
      if (digest.includes('-') || digest.includes('_')) {
        content = candidate;
        break;
      }
    }
    expect(content).toBeDefined();
    if (!content) return;

    const report = verifyContent(sriOf('sha512', content, 'base64url'), content);
    expect(report.verdict).toBe('verified');
    expect(report.verdict === 'verified' && report.matched.alphabet).toBe('url');
  });

  it('refuses a digest truncated to a prefix instead of accepting the prefix', () => {
    // The classic startsWith patch accepts this. A 12 character base64 prefix
    // pins 9 bytes of a 64 byte digest.
    const full = createHash('sha512').update(TARBALL).digest('base64');
    const report = verifyContent(`sha512-${full.slice(0, 12)}`, TARBALL);
    expect(report.verdict).toBe('no-usable-hash');
    expect(report.checked).toBe(0);
  });

  it('still verifies through a good sibling when one entry is truncated', () => {
    const full = createHash('sha512').update(TARBALL).digest('base64');
    const report = verifyContent(`sha512-${full.slice(0, 12)} ${sriOf('sha512', TARBALL)}`, TARBALL);
    expect(report.verdict).toBe('verified');
    expect(report.parsed.rejected).toHaveLength(1);
    expect(report.checked).toBe(1);
  });
});

describe('mismatch and conflict', () => {
  it('refuses content that does not match, and reports what it hashed to', () => {
    const report = verifyContent(sriOf('sha512', TARBALL), IMPOSTOR);
    expect(report.verdict).toBe('refused');
    if (report.verdict !== 'refused') return;
    expect(report.reason).toBe('digest-mismatch');
    expect(report.checked).toBe(1);
    expect(report.computedHex).toBe(Buffer.from(digestOf('sha512', IMPOSTOR)).toString('hex'));
    expect(report.message).toContain('untrusted');
  });

  it('counts every candidate it compared when none of them match', () => {
    const metadata = `${sriOf('sha512', IMPOSTOR)} ${sriOf('sha512', encode('a third thing'))}`;
    const report = verifyContent(metadata, TARBALL);
    expect(report.verdict).toBe('refused');
    expect(report.checked).toBe(2);
  });

  it('flags conflicting candidates on a verified report under the default policy', () => {
    const metadata = `${sriOf('sha512', TARBALL)} ${sriOf('sha512', IMPOSTOR)}`;
    const report = verifyContent(metadata, TARBALL);
    expect(report.verdict === 'verified' && report.conflicting).toBe(true);
    expect(report.message).toContain('disagree with each other');
  });

  it('refuses conflicting candidates outright when told to', () => {
    const metadata = `${sriOf('sha512', TARBALL)} ${sriOf('sha512', IMPOSTOR)}`;
    const report = verifyContent(metadata, TARBALL, { conflictPolicy: 'refuse' });
    expect(report.verdict).toBe('refused');
    expect(report.verdict === 'refused' && report.reason).toBe('conflicting-digests');
    expect(report.checked).toBe(0);
  });

  it('does not treat a duplicated identical entry as a conflict', () => {
    const one = sriOf('sha512', TARBALL);
    const report = verifyContent(`${one} ${one}`, TARBALL, { conflictPolicy: 'refuse' });
    expect(report.verdict).toBe('verified');
    expect(report.verdict === 'verified' && report.conflicting).toBe(false);
    expect(report.checked).toBe(2);
  });

  it('rejects an unknown conflictPolicy', () => {
    try {
      verifyContent(sriOf('sha512', TARBALL), TARBALL, { conflictPolicy: 'maybe' as never });
      throw new Error('expected a throw');
    } catch (error) {
      expect(error).toBeInstanceOf(IntegrityError);
      expect((error as IntegrityError).code).toBe('badOption');
    }
  });
});

describe('verifyDigests', () => {
  it('verifies from raw digest bytes', () => {
    const report = verifyDigests(sriOf('sha512', TARBALL), { sha512: digestOf('sha512', TARBALL) });
    expect(report.verdict).toBe('verified');
    expect(report.checked).toBe(1);
  });

  it('verifies from a hex string in either case', () => {
    const hex = Buffer.from(digestOf('sha512', TARBALL)).toString('hex');
    expect(verifyDigests(sriOf('sha512', TARBALL), { sha512: hex }).verdict).toBe('verified');
    expect(verifyDigests(sriOf('sha512', TARBALL), { sha512: hex.toUpperCase() }).verdict).toBe(
      'verified',
    );
  });

  it('refuses to downgrade when the authoritative digest was not supplied', () => {
    const metadata = `${sriOf('sha256', TARBALL)} ${sriOf('sha512', TARBALL)}`;
    const report = verifyDigests(metadata, { sha256: digestOf('sha256', TARBALL) });
    expect(report.verdict).toBe('refused');
    if (report.verdict !== 'refused') return;
    expect(report.reason).toBe('authoritative-digest-unavailable');
    expect(report.algorithm).toBe('sha512');
    expect(report.checked).toBe(0);
    expect(report.message).toContain('downgrade');
  });

  it('reports no-usable-hash before it complains about missing digests', () => {
    const report = verifyDigests('', { sha512: digestOf('sha512', TARBALL) });
    expect(report.verdict).toBe('no-usable-hash');
  });

  it('throws on a digest key that is not an algorithm it ranks', () => {
    try {
      verifyDigests(sriOf('sha512', TARBALL), { 'sha-512': digestOf('sha512', TARBALL) });
      throw new Error('expected a throw');
    } catch (error) {
      expect(error).toBeInstanceOf(IntegrityError);
      expect((error as IntegrityError).message).toContain('sha-512');
    }
  });

  it('throws on a digest of the wrong byte length', () => {
    try {
      verifyDigests(sriOf('sha512', TARBALL), { sha512: digestOf('sha256', TARBALL) });
      throw new Error('expected a throw');
    } catch (error) {
      expect(error).toBeInstanceOf(IntegrityError);
      expect((error as IntegrityError).message).toContain('32 bytes');
    }
  });

  it('throws when a base64 digest is passed where hex is required', () => {
    const base64 = createHash('sha512').update(TARBALL).digest('base64');
    try {
      verifyDigests(sriOf('sha512', TARBALL), { sha512: base64 });
      throw new Error('expected a throw');
    } catch (error) {
      expect(error).toBeInstanceOf(IntegrityError);
      expect((error as IntegrityError).message).toContain('hex and only hex');
    }
  });

  it('throws when the digests argument is not an object', () => {
    expect(() => verifyDigests(sriOf('sha512', TARBALL), null as never)).toThrow(IntegrityError);
    expect(() => verifyDigests(sriOf('sha512', TARBALL), [] as never)).toThrow(IntegrityError);
  });

  it('throws when a digest value is neither bytes nor a string', () => {
    expect(() => verifyDigests(sriOf('sha512', TARBALL), { sha512: 12 as never })).toThrow(
      IntegrityError,
    );
  });
});

describe('input validation on verifyContent', () => {
  it('refuses a string as content rather than choosing an encoding', () => {
    try {
      verifyContent(sriOf('sha512', TARBALL), 'the bytes of package-1.2.3.tgz' as never);
      throw new Error('expected a throw');
    } catch (error) {
      expect(error).toBeInstanceOf(IntegrityError);
      expect((error as IntegrityError).code).toBe('badInput');
      expect((error as IntegrityError).message).toContain('TextEncoder');
    }
  });

  it('refuses metadata that is not a string', () => {
    expect(() => verifyContent(null as never, TARBALL)).toThrow(IntegrityError);
  });
});

describe('report ergonomics', () => {
  it('narrows to the verified branch through assertVerified', () => {
    const report: IntegrityReport = verifyContent(sriOf('sha512', TARBALL), TARBALL);
    assertVerified(report);
    expect(report.matched.algorithm).toBe('sha512');
  });

  it('throws the report message when assertVerified is given a refusal', () => {
    const report = verifyContent(sriOf('sha512', TARBALL), IMPOSTOR);
    try {
      assertVerified(report);
      throw new Error('expected a throw');
    } catch (error) {
      expect(error).toBeInstanceOf(IntegrityError);
      expect((error as IntegrityError).code).toBe('notVerified');
      expect((error as IntegrityError).message).toBe(report.message);
    }
  });

  it('renders one line per verdict', () => {
    expect(describeReport(verifyContent(sriOf('sha512', TARBALL), TARBALL))).toMatch(/^verified: sha512/);
    expect(describeReport(verifyContent(sriOf('sha512', TARBALL), IMPOSTOR))).toMatch(
      /^refused \(digest-mismatch\)/,
    );
    expect(describeReport(verifyContent('', TARBALL))).toMatch(/^no-usable-hash \(empty-metadata\)/);
  });

  it('carries the full parse result on every verdict', () => {
    for (const metadata of ['', 'sha512-!!!!', sriOf('sha1', TARBALL), sriOf('sha512', TARBALL)]) {
      const report = verifyContent(metadata, TARBALL);
      expect(report.parsed).toBe(
        report.parsed, // identity, but the point is that the field exists on all three branches
      );
      expect(report.parsed.source).toBe(metadata);
      expect(Array.isArray(report.parsed.rejected)).toBe(true);
    }
  });
});

describe('the invariant', () => {
  const corpus = [
    '',
    '    ',
    'sha512-',
    'sha512-!!!!',
    'garbage',
    'blake3-AAAA',
    'sha3-512-abcd',
    sriOf('md5', TARBALL),
    sriOf('sha1', TARBALL),
    sriOf('sha256', TARBALL),
    sriOf('sha512', TARBALL),
    sriOf('sha512', IMPOSTOR),
    `${sriOf('sha1', TARBALL)} ${sriOf('sha512', IMPOSTOR)}`,
    `${sriOf('sha256', IMPOSTOR)} ${sriOf('sha512', TARBALL)}`,
    `${sriOf('sha512', TARBALL)} ${sriOf('sha512', IMPOSTOR)}`,
    `sha512-${createHash('sha512').update(TARBALL).digest('base64').slice(0, 12)}`,
  ];

  it('never reports verified without having compared at least one candidate', () => {
    for (const metadata of corpus) {
      for (const content of [TARBALL, IMPOSTOR]) {
        const report = verifyContent(metadata, content);
        if (report.verdict === 'verified') {
          expect(report.checked).toBeGreaterThan(0);
          expect(report.parsed.candidates.length).toBeGreaterThan(0);
        }
      }
    }
  });

  it('never reports verified when the candidate set is empty', () => {
    for (const metadata of corpus) {
      const parsed = parseIntegrity(metadata);
      if (parsed.candidates.length === 0) {
        expect(verifyContent(metadata, TARBALL).verdict).not.toBe('verified');
      }
    }
  });

  it('gives every verdict a message that says what to do next', () => {
    for (const metadata of corpus) {
      const report = verifyContent(metadata, IMPOSTOR);
      expect(report.message.trim().endsWith('.')).toBe(true);
      expect(report.message.split(' ').length).toBeGreaterThan(10);
    }
  });
});
