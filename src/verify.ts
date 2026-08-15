/**
 * The verdict machine.
 *
 * The whole file is arranged around one failure that is very easy to write and
 * very hard to see in a test suite:
 *
 *   function verify(integrity, bytes) {
 *     for (const entry of parse(integrity)) {
 *       if (!matches(entry, bytes)) return false;
 *     }
 *     return true;              // <-- reached when parse() returned nothing
 *   }
 *
 * That returns true for an empty integrity string, for a value whose entries
 * all failed to parse, for `sha512-` with no digest, and for a lone SHA-1
 * entry that a strength filter removed. In every one of those cases the report
 * says the tarball was verified and nothing was ever hashed. A boolean cannot
 * distinguish "checked and matched" from "found nothing to check", so this
 * module does not return one. It returns a three way verdict:
 *
 *   verified          a specific candidate digest was compared and matched
 *   refused           candidates existed and the content did not match one
 *   no-usable-hash    there was nothing at the authoritative strength to check
 *
 * The `verified` branch of the union carries a `matched` entry and a non zero
 * `checked` count, so a vacuous pass is not merely discouraged, it cannot be
 * constructed.
 *
 * The second failure this file exists to avoid is the choice of which entry
 * decides. Given `sha1-<weak> sha512-<strong>`, taking the first list element
 * makes a broken 160 bit function the gate while the SHA-512 value sits there
 * unread, and requiring every entry to match fails legitimate multi algorithm
 * metadata as soon as one listed function is unavailable or stale. The rule is
 * neither: rank the algorithms, take the strongest one present, and accept the
 * content when any entry at that strength matches.
 */

import { createHash } from 'node:crypto';

import {
  type AlgorithmName,
  ALGORITHMS,
  algorithmInfo,
  compareStrength,
} from './algorithms.js';
import { bytesEqual, decodeHex, toBase64, toHex } from './base64.js';
import { IntegrityError, describeValue, joinNames } from './errors.js';
import {
  type IntegrityEntry,
  type ParseOptions,
  type ParsedIntegrity,
  parseIntegrity,
  resolveMinimum,
} from './parse.js';

export type Verdict = 'verified' | 'refused' | 'no-usable-hash';

export type RefusalReason =
  /** Candidates existed at the authoritative strength and none of them matched. */
  | 'digest-mismatch'
  /** The candidates disagree with each other and the policy is to refuse. */
  | 'conflicting-digests'
  /** No digest was available for the authoritative algorithm. */
  | 'authoritative-digest-unavailable';

export type NoUsableHashReason =
  /** The metadata was empty or was nothing but whitespace. */
  | 'empty-metadata'
  /** Every algorithm named in the metadata is outside the algorithm table. */
  | 'all-unsupported'
  /** Tokens were present but none of them parsed into a usable entry. */
  | 'no-parsable-entries'
  /** Entries parsed, but the strongest one sits below the policy floor. */
  | 'all-below-minimum';

/**
 * What to do when two entries at the authoritative strength carry different
 * digests.
 *
 * `accept-any` is the Subresource Integrity rule and the default: any entry at
 * the strongest strength may match. `refuse` is the stricter reading, and is
 * the right choice for a lockfile, where the artifact has exactly one byte
 * string and two disagreeing SHA-512 values therefore mean the file was
 * edited, merged badly, or extended by somebody who only needed one of the two
 * to be true.
 */
export type ConflictPolicy = 'accept-any' | 'refuse';

export interface VerifyOptions extends ParseOptions {
  conflictPolicy?: ConflictPolicy;
}

interface ReportBase {
  readonly parsed: ParsedIntegrity;
  /**
   * How many candidate digests were actually compared against the content.
   *
   * A `verified` report always has this above zero. It is on the report rather
   * than hidden inside the implementation precisely so that a caller, or a
   * test, can assert that something was really checked.
   */
  readonly checked: number;
  /** A full sentence suitable for a log line or an exception message. */
  readonly message: string;
}

export interface VerifiedReport extends ReportBase {
  readonly verdict: 'verified';
  readonly algorithm: AlgorithmName;
  /** The specific entry that matched. Present on every verified report. */
  readonly matched: IntegrityEntry;
  /** True when the candidates disagreed and the policy allowed any match. */
  readonly conflicting: boolean;
}

export interface RefusedReport extends ReportBase {
  readonly verdict: 'refused';
  readonly reason: RefusalReason;
  readonly algorithm: AlgorithmName;
  /** The digest that was computed, in hex, when one was computed. */
  readonly computedHex?: string;
}

export interface NoUsableHashReport extends ReportBase {
  readonly verdict: 'no-usable-hash';
  readonly reason: NoUsableHashReason;
}

export type IntegrityReport = VerifiedReport | RefusedReport | NoUsableHashReport;

/** A digest supplied by the caller: raw bytes, or a lowercase or uppercase hex string. */
export type DigestInput = Uint8Array | string;

export type DigestMap = Readonly<Record<string, DigestInput>>;

/**
 * Hashes `content` with the authoritative algorithm and compares it against
 * the candidate entries.
 *
 * This is the path to prefer. The alternative, `verifyDigests`, needs the
 * caller to have picked an algorithm before knowing which one the metadata
 * makes authoritative, and picking early is how downgrades happen.
 */
export function verifyContent(
  integrity: string,
  content: Uint8Array,
  options: VerifyOptions = {},
): IntegrityReport {
  if (!(content instanceof Uint8Array)) {
    throw new IntegrityError(
      `The content to verify must be a Uint8Array and this call passed ${describeValue(content)}. If you are holding text, encode it yourself with \`new TextEncoder().encode(text)\` or \`Buffer.from(text, 'utf8')\`, because a hash of a string is a hash of one particular encoding of it and this module will not choose that encoding on your behalf.`,
      'badInput',
    );
  }

  const conflictPolicy = resolveConflictPolicy(options.conflictPolicy);
  const parsed = parseIntegrity(integrity, { minimumAlgorithm: resolveMinimum(options.minimumAlgorithm) });

  const authoritative = parsed.authoritative;
  if (authoritative === undefined) return noUsableHash(parsed);

  let computed: Uint8Array;
  try {
    computed = new Uint8Array(createHash(ALGORITHMS[authoritative].nodeName).update(content).digest());
  } catch (cause) {
    // A Node build in FIPS mode refuses to construct md5, and a future build
    // could drop sha1 the same way. Falling back to a weaker entry here would
    // be a downgrade chosen by the runtime rather than by the caller, so the
    // answer is a refusal that names the problem.
    return {
      verdict: 'refused',
      reason: 'authoritative-digest-unavailable',
      algorithm: authoritative,
      parsed,
      checked: 0,
      message: `The authoritative algorithm is ${authoritative} but this Node build refused to create that hash (${String(cause)}). This module will not fall back to a weaker entry in the metadata, because that would let the runtime silently choose a lower security level than the lockfile asked for. Run on a build that supports ${authoritative}, or supply the digest yourself through verifyDigests.`,
    };
  }

  return compareAgainstCandidates(parsed, authoritative, computed, conflictPolicy);
}

/**
 * Compares precomputed digests against the candidate entries.
 *
 * Use this when the content was streamed and hashed on the way past, so
 * several digests exist already. The map is keyed by algorithm name, and every
 * key has to name an algorithm this module ranks: a typo such as `sha-512`
 * that was quietly ignored would leave the real SHA-512 digest unused and turn
 * a verification into a refusal, or worse, into a fallback.
 */
export function verifyDigests(
  integrity: string,
  digests: DigestMap,
  options: VerifyOptions = {},
): IntegrityReport {
  if (digests === null || typeof digests !== 'object' || Array.isArray(digests)) {
    throw new IntegrityError(
      `The digests argument must be an object keyed by algorithm name and this call passed ${describeValue(digests)}. Build it as \`{ sha512: <64 bytes or 128 hex characters> }\` so that each digest is labelled with the function that produced it.`,
      'badInput',
    );
  }

  const conflictPolicy = resolveConflictPolicy(options.conflictPolicy);
  const supplied = normalizeDigestMap(digests);
  const parsed = parseIntegrity(integrity, { minimumAlgorithm: resolveMinimum(options.minimumAlgorithm) });

  const authoritative = parsed.authoritative;
  if (authoritative === undefined) return noUsableHash(parsed);

  const computed = supplied.get(authoritative);
  if (computed === undefined) {
    const offered = [...supplied.keys()].sort((a, b) => compareStrength(b, a));
    const strongestOffered = offered[0];
    const downgrade =
      strongestOffered !== undefined && compareStrength(strongestOffered, authoritative) < 0
        ? ` Using the ${strongestOffered} digest you did supply would be a downgrade from ${authoritative} to a weaker function, chosen by this module rather than by you, so it is not done.`
        : '';
    return {
      verdict: 'refused',
      reason: 'authoritative-digest-unavailable',
      algorithm: authoritative,
      parsed,
      checked: 0,
      message: `The metadata makes ${authoritative} authoritative because it is the strongest algorithm listed, but the digests you supplied cover ${joinNames(offered)}.${downgrade} Hash the content with ${authoritative} and call again, or use verifyContent and let this module hash it.`,
    };
  }

  return compareAgainstCandidates(parsed, authoritative, computed, conflictPolicy);
}

/**
 * The comparison itself, shared by both entry points.
 *
 * Two rules live here and nowhere else. Every candidate at the authoritative
 * strength is compared, and a single match is enough. Not the first entry in
 * the list, which would let a weak entry that happens to be written first
 * decide the outcome, and not every entry, which would fail metadata that
 * lists more than one algorithm for good reasons.
 */
function compareAgainstCandidates(
  parsed: ParsedIntegrity,
  authoritative: AlgorithmName,
  computed: Uint8Array,
  conflictPolicy: ConflictPolicy,
): IntegrityReport {
  const candidates = parsed.candidates;
  const conflicting = parsed.distinctCandidateDigests > 1;

  if (conflicting && conflictPolicy === 'refuse') {
    return {
      verdict: 'refused',
      reason: 'conflicting-digests',
      algorithm: authoritative,
      parsed,
      checked: 0,
      computedHex: toHex(computed),
      message: `The metadata lists ${candidates.length} ${authoritative} entries carrying ${parsed.distinctCandidateDigests} different digests, and conflictPolicy is set to refuse. An artifact has one byte string, so disagreeing digests at the same strength mean the metadata was edited or merged badly, and accepting whichever one happens to match would accept an entry that somebody appended. Reconcile the lockfile entry against the registry before retrying.`,
    };
  }

  let checked = 0;
  let matched: IntegrityEntry | undefined;
  for (const candidate of candidates) {
    checked += 1;
    // No early exit on the first match. The loop is cheap, the candidate count
    // is tiny, and running it to the end keeps `checked` an honest count of
    // how many comparisons happened rather than a count of how many happened
    // before a lucky hit.
    if (bytesEqual(candidate.digest, computed) && matched === undefined) {
      matched = candidate;
    }
  }

  if (matched !== undefined) {
    const conflictNote = conflicting
      ? ` Note that the ${authoritative} entries disagree with each other (${parsed.distinctCandidateDigests} distinct digests), and this verdict accepted one of them under the accept-any policy.`
      : '';
    return assertChecked({
      verdict: 'verified',
      algorithm: authoritative,
      matched,
      conflicting,
      parsed,
      checked,
      message: `The content matches the ${authoritative} digest ${matched.source} after comparing ${checked} candidate ${checked === 1 ? 'entry' : 'entries'} at that strength.${conflictNote}`,
    });
  }

  const ignoredNote =
    parsed.ignored.length > 0
      ? ` ${parsed.ignored.length} weaker ${parsed.ignored.length === 1 ? 'entry was' : 'entries were'} present and deliberately not consulted, because only the strongest algorithm in the metadata is authoritative.`
      : '';
  return {
    verdict: 'refused',
    reason: 'digest-mismatch',
    algorithm: authoritative,
    parsed,
    checked,
    computedHex: toHex(computed),
    message: `The content does not match any of the ${checked} ${authoritative} ${checked === 1 ? 'digest' : 'digests'} in the metadata. The content hashes to ${toBase64(computed)} and the metadata expects ${joinNames(candidates.map((c) => c.source))}.${ignoredNote} Treat the artifact as untrusted: this is what a swapped tarball looks like, and it is also what a truncated download looks like.`,
  };
}

/**
 * Builds the `no-usable-hash` verdict and, more importantly, explains which of
 * the four ways of having nothing to check actually happened. They have
 * different fixes, and collapsing them into one message sends people looking
 * in the wrong place.
 */
function noUsableHash(parsed: ParsedIntegrity): NoUsableHashReport {
  const base = { verdict: 'no-usable-hash' as const, parsed, checked: 0 };

  if (parsed.entries.length === 0 && parsed.rejected.length === 0) {
    return {
      ...base,
      reason: 'empty-metadata',
      message:
        'The integrity metadata was empty or contained only whitespace, so there was no digest to check the content against. An empty value is not a passing check, it is the absence of one, and treating it as a pass is how a dependency with no integrity field ends up reported as verified.',
    };
  }

  if (parsed.entries.length === 0) {
    const allUnsupported = parsed.rejected.every((r) => r.reason === 'unsupported-algorithm');
    if (allUnsupported) {
      return {
        ...base,
        reason: 'all-unsupported',
        message: `Every algorithm in the metadata (${joinNames(parsed.unsupported)}) is outside the set this module can compute, so nothing was checked. This is not a statement that the metadata is bad: one of those functions may well be stronger than SHA-512. It means this module cannot evaluate it and refuses to pretend otherwise.`,
      };
    }
    return {
      ...base,
      reason: 'no-parsable-entries',
      message: `All ${parsed.rejected.length} ${parsed.rejected.length === 1 ? 'entry' : 'entries'} in the metadata failed to parse, so nothing was checked. The first problem was: ${parsed.rejected[0]?.detail ?? 'unknown'}. A verifier that loops over the parsed entries would have found an empty list here and reported success without hashing anything.`,
    };
  }

  const strongest = parsed.strongest;
  return {
    ...base,
    reason: 'all-below-minimum',
    message: `The strongest algorithm in the metadata is ${String(strongest)} and the configured floor is ${parsed.minimumAlgorithm}, so no entry qualifies as evidence and nothing was checked. Either obtain metadata that carries at least a ${parsed.minimumAlgorithm} digest, or set minimumAlgorithm to ${String(strongest)} to state explicitly that you accept it. Note that md5 and sha1 both have practical collision attacks, so accepting them means accepting that a matching digest does not establish the artifact is the one you wanted.`,
  };
}

/**
 * The last line of defence against the vacuous pass.
 *
 * The union type already makes a verified report without a matched entry
 * unrepresentable, so this should be unreachable. It stays because the cost is
 * one comparison and the failure it guards against is silent: a future edit
 * that constructs the verified branch from a filtered list would otherwise
 * ship a module that reports success for content nothing compared.
 */
function assertChecked(report: VerifiedReport): VerifiedReport {
  if (report.checked < 1) {
    throw new IntegrityError(
      'Internal invariant violated: a verified report was built without comparing any candidate digest. This is a bug in integrity-strength-rank, not in the metadata you passed. Please report the integrity string that produced it.',
      'notVerified',
    );
  }
  return report;
}

function resolveConflictPolicy(requested: ConflictPolicy | undefined): ConflictPolicy {
  if (requested === undefined) return 'accept-any';
  if (requested !== 'accept-any' && requested !== 'refuse') {
    throw new IntegrityError(
      `The \`conflictPolicy\` option was ${describeValue(requested)}. Pass 'accept-any' to follow the Subresource Integrity rule that any entry at the strongest strength may match, or 'refuse' to reject metadata whose entries at that strength disagree with each other.`,
      'badOption',
    );
  }
  return requested;
}

function normalizeDigestMap(digests: DigestMap): Map<AlgorithmName, Uint8Array> {
  const out = new Map<AlgorithmName, Uint8Array>();
  for (const key of Object.keys(digests)) {
    const info = algorithmInfo(key);
    if (info === undefined) {
      throw new IntegrityError(
        `The digests object has a key ${JSON.stringify(key)}, which is not an algorithm this module ranks. Use one of ${joinNames([...Object.keys(ALGORITHMS)])}. A key that was silently ignored would leave a digest you computed unused, and the verification would then refuse or downgrade for a reason that has nothing to do with the artifact.`,
        'badInput',
      );
    }
    const value = digests[key];
    out.set(info.name, coerceDigest(info.name, info.digestBytes, value));
  }
  return out;
}

function coerceDigest(name: AlgorithmName, expectedBytes: number, value: DigestInput | undefined): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length !== expectedBytes) {
      throw new IntegrityError(
        `The ${name} digest you supplied is ${value.length} bytes and ${name} produces exactly ${expectedBytes}. A digest of the wrong length is either a different algorithm's output or a truncated one, and either way comparing it would answer a question you did not ask.`,
        'badInput',
      );
    }
    return value;
  }
  if (typeof value === 'string') {
    // Hex only, never base64. A 64 character string is valid hex for a 32 byte
    // SHA-256 digest and valid base64 for a 48 byte SHA-384 digest, so a
    // decoder that accepted both would have to guess which one the caller
    // meant. Requiring hex, and requiring it to be the exact length, removes
    // the guess.
    const decoded = decodeHex(value, expectedBytes);
    if (!decoded.ok) {
      throw new IntegrityError(
        `The ${name} digest you supplied as a string is not a valid hex digest because ${decoded.detail}. Digest strings here are hex and only hex: a base64 digest of one algorithm can be indistinguishable from a hex digest of another, so pass raw bytes as a Uint8Array if hex is inconvenient.`,
        'badInput',
      );
    }
    return decoded.bytes;
  }
  throw new IntegrityError(
    `The ${name} digest you supplied is ${describeValue(value)}, and a digest has to be a Uint8Array of ${expectedBytes} bytes or a hex string of ${expectedBytes * 2} characters.`,
    'badInput',
  );
}

/**
 * Narrows a report to the verified case, throwing otherwise.
 *
 * For callers who want an exception rather than a branch. The thrown message
 * is the report's own message, so nothing is lost by using this instead of
 * reading the verdict.
 */
export function assertVerified(report: IntegrityReport): asserts report is VerifiedReport {
  if (report.verdict !== 'verified') {
    throw new IntegrityError(report.message, 'notVerified');
  }
}

/** A compact single line rendering of a report, for logs. */
export function describeReport(report: IntegrityReport): string {
  switch (report.verdict) {
    case 'verified':
      return `verified: ${report.algorithm}, ${report.checked} candidate(s) compared, matched ${report.matched.source}`;
    case 'refused':
      return `refused (${report.reason}): ${report.algorithm}, ${report.checked} candidate(s) compared`;
    case 'no-usable-hash':
      return `no-usable-hash (${report.reason}): nothing was compared`;
  }
}
