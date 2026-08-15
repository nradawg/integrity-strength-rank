/**
 * Turning an integrity string into entries, rejections, and a candidate set.
 *
 * The shape of the output is the point. A parser that returns
 * `IntegrityEntry[]` and nothing else forces the verifier into the vacuous
 * pass: an empty array is indistinguishable from "there was nothing wrong
 * here", so every downstream loop over it reports success without having
 * checked anything. This parser therefore returns three separate things that
 * cannot be confused with each other:
 *
 *   entries      the tokens that parsed into a supported algorithm
 *   rejected     the tokens that did not, each with the reason it did not
 *   candidates   the entries at the authoritative strength, which is the only
 *                set the verifier is allowed to compare against
 *
 * `candidates` being empty is a fact the caller has to handle explicitly, and
 * `rejected` being non-empty is a fact the caller can report. Neither of them
 * can be silently averaged into "true".
 */

import {
  type AlgorithmName,
  ALGORITHMS,
  DEFAULT_MINIMUM_ALGORITHM,
  algorithmInfo,
  compareStrength,
  meetsMinimum,
} from './algorithms.js';
import { type Base64Alphabet, decodeDigest, toHex } from './base64.js';
import { IntegrityError, describeValue } from './errors.js';

export type RejectionReason =
  /** The token had no hyphen, so there is no algorithm prefix at all. */
  | 'missing-separator'
  /** The token began with the separator, so the algorithm name was empty. */
  | 'empty-algorithm'
  /** There was a prefix and a separator but nothing after it. */
  | 'empty-digest'
  /** The algorithm name is not one this module can compute or rank. */
  | 'unsupported-algorithm'
  /** The digest is not a canonical base64 or base64url string. */
  | 'malformed-digest'
  /** The digest decoded cleanly but is the wrong length for its algorithm. */
  | 'digest-length-mismatch';

export interface IntegrityEntry {
  /** The token exactly as it appeared, useful when reporting on it. */
  readonly source: string;
  readonly algorithm: AlgorithmName;
  readonly digest: Uint8Array;
  /** Lowercase hex, so entries can be compared and deduplicated cheaply. */
  readonly hex: string;
  readonly alphabet: Base64Alphabet;
  /** The SRI option string after `?`, or the empty string when absent. */
  readonly options: string;
  readonly rank: number;
}

export interface RejectedToken {
  readonly source: string;
  readonly reason: RejectionReason;
  /** A full sentence explaining what is wrong and what to do about it. */
  readonly detail: string;
}

export interface ParseOptions {
  /**
   * The weakest algorithm accepted as evidence. Defaults to `sha256`.
   *
   * This is a floor on the authoritative algorithm, not a filter applied
   * before ranking. Metadata whose strongest entry is below the floor produces
   * no candidates rather than falling back to the weak entry.
   */
  minimumAlgorithm?: AlgorithmName;
}

export interface ParsedIntegrity {
  /** The original string, unchanged. */
  readonly source: string;
  readonly entries: readonly IntegrityEntry[];
  readonly rejected: readonly RejectedToken[];
  /** Algorithm names that appeared but are not in the algorithm table. */
  readonly unsupported: readonly string[];
  /** The strongest algorithm present, ignoring the policy floor. */
  readonly strongest?: AlgorithmName;
  /** The algorithm the verifier is allowed to use, once the floor is applied. */
  readonly authoritative?: AlgorithmName;
  readonly minimumAlgorithm: AlgorithmName;
  /** Entries at `authoritative`. Empty whenever `authoritative` is undefined. */
  readonly candidates: readonly IntegrityEntry[];
  /** Well formed entries that were outranked or that sit below the floor. */
  readonly ignored: readonly IntegrityEntry[];
  /** Distinct digest values among the candidates. More than one is a conflict. */
  readonly distinctCandidateDigests: number;
}

/**
 * ASCII whitespace only.
 *
 * WHY not `\s`: `\s` also matches U+00A0 and the other Unicode spaces. An
 * integrity value pasted out of a rendered web page frequently carries a
 * non-breaking space, and splitting on it would turn one corrupted token into
 * two tokens that each look structurally plausible. Splitting on ASCII
 * whitespace leaves the non-breaking space inside the token, where the base64
 * decoder rejects it by code point and says so.
 */
const ASCII_WHITESPACE = /[ \t\n\r\f\v]+/;

export function parseIntegrity(value: string, options: ParseOptions = {}): ParsedIntegrity {
  if (typeof value !== 'string') {
    throw new IntegrityError(
      `Integrity metadata must be a string and this call passed ${describeValue(value)}. Read the raw \`integrity\` field out of the lockfile entry and pass it through unchanged, because any normalisation applied before this point is normalisation this module cannot audit.`,
      'badInput',
    );
  }

  const minimumAlgorithm = resolveMinimum(options.minimumAlgorithm);

  const entries: IntegrityEntry[] = [];
  const rejected: RejectedToken[] = [];
  const unsupported: string[] = [];

  for (const token of value.split(ASCII_WHITESPACE)) {
    if (token.length === 0) continue;
    const outcome = parseToken(token);
    if (outcome.ok) {
      entries.push(outcome.entry);
    } else {
      rejected.push(outcome.rejection);
      if (outcome.rejection.reason === 'unsupported-algorithm' && outcome.algorithmName !== undefined) {
        unsupported.push(outcome.algorithmName);
      }
    }
  }

  // Rank first, then apply the floor to the winner. Filtering weak entries out
  // before ranking gives the same answer here, but it makes the "lone weak
  // entry" case indistinguishable from "there were no entries at all", and
  // those two need different verdicts.
  let strongest: AlgorithmName | undefined;
  for (const entry of entries) {
    if (strongest === undefined || compareStrength(entry.algorithm, strongest) > 0) {
      strongest = entry.algorithm;
    }
  }

  const authoritative =
    strongest !== undefined && meetsMinimum(strongest, minimumAlgorithm) ? strongest : undefined;

  const candidates = authoritative === undefined ? [] : entries.filter((e) => e.algorithm === authoritative);
  const ignored = authoritative === undefined ? [...entries] : entries.filter((e) => e.algorithm !== authoritative);

  const distinct = new Set(candidates.map((e) => e.hex));

  return {
    source: value,
    entries,
    rejected,
    unsupported,
    ...(strongest === undefined ? {} : { strongest }),
    ...(authoritative === undefined ? {} : { authoritative }),
    minimumAlgorithm,
    candidates,
    ignored,
    distinctCandidateDigests: distinct.size,
  };
}

export function resolveMinimum(requested: AlgorithmName | undefined): AlgorithmName {
  if (requested === undefined) return DEFAULT_MINIMUM_ALGORITHM;
  if (typeof requested !== 'string' || !(requested in ALGORITHMS)) {
    throw new IntegrityError(
      `The \`minimumAlgorithm\` option was ${describeValue(requested)}, which is not an algorithm this module ranks. Pass one of md5, sha1, sha256, sha384, or sha512, and remember that choosing md5 or sha1 accepts a hash function with published collisions as your only evidence.`,
      'badOption',
    );
  }
  return requested;
}

type TokenOutcome =
  | { ok: true; entry: IntegrityEntry }
  | { ok: false; rejection: RejectedToken; algorithmName?: string };

function parseToken(token: string): TokenOutcome {
  // The SRI grammar allows an option string after `?`. Nothing standard is
  // defined to go there, but it is legal, so it is split off rather than
  // treated as part of the digest.
  const questionMark = token.indexOf('?');
  const head = questionMark >= 0 ? token.slice(0, questionMark) : token;
  const optionString = questionMark >= 0 ? token.slice(questionMark + 1) : '';

  // Split at the FIRST hyphen, never the last and never all of them. The
  // base64url alphabet contains `-`, so a perfectly valid digest can hold
  // several, and splitting on the last hyphen or on every hyphen turns a good
  // entry into a mystery. It also means `sha3-512-<digest>` parses as the
  // algorithm `sha3` with a digest of `512-<digest>`, which is the honest
  // reading of the SRI grammar and lands in `unsupported-algorithm` below.
  const separator = head.indexOf('-');
  if (separator < 0) {
    return reject(token, 'missing-separator', 'it contains no hyphen, so there is no algorithm prefix to read; an entry has to look like `sha512-<base64 digest>`');
  }
  if (separator === 0) {
    return reject(token, 'empty-algorithm', 'it begins with the hyphen, so the algorithm name is empty; an entry has to look like `sha512-<base64 digest>`');
  }

  const algorithmName = head.slice(0, separator);
  const digestText = head.slice(separator + 1);

  if (digestText.length === 0) {
    return reject(
      token,
      'empty-digest',
      `it names the algorithm ${algorithmName} but carries no digest after the hyphen; a bare prefix is not weaker evidence than a full entry, it is no evidence at all`,
    );
  }

  const info = algorithmInfo(algorithmName);
  if (info === undefined) {
    return {
      ok: false,
      algorithmName,
      rejection: {
        source: token,
        reason: 'unsupported-algorithm',
        detail: `the algorithm ${JSON.stringify(algorithmName)} is not one this module can compute or rank, so it is neither trusted nor allowed to outrank the algorithms that are; if it is stronger than everything else in the metadata, this module has silently ignored your best evidence and you should check the \`unsupported\` list on the report`,
      },
    };
  }

  const decoded = decodeDigest(digestText);
  if (!decoded.ok) {
    return reject(
      token,
      'malformed-digest',
      `its digest is not a canonical base64 or base64url value because ${decoded.detail}; fix the lockfile entry rather than relaxing the decoder, because a decoder that accepts this also accepts two different strings as the same digest`,
    );
  }

  if (decoded.value.bytes.length !== info.digestBytes) {
    return reject(
      token,
      'digest-length-mismatch',
      `it claims ${info.name}, which produces ${info.digestBytes} bytes, but its digest decodes to ${decoded.value.bytes.length} bytes; the prefix and the payload disagree, so neither one can be trusted to say what was hashed`,
    );
  }

  return {
    ok: true,
    entry: {
      source: token,
      algorithm: info.name,
      digest: decoded.value.bytes,
      hex: toHex(decoded.value.bytes),
      alphabet: decoded.value.alphabet,
      options: optionString,
      rank: info.rank,
    },
  };
}

function reject(source: string, reason: RejectionReason, detail: string): TokenOutcome {
  return { ok: false, rejection: { source, reason, detail } };
}

/**
 * A one line human summary of what a parse found, for logs and error messages.
 */
export function describeParse(parsed: ParsedIntegrity): string {
  const parts = [
    `${parsed.entries.length} usable ${parsed.entries.length === 1 ? 'entry' : 'entries'}`,
    `${parsed.rejected.length} rejected`,
  ];
  if (parsed.authoritative !== undefined) {
    parts.push(`authoritative algorithm ${parsed.authoritative} with ${parsed.candidates.length} candidate ${parsed.candidates.length === 1 ? 'digest' : 'digests'}`);
  } else if (parsed.strongest !== undefined) {
    parts.push(`strongest algorithm ${parsed.strongest}, which is below the ${parsed.minimumAlgorithm} floor`);
  } else {
    parts.push('no rankable algorithm');
  }
  return parts.join(', ');
}
