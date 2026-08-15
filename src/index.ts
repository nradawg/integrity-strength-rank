/**
 * integrity-strength-rank
 *
 * Parse SRI integrity metadata out of a lockfile entry, rank the algorithms it
 * lists by strength, and return an explicit verdict: verified, refused, or
 * no-usable-hash.
 *
 * There is no boolean anywhere in the public surface, and that is the whole
 * design. A boolean cannot tell "I hashed the tarball and the SHA-512 matched"
 * apart from "the entries all failed to parse, so the loop had nothing to
 * iterate and fell through to return true". Those are the two most common
 * outcomes of a hand written verifier and they look identical in a log.
 *
 * The pieces fit together in one direction. `algorithms.ts` owns the strength
 * ordering. `base64.ts` owns strict decoding and byte comparison, so digests
 * are never compared as strings. `parse.ts` turns a metadata string into
 * entries, rejections, and the candidate set at the authoritative strength.
 * `verify.ts` compares content against those candidates and produces the
 * verdict.
 */

export { IntegrityError, describeValue, type IntegrityErrorCode } from './errors.js';

export {
  ALGORITHMS,
  ALGORITHM_NAMES,
  DEFAULT_MINIMUM_ALGORITHM,
  algorithmInfo,
  compareStrength,
  isAlgorithmName,
  meetsMinimum,
  rankAlgorithms,
  strongestAlgorithm,
  type AlgorithmInfo,
  type AlgorithmName,
} from './algorithms.js';

export {
  bytesEqual,
  decodeDigest,
  decodeHex,
  toBase64,
  toHex,
  type Base64Alphabet,
  type Base64Failure,
  type Base64Result,
  type DecodedDigest,
} from './base64.js';

export {
  describeParse,
  parseIntegrity,
  type IntegrityEntry,
  type ParseOptions,
  type ParsedIntegrity,
  type RejectedToken,
  type RejectionReason,
} from './parse.js';

export {
  assertVerified,
  describeReport,
  verifyContent,
  verifyDigests,
  type ConflictPolicy,
  type DigestInput,
  type DigestMap,
  type IntegrityReport,
  type NoUsableHashReason,
  type NoUsableHashReport,
  type RefusalReason,
  type RefusedReport,
  type Verdict,
  type VerifiedReport,
  type VerifyOptions,
} from './verify.js';
