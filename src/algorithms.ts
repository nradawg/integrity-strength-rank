/**
 * The algorithm table and the strength ordering built on top of it.
 *
 * "Strength" here is a total order over the algorithms this module knows, and
 * the ordering is what makes the rest of the module correct. Subresource
 * Integrity does not say "check every hash in the list" and it does not say
 * "check the first one". It says the strongest algorithm present is the
 * authoritative one, and the resource is acceptable when any entry at that
 * strength matches. Both halves of that rule need a rank, so the rank lives
 * here and nothing else is allowed to invent its own.
 *
 * The ranks are not the digest lengths. MD5 and SHA-1 both have practical
 * collision attacks, and an ordering that only counted bits would let a 160
 * bit broken function outrank nothing in particular. Ranking them at the
 * bottom and marking them broken lets the default policy floor sit above them
 * without special casing.
 */

export type AlgorithmName = 'md5' | 'sha1' | 'sha256' | 'sha384' | 'sha512';

export interface AlgorithmInfo {
  readonly name: AlgorithmName;
  /** Exact decoded digest length. An entry of any other length is malformed. */
  readonly digestBytes: number;
  /** Higher is stronger. Only meaningful relative to other ranks. */
  readonly rank: number;
  /** True when practical collisions are published against the function. */
  readonly broken: boolean;
  /** The name `node:crypto` uses for this function. */
  readonly nodeName: string;
}

export const ALGORITHMS: Readonly<Record<AlgorithmName, AlgorithmInfo>> = {
  md5: { name: 'md5', digestBytes: 16, rank: 0, broken: true, nodeName: 'md5' },
  sha1: { name: 'sha1', digestBytes: 20, rank: 1, broken: true, nodeName: 'sha1' },
  sha256: { name: 'sha256', digestBytes: 32, rank: 2, broken: false, nodeName: 'sha256' },
  sha384: { name: 'sha384', digestBytes: 48, rank: 3, broken: false, nodeName: 'sha384' },
  sha512: { name: 'sha512', digestBytes: 64, rank: 4, broken: false, nodeName: 'sha512' },
};

export const ALGORITHM_NAMES: readonly AlgorithmName[] = ['md5', 'sha1', 'sha256', 'sha384', 'sha512'];

/**
 * The default policy floor.
 *
 * Subresource Integrity itself defines only SHA-256, SHA-384, and SHA-512, so
 * SHA-256 is the lowest strength this module treats as evidence by default. A
 * caller reading npm lockfileVersion 1 entries, which are full of SHA-1, has
 * to say `minimumAlgorithm: 'sha1'` and thereby say out loud that SHA-1 is
 * being accepted as evidence.
 */
export const DEFAULT_MINIMUM_ALGORITHM: AlgorithmName = 'sha256';

export function isAlgorithmName(name: string): name is AlgorithmName {
  return Object.prototype.hasOwnProperty.call(ALGORITHMS, name);
}

/**
 * Looks up an algorithm, folding case first.
 *
 * The SRI grammar allows uppercase letters in the algorithm token, and real
 * lockfiles are lowercase, so `SHA512-...` is accepted and normalised rather
 * than rejected as unknown. Rejecting it would produce a `no-usable-hash`
 * verdict for metadata that is grammatically fine, which is the wrong kind of
 * strictness: it costs safety instead of buying it.
 */
export function algorithmInfo(name: string): AlgorithmInfo | undefined {
  const folded = name.toLowerCase();
  return isAlgorithmName(folded) ? ALGORITHMS[folded] : undefined;
}

/**
 * Negative when `a` is weaker than `b`, positive when stronger, zero when they
 * are the same algorithm. Suitable as a comparator.
 */
export function compareStrength(a: AlgorithmName, b: AlgorithmName): number {
  return ALGORITHMS[a].rank - ALGORITHMS[b].rank;
}

/**
 * Ranks a list of algorithm names strongest first, dropping duplicates and
 * anything this module does not know.
 *
 * Unknown names are dropped rather than sorted to the bottom because there is
 * no honest place to put them. An unrecognised name might be a typo, or it
 * might be a function stronger than everything here, and the ordering cannot
 * tell the difference. Callers that need to know something was dropped should
 * compare the returned length against what they passed in, or read the
 * `unsupported` list on a parse result.
 */
export function rankAlgorithms(names: readonly string[]): AlgorithmName[] {
  const seen = new Set<AlgorithmName>();
  for (const name of names) {
    const info = algorithmInfo(name);
    if (info) seen.add(info.name);
  }
  return [...seen].sort((a, b) => compareStrength(b, a));
}

/** The strongest known algorithm in the list, or undefined when none is known. */
export function strongestAlgorithm(names: readonly string[]): AlgorithmName | undefined {
  return rankAlgorithms(names)[0];
}

/** True when `name` is at least as strong as `floor`. */
export function meetsMinimum(name: AlgorithmName, floor: AlgorithmName): boolean {
  return compareStrength(name, floor) >= 0;
}
