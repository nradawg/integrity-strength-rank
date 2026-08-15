/**
 * Errors this module throws, as opposed to verdicts it returns.
 *
 * The distinction is load bearing. A tarball that fails its hash is not an
 * exceptional condition, it is the answer to the question that was asked, so
 * it comes back as a `refused` verdict that the caller has to read. A caller
 * who hands us a number where a string belongs, or asks for a minimum
 * algorithm that does not exist, has written a bug that no verdict can
 * express, so that throws.
 */

export type IntegrityErrorCode =
  /** The caller passed a value of the wrong type or shape. */
  | 'badInput'
  /** The caller passed an option value this module does not accept. */
  | 'badOption'
  /** `assertVerified` was called on a report whose verdict was not `verified`. */
  | 'notVerified';

export class IntegrityError extends Error {
  constructor(
    message: string,
    readonly code: IntegrityErrorCode,
  ) {
    super(message);
    this.name = 'IntegrityError';
  }
}

/**
 * A short, safe rendering of an arbitrary value for use inside an error
 * message.
 *
 * WHY the truncation: integrity metadata arrives from lockfiles that can carry
 * very long lines, and an error message that pastes an entire line into a log
 * is a message nobody reads. WHY no JSON.stringify on objects: a caller can
 * pass a value with a throwing getter or a cycle, and an error path that
 * itself throws replaces a precise diagnosis with a confusing one.
 */
export function describeValue(value: unknown, limit = 60): string {
  if (value === null) return 'null';
  if (value === undefined) return 'undefined';
  if (typeof value === 'string') {
    const shown = value.length > limit ? `${value.slice(0, limit)}...` : value;
    return `the string ${JSON.stringify(shown)}`;
  }
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
    return `the ${typeof value} ${String(value)}`;
  }
  if (Array.isArray(value)) return `an array of length ${value.length}`;
  if (value instanceof Uint8Array) return `a Uint8Array of length ${value.length}`;
  return `a value of type ${typeof value}`;
}

/**
 * Renders a list of names into prose so error messages read as sentences
 * rather than as a dumped array.
 */
export function joinNames(names: readonly string[]): string {
  if (names.length === 0) return 'nothing';
  if (names.length === 1) return String(names[0]);
  if (names.length === 2) return `${String(names[0])} and ${String(names[1])}`;
  return `${names.slice(0, -1).join(', ')}, and ${String(names[names.length - 1])}`;
}
