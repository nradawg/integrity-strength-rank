/**
 * Strict base64 decoding, byte comparison, and hex handling for digests.
 *
 * WHY this file exists at all, instead of `Buffer.from(value, 'base64')`:
 * Node's decoder is deliberately forgiving, and every one of its kindnesses
 * maps two different metadata strings onto the same bytes.
 *
 *   Buffer.from('c2hh!!!!YQ==', 'base64')   skips the illegal characters
 *   Buffer.from('c2hhYQ', 'base64')         invents the missing padding
 *   Buffer.from('c2hhYR', 'base64')         discards the unused trailing bits,
 *                                           so it decodes to the same three
 *                                           bytes as 'c2hhYQ'
 *
 * Integrity metadata is the one place where "close enough" is exactly wrong.
 * A lockfile line that lost a character in a bad merge should fail loudly and
 * name what is wrong with it, not decode to a plausible digest that then
 * mismatches with no explanation, and certainly not decode to the same bytes
 * as a different line.
 *
 * The second reason is comparison. Once you are holding strings rather than
 * bytes, the same 64 bytes written in the URL alphabet and in the standard
 * alphabet compare unequal, and the usual patch for that is a `startsWith`
 * tolerance to paper over padding differences. A prefix comparison accepts a
 * 12 character prefix as a match, which is not verification, it is a
 * formality. Decoding to bytes first removes the temptation, because two byte
 * arrays of different lengths are simply not equal.
 */

const SHARED = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

/** Which of the two base64 alphabets a digest was written in. */
export type Base64Alphabet = 'standard' | 'url';

export type Base64Failure =
  | 'empty'
  | 'illegal-character'
  | 'mixed-alphabets'
  | 'impossible-length'
  | 'bad-padding'
  | 'non-canonical-tail';

export interface DecodedDigest {
  bytes: Uint8Array;
  /**
   * A digest written using only the 62 characters the two alphabets share is
   * byte identical under both, so it is reported as `standard`. That is a
   * naming choice, not a claim about what the producer intended.
   */
  alphabet: Base64Alphabet;
  padded: boolean;
}

export type Base64Result =
  | { ok: true; value: DecodedDigest }
  | { ok: false; failure: Base64Failure; detail: string };

/**
 * Sextet value for every ASCII code point, or -1 for anything outside both
 * alphabets. `+` and `-` both map to 62 and `/` and `_` both map to 63, which
 * is why the alphabet a string used has to be tracked separately from the
 * value it decodes to.
 */
const SEXTET: Int16Array = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < SHARED.length; i += 1) table[SHARED.charCodeAt(i)] = i;
  table[0x2b] = 62; // '+'
  table[0x2f] = 63; // '/'
  table[0x2d] = 62; // '-'
  table[0x5f] = 63; // '_'
  return table;
})();

const PLUS = 0x2b;
const SLASH = 0x2f;
const HYPHEN = 0x2d;
const UNDERSCORE = 0x5f;
const EQUALS = 0x3d;

function fail(failure: Base64Failure, detail: string): Base64Result {
  return { ok: false, failure, detail };
}

/**
 * Decodes one base64 or base64url digest with no tolerance for anything the
 * grammar does not allow.
 *
 * Rejects, in order: an empty value, any character outside a single alphabet,
 * a mixture of the two alphabets, padding that is not a trailing run of one or
 * two `=`, a body length that no byte string can produce, and a final group
 * whose unused low bits are not zero.
 *
 * That last check is the one people leave out. A 43 character body encodes 32
 * bytes using 258 bits, so the low two bits of the final character are unused.
 * If they are set, the string is not the canonical encoding of those bytes,
 * and a lenient decoder will happily map both spellings to the same digest.
 * Accepting both means two different lockfile lines verify the same tarball,
 * which quietly turns the digest into a non-injective identifier.
 */
export function decodeDigest(value: string): Base64Result {
  if (value.length === 0) {
    return fail('empty', 'the digest portion of the entry was empty');
  }

  let sawStandardOnly = false;
  let sawUrlOnly = false;
  let padding = 0;
  const sextets: number[] = [];

  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === EQUALS) {
      padding += 1;
      continue;
    }
    if (padding > 0) {
      return fail(
        'bad-padding',
        `a padding character appears at index ${i - padding} with more digest data after it, and padding is only legal as a trailing run`,
      );
    }
    if (code > 127) {
      return fail(
        'illegal-character',
        `the character at index ${i} has code point ${code}, which is outside the base64 alphabet, so the value was probably copied from rendered text rather than from the lockfile`,
      );
    }
    const sextet = SEXTET[code];
    if (sextet === undefined || sextet < 0) {
      return fail(
        'illegal-character',
        `the character ${JSON.stringify(value[i] ?? '')} at index ${i} is not part of either base64 alphabet`,
      );
    }
    if (code === PLUS || code === SLASH) sawStandardOnly = true;
    else if (code === HYPHEN || code === UNDERSCORE) sawUrlOnly = true;
    sextets.push(sextet);
  }

  if (sawStandardOnly && sawUrlOnly) {
    return fail(
      'mixed-alphabets',
      'the digest mixes the standard base64 characters (plus and slash) with the URL safe ones (hyphen and underscore), which no encoder produces and which usually means two values were spliced together',
    );
  }
  if (padding > 2) {
    return fail('bad-padding', `the digest ends with ${padding} padding characters and base64 never needs more than two`);
  }

  const length = sextets.length;
  if (length === 0) {
    return fail('empty', 'the digest portion was nothing but padding characters');
  }
  if (length % 4 === 1) {
    return fail(
      'impossible-length',
      `the digest has ${length} base64 characters, and a length of one more than a multiple of four cannot be produced by encoding any byte string`,
    );
  }
  if (padding > 0 && (length + padding) % 4 !== 0) {
    return fail(
      'bad-padding',
      `the digest has ${length} base64 characters followed by ${padding} padding characters, which does not round up to a multiple of four`,
    );
  }

  const remainder = length % 4;
  const last = sextets[length - 1] ?? 0;
  if (remainder === 2 && (last & 0x0f) !== 0) {
    return fail(
      'non-canonical-tail',
      'the final base64 character carries bits that the decoded byte string does not use, so this is not the canonical encoding of any digest',
    );
  }
  if (remainder === 3 && (last & 0x03) !== 0) {
    return fail(
      'non-canonical-tail',
      'the final base64 character carries bits that the decoded byte string does not use, so this is not the canonical encoding of any digest',
    );
  }

  const bytes = new Uint8Array(Math.floor((length * 6) / 8));
  let accumulator = 0;
  let bits = 0;
  let out = 0;
  for (const sextet of sextets) {
    accumulator = ((accumulator << 6) | sextet) >>> 0;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes[out] = (accumulator >>> bits) & 0xff;
      out += 1;
      accumulator &= (1 << bits) - 1;
    }
  }

  return {
    ok: true,
    value: {
      bytes,
      alphabet: sawUrlOnly ? 'url' : 'standard',
      padded: padding > 0,
    },
  };
}

/**
 * Compares two digests in time that does not depend on where they first
 * differ.
 *
 * The timing property is close to irrelevant for content hashing, since an
 * attacker who can supply the content can compute the digest themselves. The
 * reason to write it this way is structural: a loop with no early exit has
 * nowhere to put a `startsWith`, a prefix length, or a "first eight bytes are
 * enough" shortcut. The length check comes first and is not constant time,
 * which is fine because digest lengths are fixed per algorithm and public.
 */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i += 1) {
    difference |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return difference === 0;
}

export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, '0');
  }
  return out;
}

/** Standard base64 with padding, used only to echo a digest back in a report. */
export function toBase64(bytes: Uint8Array): string {
  const alphabet = `${SHARED}+/`;
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1];
    const b2 = bytes[i + 2];
    out += alphabet[b0 >> 2] ?? '';
    out += alphabet[((b0 & 0x03) << 4) | ((b1 ?? 0) >> 4)] ?? '';
    out += b1 === undefined ? '=' : (alphabet[((b1 & 0x0f) << 2) | ((b2 ?? 0) >> 6)] ?? '');
    out += b2 === undefined ? '=' : (alphabet[b2 & 0x3f] ?? '');
  }
  return out;
}

export type HexResult = { ok: true; bytes: Uint8Array } | { ok: false; detail: string };

/**
 * Decodes a lowercase or uppercase hex digest of an exactly known byte length.
 *
 * WHY the length is a required argument rather than inferred: a 64 character
 * string is valid hex for a 32 byte SHA-256 digest and it is also valid base64
 * for a 48 byte SHA-384 digest. Guessing which one the caller meant is the
 * kind of guess this module refuses to make, so the expected length is stated
 * by the caller and checked here.
 */
export function decodeHex(value: string, expectedBytes: number): HexResult {
  if (value.length !== expectedBytes * 2) {
    return {
      ok: false,
      detail: `it has ${value.length} characters and a hex digest of ${expectedBytes} bytes has exactly ${expectedBytes * 2}`,
    };
  }
  const bytes = new Uint8Array(expectedBytes);
  for (let i = 0; i < expectedBytes; i += 1) {
    const high = hexNibble(value.charCodeAt(i * 2));
    const low = hexNibble(value.charCodeAt(i * 2 + 1));
    if (high < 0 || low < 0) {
      return {
        ok: false,
        detail: `the characters at index ${i * 2} are not hexadecimal digits`,
      };
    }
    bytes[i] = (high << 4) | low;
  }
  return { ok: true, bytes };
}

function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  return -1;
}
