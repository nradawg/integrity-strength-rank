# integrity-strength-rank

Read the `integrity` field out of a lockfile entry, rank the algorithms it lists by strength, and get back an explicit verdict instead of a boolean.

```ts
import { verifyContent, assertVerified } from 'integrity-strength-rank';

const report = verifyContent(
  'sha1-3TvGPnO+Kj0nS9tGP7+z8U0KpuI= sha512-Zx2K2y8W1c...==',
  tarballBytes,
);

switch (report.verdict) {
  case 'verified':
    // report.matched is the specific entry that matched.
    // report.checked is how many candidates were compared. Always at least 1.
    break;
  case 'refused':
    // report.reason is 'digest-mismatch', 'conflicting-digests',
    // or 'authoritative-digest-unavailable'.
    throw new Error(report.message);
  case 'no-usable-hash':
    // Nothing was checked. This is not a pass.
    throw new Error(report.message);
}

// Or, if you would rather have an exception than a branch:
assertVerified(report);
```

The default policy floor is `sha256`. A lockfile that only carries SHA-1 comes back as `no-usable-hash` until you pass `{ minimumAlgorithm: 'sha1' }` and thereby say out loud that you accept it.

## The obvious verifier passes without checking anything

Here is the version almost everybody writes first:

```ts
function verify(integrity: string, bytes: Uint8Array): boolean {
  for (const entry of parse(integrity)) {
    if (!matches(entry, bytes)) return false;
  }
  return true;
}
```

Every one of these reaches the `return true` with the loop body never having run:

| Integrity value | Why the list is empty |
| --- | --- |
| `''` | the dependency had no integrity field |
| `'sha512-'` | a prefix with no digest |
| `'sha512-!!!!'` | the digest is not base64 |
| `'sha1-3TvGPnO+Kj0nS9tGP7+z8U0KpuI='` | a strength filter removed the only entry |

In all four the report says the tarball was verified and nothing was ever hashed. That last row is the dangerous one, because the SHA-1 value is genuinely correct: a filter that drops weak algorithms and a loop that trusts what survives combine into a check that silently disappears exactly when the metadata is weakest.

A boolean cannot tell "I hashed the tarball and the SHA-512 matched" apart from "there was nothing to iterate", so this module does not return one. It returns one of three verdicts, and the `verified` branch of the union carries a `matched` entry plus a `checked` count that is always at least 1. A vacuous pass is not discouraged here, it is unrepresentable: you cannot construct the verified variant without naming the entry that matched.

`no-usable-hash` also carries a `reason` saying which of the four situations you are in, because they have four different fixes: `empty-metadata`, `no-parsable-entries`, `all-unsupported`, `all-below-minimum`.

## Which entry decides

The second half of the problem is choosing what to compare against. Given metadata that lists two algorithms, there are two obvious rules and both are wrong.

**Take the first list element.** `sha1-<correct> sha512-<wrong>` verifies, because the first entry is the one that got checked and a broken 160 bit function is now your gate. The SHA-512 value sits in the string unread. Flip the two digests and you get the opposite failure: `sha1-<wrong> sha512-<correct>` refuses a tarball that is fine.

**Require every entry to match.** Now legitimate multi algorithm metadata fails. An entry whose SHA-256 value is stale, or whose listed algorithm this runtime cannot compute, turns into a refusal that has nothing to do with the artifact.

The Subresource Integrity rule is neither. The strongest algorithm present is the authoritative one, everything weaker is not consulted at all, and the content is acceptable when **any** entry at that strength matches. So `algorithms.ts` owns a total order over the five functions it knows, `parse.ts` picks the strongest algorithm present and collects every entry at that strength into `candidates`, and `verify.ts` compares against that set and nothing else.

Ranking happens before the policy floor is applied, not after. Filtering weak entries first gives the same verdict, but it collapses "there was one SHA-1 entry and the floor is SHA-256" into "there were no entries", and those two need different messages.

Two details fall out of the ordering:

- An algorithm this module does not know is recorded in `unsupported` and dropped rather than sorted to the bottom. There is no honest place to put it: it might be a typo, or it might be stronger than SHA-512, and the ranking cannot tell. If it was your best evidence, the report says so.
- `sha3-512-<digest>` parses as the unknown algorithm `sha3` with a digest of `512-<digest>`. That is the honest reading of the grammar, and it lands in `unsupported` rather than being silently repaired.

## Digests are compared as bytes, never as text

Once a digest is a string, the same 64 bytes written in the two base64 alphabets compare unequal:

```
sha512-Zx2K2y8W1c...+abc/def==     standard, padded
sha512-Zx2K2y8W1c...-abc_def       URL safe, unpadded
```

The usual patch is a `startsWith` to tolerate the padding difference, and that is much worse than the bug it fixes. `startsWith` accepts a 12 character prefix as a match, which pins 9 bytes of a 64 byte digest. That is not verification, it is a formality.

So `base64.ts` decodes to bytes first and compares bytes. Two byte arrays of different lengths are simply not equal, and the comparison loop has no early exit, so there is nowhere to put a prefix shortcut even if someone wanted one.

The decoder is strict rather than using `Buffer.from(value, 'base64')`, because Node's decoder skips characters outside the alphabet, invents missing padding, and discards the unused trailing bits of a short final group. Each of those maps two different metadata strings onto the same bytes. The strict decoder rejects, with a sentence explaining each one:

- characters outside the alphabet, including non-breaking spaces pasted out of rendered text
- a mixture of the standard and URL alphabets in one value
- padding anywhere but a trailing run of one or two `=`
- a body length that no byte string can produce
- a final group whose unused low bits are not zero, which is a non-canonical spelling of a digest that already has a canonical one

Tokens are split on ASCII whitespace only, for the same reason: a non-breaking space inside a digest must fail loudly, not split one corrupt token into two plausible looking ones.

After decoding, the byte length has to match what the prefix claims. `sha512-<32 bytes>` is rejected as `digest-length-mismatch`, because the prefix and the payload disagree and neither one can then be trusted to say what was hashed. This is also what catches a truncated digest.

## Refusing rather than guessing

A few places where the module declines to pick for you:

**`verifyContent` takes a `Uint8Array` and not a string.** A hash of text is a hash of one particular encoding of it. Encode it yourself.

**Digest strings passed to `verifyDigests` are hex and only hex.** A 64 character string is valid hex for a 32 byte SHA-256 digest and valid base64 for a 48 byte SHA-384 digest. There is no safe way to guess which one you meant, so hex is required and its length is checked.

**A digest key that is not a known algorithm throws.** A key like `sha-512` that got quietly ignored would leave the digest you computed unused and turn a verification into a refusal for reasons unrelated to the artifact.

**No downgrade when the authoritative digest is missing.** If the metadata makes SHA-512 authoritative and you only supplied SHA-256, `verifyDigests` refuses with `authoritative-digest-unavailable` rather than checking the weaker one. Same answer if `node:crypto` will not construct the hash, which happens for MD5 on a FIPS build: falling back would be a downgrade chosen by the runtime instead of by you.

**Conflicting digests are surfaced.** When two entries at the authoritative strength carry different values, the default follows SRI and accepts a match on either, but sets `conflicting: true` on the report and says so in the message. Pass `{ conflictPolicy: 'refuse' }` to reject the metadata instead, which is the right choice for a lockfile, where the artifact has exactly one byte string and disagreement means somebody edited or merged the entry.

## Known limitations

**Strength ordering ranks SHA-512 above SHA-384**, following digest length as SRI implementations conventionally do. SHA-384 is a truncated SHA-512 and resists length extension attacks that SHA-512 does not, so on that axis the ordering is arguable. It matters only for metadata that lists both, where this module will make SHA-512 authoritative.

**Unknown algorithms are ignored, and that is a silent downgrade in one case.** If a future lockfile carries a BLAKE3 entry alongside a SHA-256 entry, this module makes SHA-256 authoritative and lists `blake3` in `unsupported`. Nothing is claimed falsely, but you have to read `report.parsed.unsupported` to notice that stronger evidence was present and unused.

**The policy floor is per call, not per registry.** There is no notion of "SHA-1 is acceptable for these legacy packages and not for those". Callers who need that should branch before calling.

**Constant time comparison is a habit, not a security claim here.** The digest comparison does not exit early, but the length check does, and the surrounding parse work is not timing balanced. For content hashing this does not matter, since an attacker who supplies the content can compute the digest anyway.

**Options after `?` are preserved but not interpreted.** SRI defines no standard options, so the text is split off, kept on the entry, and otherwise ignored.

**Reading lockfiles is out of scope.** This module takes an integrity string and content bytes. Locating the `integrity` field in `package-lock.json`, `yarn.lock`, or `pnpm-lock.yaml` is your job, and so is deciding what a missing field means for your threat model.

## Test

```bash
npm install
npm test   # 100 tests: vacuous passes, weak first ordering, alphabet and padding, truncated digests, conflicts, downgrade refusals
```

## License

MIT
