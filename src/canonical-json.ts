/**
 * Canonical JSON and the `args_sha256` digest.
 *
 * This is the one piece of this server that must agree with Ninjafy BYTE FOR
 * BYTE. Ninjafy binds each token to the arguments it was minted for by putting
 * a digest of those arguments in the `args_sha256` claim. This server
 * recomputes that digest over the arguments it is about to run. If the two
 * canonicalisers disagree on any input, the digests differ and the call is
 * refused with an authentication error that says nothing about why, so get
 * this right before anything else.
 *
 * The algorithm is RFC 8785 (JSON Canonicalization Scheme), restricted to the
 * values JSON can actually carry. Three properties matter:
 *
 *   1. Object keys are sorted by UTF-16 CODE UNIT, not by Unicode code point.
 *      These orders differ for characters outside the Basic Multilingual Plane
 *      (an emoji sorts BEFORE a character such as U+FFFD by code unit, and
 *      after it by code point). JavaScript's default `Array.prototype.sort()`
 *      on strings already compares by code unit, which is why no comparator is
 *      passed below. Implementers in other languages must check which order
 *      their sort gives them: this is the single most likely source of a
 *      mismatch, and it only shows up once a customer sends a non-Latin key.
 *   2. Array order is PRESERVED. `[1,2]` and `[2,1]` are different values.
 *   3. Numbers serialise as ECMAScript `Number::toString`, which is what
 *      `JSON.stringify` already produces: `1e+30`, `1e-7`, and `0` for
 *      negative zero.
 *
 * WHAT THIS DELIBERATELY REFUSES. `undefined`, `NaN` and the infinities are
 * not JSON values, and a LONE SURROGATE (half of a UTF-16 pair) has no canonical
 * form: RFC 8785 section 3.2.2.2 requires an error. A canonicaliser that quietly
 * turns them into something else will produce a digest that no conforming
 * implementation can reproduce, and the failure surfaces much later as an
 * authentication error. So they throw here.
 * Arguments that arrived over JSON-RPC can never contain the first three; a
 * value that does came from your own code, which is the bug this throw is
 * reporting. A lone surrogate CAN arrive, because JSON accepts the escape
 * `\ud83d` on its own. Ninjafy never mints a token for one, so refuse the call.
 */
import { createHash } from 'node:crypto';

export class CanonicalJsonError extends Error {}

/**
 * A string as canonical JSON, or an error if it holds a lone surrogate.
 *
 * Escaping or replacing one instead gives a digest that another implementation
 * won't reproduce, and replacing makes two different inputs share a digest. The
 * `u` flag reads a valid pair as one character, so this matches lone halves only.
 */
function canonicalString(value: string, what: 'string' | 'property name'): string {
  if (/\p{Surrogate}/u.test(value)) {
    throw new CanonicalJsonError(
      `a ${what} contains a lone surrogate, which has no canonical form (RFC 8785 section 3.2.2.2).`,
    );
  }
  // JSON.stringify's two-character escapes are the ones RFC 8785 requires.
  return JSON.stringify(value);
}

/** RFC 8785 canonical JSON, restricted to JSON-representable values. */
export function canonicalJson(value: unknown): string {
  if (value === null) return 'null';

  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';

    case 'number':
      if (!Number.isFinite(value)) {
        throw new CanonicalJsonError(
          `not a JSON number: ${String(value)}. NaN and the infinities have no canonical form.`,
        );
      }
      // Number::toString, and -0 serialises as 0.
      return JSON.stringify(value === 0 ? 0 : value) as string;

    case 'string':
      return canonicalString(value, 'string');

    case 'object': {
      if (Array.isArray(value)) {
        return `[${value.map(canonicalJson).join(',')}]`;
      }
      const entries = Object.entries(value as Record<string, unknown>);
      // Sorted by UTF-16 code unit. See property 1 above.
      entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
      const members = entries.map(([key, member]) => {
        if (member === undefined) {
          throw new CanonicalJsonError(
            `property ${JSON.stringify(key)} is undefined. JSON has no undefined; ` +
              `omit the property instead of setting it, or a digest Ninjafy cannot reproduce is produced.`,
          );
        }
        return `${canonicalString(key, 'property name')}:${canonicalJson(member)}`;
      });
      return `{${members.join(',')}}`;
    }

    default:
      // undefined, function, symbol, bigint.
      throw new CanonicalJsonError(`not a JSON value: ${typeof value}`);
  }
}

/**
 * The `args_sha256` claim value: lowercase hex SHA-256 over the UTF-8 bytes of
 * the canonical JSON of the arguments.
 *
 * ABSENT ARGUMENTS HASH AS AN EMPTY OBJECT. The MCP specification lets a
 * `tools/call` omit `params.arguments` entirely, and a tool that takes no
 * input is commonly called either way. Treating absent and `{}` as the same
 * value means one digest for one meaning, rather than two digests a caller has
 * to guess between.
 */
export function argsSha256(args: unknown): string {
  const canonical = canonicalJson(args ?? {});
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}
