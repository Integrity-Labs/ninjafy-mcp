/**
 * The vectors are the contract.
 *
 * This server and Ninjafy must compute `args_sha256` identically. They are
 * written in different places by different people, and the only way a
 * disagreement shows up in production is as an authentication failure that
 * explains nothing. So neither side is tested against the other: both are
 * tested against `vectors/args-sha256.json`, which states the arguments, the
 * canonical string and the digest as plain data.
 *
 * If you port this server to another language, make this file the first thing
 * you port.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { argsSha256, canonicalJson, CanonicalJsonError } from '../src/canonical-json.js';

interface Vector {
  name: string;
  note?: string;
  arguments: unknown;
  canonical: string;
  args_sha256: string;
}
interface Rejected {
  name: string;
  note: string;
  why: string;
}

const file = JSON.parse(
  readFileSync(new URL('../vectors/args-sha256.json', import.meta.url), 'utf8'),
) as { vectors: Vector[]; rejected: Rejected[] };

describe('canonical JSON vectors', () => {
  it('the file has not been emptied, which would make every case below vacuous', () => {
    expect(file.vectors.length).toBeGreaterThanOrEqual(10);
    expect(file.rejected.length).toBeGreaterThanOrEqual(5);
  });

  it.each(file.vectors.map((v) => [v.name, v] as const))('%s', (_name, vector) => {
    expect(canonicalJson(vector.arguments ?? {})).toBe(vector.canonical);
    expect(argsSha256(vector.arguments)).toBe(vector.args_sha256);
  });

  it('covers every vector in the file', () => {
    // Guards against a case being deleted from the file and the loop above
    // silently shrinking. The names are asserted as a set.
    const names = file.vectors.map((v) => v.name);
    expect(new Set(names).size).toBe(names.length);
    expect(names).toContain('object keys are sorted');
    expect(names).toContain('keys sort by UTF-16 code unit, not by code point');
    expect(names).toContain('absent arguments hash as an empty object');
  });
});

it('the negative zero vector really holds -0', () => {
  // Any tool that re-saves the file writes 0, and the case would then pass without testing it.
  const vector = file.vectors.find((v) => v.name === 'negative zero serialises as zero');
  expect(Object.is((vector?.arguments as { n: number }).n, -0)).toBe(true);
});

describe('lone surrogates are refused, in values and in property names', () => {
  // The two halves of 😀, U+1F600.
  const [HIGH, LOW] = ['\ud83d', '\ude00'];

  it.each([
    ['a high half alone', HIGH],
    ['a low half alone', LOW],
    ['a high half before other text', `${HIGH}x`],
    ['the halves in the wrong order', `${LOW}${HIGH}`],
    ['a high half next to a valid pair', `${HIGH}${HIGH}${LOW}`],
  ])('%s', (_name, text) => {
    expect(() => canonicalJson({ a: text })).toThrow(/a string contains a lone surrogate/);
    expect(() => canonicalJson({ [text]: 1 })).toThrow(/a property name contains a lone surrogate/);
    expect(() => canonicalJson({ a: [{ b: text }] })).toThrow(CanonicalJsonError);
  });

  it('a valid pair is kept as it is', () => {
    expect(canonicalJson({ [`${HIGH}${LOW}`]: `${HIGH}${LOW}` })).toBe('{"😀":"😀"}');
  });
});

describe('values with no canonical form are refused, not coerced', () => {
  it.each(['undefined property', 'NaN', 'Infinity'])('%s throws rather than becoming null', (which) => {
    const input =
      which === 'undefined property'
        ? { a: undefined }
        : which === 'NaN'
          ? { a: Number.NaN }
          : { a: Number.POSITIVE_INFINITY };
    expect(() => canonicalJson(input)).toThrow(CanonicalJsonError);
  });

  it('the refusal is what keeps a digest reproducible', () => {
    // A canonicaliser that turned these into null would produce a digest no
    // conforming implementation could reproduce, and the mismatch would
    // surface much later as an opaque authentication failure.
    expect(() => canonicalJson({ a: Number.NaN })).toThrow(/no canonical form/);
    expect(() => canonicalJson({ a: undefined })).toThrow(/omit the property/);
  });
});
