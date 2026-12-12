/**
 * The key set being UNREADABLE is not the same fault as the token being wrong,
 * and it used to be reported as if it were.
 *
 * `jwtVerify` fetches the key set as well as checking the token, so a single
 * catch sees DNS, TLS and timeout failures alongside bad signatures. The
 * caller is told the same uniform 401 either way, by design; the operator's
 * log line is the only place the two can be told apart, and it is the only
 * diagnostic they have.
 */
import { describe, expect, it } from 'vitest';
import { errors as joseErrors, type JWTVerifyGetKey } from 'jose';
import { InMemoryJtiStore } from '../src/jti-store.js';
import { createVerifier } from '../src/verify.js';
import { makeKeys, TEST_CONFIG, validClaims } from './harness.js';

/** A key set that cannot be read, for whatever reason. */
const failingKeyStore = (error: unknown): JWTVerifyGetKey =>
  (async () => {
    throw error;
  }) as unknown as JWTVerifyGetKey;

describe('an unreadable key set', () => {
  it('is reported as keyset-unreachable, carrying the TLS cause that names it', async () => {
    const keys = await makeKeys();
    // What Node actually throws when the key set is served under a certificate
    // the process does not trust. `message` on its own is the bare string
    // "fetch failed", which names nothing.
    const tlsFailure = new TypeError('fetch failed', {
      cause: { code: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' },
    });
    const verifier = createVerifier(TEST_CONFIG, new InMemoryJtiStore(), failingKeyStore(tlsFailure));

    const token = await keys.sign(validClaims({ method: 'tools/list' }));
    const verdict = await verifier.verify(`Bearer ${token}`, { method: 'tools/list' });

    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.reason).toBe('keyset-unreachable');
    expect(verdict.detail).toContain('UNABLE_TO_VERIFY_LEAF_SIGNATURE');
  });

  it('counts a key set timeout as unreachable, not as a bad token', async () => {
    const keys = await makeKeys();
    const verifier = createVerifier(
      TEST_CONFIG,
      new InMemoryJtiStore(),
      failingKeyStore(new joseErrors.JWKSTimeout()),
    );

    const token = await keys.sign(validClaims({ method: 'tools/list' }));
    const verdict = await verifier.verify(`Bearer ${token}`, { method: 'tools/list' });

    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.reason).toBe('keyset-unreachable');
  });

  it('still reports a readable key set that rejects the token as a token fault', async () => {
    // The control. Without it, classifying everything as unreachable would
    // pass both tests above and hide every real signature failure.
    const keys = await makeKeys();
    const verifier = createVerifier(TEST_CONFIG, new InMemoryJtiStore(), keys.keyStore);

    const token = await keys.signWithForeignKey(validClaims({ method: 'tools/list' }));
    const verdict = await verifier.verify(`Bearer ${token}`, { method: 'tools/list' });

    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.reason).toBe('bad-signature-or-claims');
  });
});
