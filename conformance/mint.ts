/**
 * The Ninjafy side, simulated: mints the per-call tokens a conformance run
 * presents to your server.
 *
 * THIS IS A SECOND MINTER, AND THAT IS DELIBERATE. `test/harness.ts` has its
 * own. Two minters written separately, both accepted by one verifier, is a
 * weak cross-check; one minter shared by both would agree with the verifier by
 * construction and prove nothing about the token shape. Neither is evidence
 * that the shape is the one Ninjafy will send, because Ninjafy's minting side
 * does not exist yet. `vectors/args-sha256.json` is the only part of the shape
 * stated independently of any implementation, which is why the vector probes
 * read their digests out of that file rather than computing them here.
 *
 * The keys this generates are THROWAWAY TEST KEYS. A key set produced here
 * must never back a deployment that Ninjafy is expected to call: publishing it
 * would let anyone who can read it mint tokens your server accepts.
 */
import { exportJWK, generateKeyPair, importJWK, SignJWT, type JWK } from 'jose';
import { argsSha256 } from '../src/canonical-json.js';

/** The token type Ninjafy sets in the JWT header. */
export const TYP = 'ninjafy-mcp-call+jwt';
/** The issuer Ninjafy uses for customer-MCP call tokens, and nothing else. */
export const ISSUER = 'ninjafy-customer-mcp-broker';

/** Signs a payload into a compact JWS. `header` overrides the defaults. */
export type Signer = (
  payload: Record<string, unknown>,
  header?: Record<string, unknown>,
) => Promise<string>;

export interface GeneratedKey {
  /** Serve this, verbatim, at an https URL ending in /customer-mcp-jwks.json. */
  publicJwks: { keys: JWK[] };
  /** Keep this off the server. `probe` needs it; nothing else does. */
  privateJwk: JWK;
  kid: string;
}

export async function generateSigningKey(kid = 'conformance-1'): Promise<GeneratedKey> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
  return {
    publicJwks: { keys: [{ ...(await exportJWK(publicKey)), kid, alg: 'ES256', use: 'sig' }] },
    privateJwk: { ...(await exportJWK(privateKey)), kid, alg: 'ES256' },
    kid,
  };
}

export async function signerFromPrivateJwk(jwk: JWK, kid: string): Promise<Signer> {
  const key = await importJWK(jwk, 'ES256');
  return (payload, header = {}) =>
    new SignJWT(payload).setProtectedHeader({ alg: 'ES256', typ: TYP, kid, ...header }).sign(key);
}

/** A signer whose key is in NO published key set, standing in for another Ninjafy key family. */
export async function foreignSigner(): Promise<Signer> {
  const generated = await generateSigningKey('agent-session-1');
  return signerFromPrivateJwk(generated.privateJwk, generated.kid);
}

export interface ClaimOptions {
  method: string;
  audience: string;
  organizationId: string;
  tool?: string;
  args?: unknown;
  /** Overrides the computed digest. Vector probes pass the value from the vectors file. */
  argsSha256Override?: string;
  jti?: string;
  /** Seconds from now until `exp`. Negative mints an already-expired token. */
  ttlSeconds?: number;
}

/** A token correct in every respect for the given call. Probes bend one field at a time. */
export function validClaims(opts: ClaimOptions): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000);
  const ttl = opts.ttlSeconds ?? 60;
  const claims: Record<string, unknown> = {
    iss: ISSUER,
    aud: opts.audience,
    org: opts.organizationId,
    jti: opts.jti ?? `conformance-${crypto.randomUUID()}`,
    iat: Math.min(now, now + ttl),
    exp: now + ttl,
    mcp_method: opts.method,
  };
  if (opts.method === 'tools/call') {
    claims.tool = opts.tool;
    claims.args_sha256 = opts.argsSha256Override ?? argsSha256(opts.args);
  }
  return claims;
}
