/**
 * The ONE place a Ninjafy token is verified, and it runs BEFORE dispatch.
 *
 * Ninjafy mints a fresh token for every JSON-RPC request and binds it to that
 * exact request. Verifying it means checking the signature AND that the
 * request in front of you is the request the token was minted for. Checking
 * the signature alone is the mistake this file exists to prevent: a token
 * minted for a harmless `read` call would then be a bearer credential for
 * every tool on this server until it expired, and a server can see the
 * `Authorization` header of every call it receives.
 *
 * WHY ONE FUNCTION. Approval-time checks from Ninjafy can only prove that
 * SOME verification exists on the `tools/list` path. They cannot prove that
 * your `tools/call` path goes through it. Routing every request through a
 * single function, called once, before any tool runs, is what makes that true
 * for your server. Spreading these checks across several handlers is how a
 * server passes approval and still executes an unverified write.
 *
 * ORDER MATTERS, in one specific way: the token id is claimed LAST, after
 * every other check has passed. Claim it earlier and anyone able to reach this
 * server could burn the id of a token they intercepted by replaying it with a
 * mutated method, turning a replay attempt into a denial of the legitimate
 * call that token was for.
 */
import { createRemoteJWKSet, errors as joseErrors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from 'jose';
import type { Config } from './config.js';
import { argsSha256, CanonicalJsonError } from './canonical-json.js';
import type { JtiStore } from './jti-store.js';

/** The token type Ninjafy sets in the JWT header. Nothing else is accepted. */
const EXPECTED_TYP = 'ninjafy-mcp-call+jwt';
/** The only issuer this server accepts. No other Ninjafy token family uses it. */
const EXPECTED_ISSUER = 'ninjafy-customer-mcp-broker';

export type RefusalReason =
  | 'no-token'
  | 'bad-signature-or-claims'
  // The key set could not be READ: DNS, TLS, timeout, a 5xx. Separate from a
  // bad token because the cause and the fix are entirely different, and
  // reporting it as a token fault sends the operator to inspect a good token.
  | 'keyset-unreachable'
  | 'wrong-organization'
  | 'method-mismatch'
  | 'tool-mismatch'
  | 'arguments-mismatch'
  | 'arguments-not-canonicalisable'
  | 'token-already-used';

export type VerifyResult =
  | { ok: true; payload: JWTPayload }
  | { ok: false; reason: RefusalReason; detail: string };

/** The request being authorised, read from the parsed JSON-RPC body. */
export interface IncomingCall {
  /** The JSON-RPC method, for example `tools/list` or `tools/call`. */
  method: string;
  /** For `tools/call`, the tool name. Absent otherwise. */
  toolName?: string;
  /** For `tools/call`, `params.arguments` exactly as it will be dispatched. */
  toolArguments?: unknown;
}

export interface Verifier {
  verify(authorizationHeader: string | undefined, call: IncomingCall): Promise<VerifyResult>;
}

/**
 * @param keyStore Overrides where public keys come from. Production leaves this
 *   unset and fetches Ninjafy's dedicated key set over HTTPS. Tests pass a
 *   local key set so the suite needs no network. This is the only seam, and it
 *   cannot disable a check: a key set is still required and still has to verify
 *   the signature.
 */
/**
 * Which of two unrelated faults just happened.
 *
 * `jwtVerify` does the key-set FETCH as well as the cryptography, so one catch
 * covers "this token is wrong" and "I could not reach the key set". Every
 * failure of either kind is still a uniform 401 to the caller; this only
 * decides what the operator reads in the log, which is their sole diagnostic.
 *
 * The rule: jose raises its own `JOSEError` subclasses for anything it decided
 * about the token, so anything NOT one of those reached us from the fetch
 * underneath. `JWKSTimeout` is the exception that must be reclassified: it is a
 * `JOSEError` and it is squarely a reachability problem.
 *
 * `error.message` alone is the bare string `fetch failed`, which names nothing.
 * The TLS or DNS code lives on `error.cause`, so it is pulled out here.
 */
export function classifyVerifyFailure(error: unknown): {
  ok: false;
  reason: RefusalReason;
  detail: string;
} {
  const unreachable =
    error instanceof joseErrors.JWKSTimeout || !(error instanceof joseErrors.JOSEError);
  if (!unreachable) {
    return { ok: false, reason: 'bad-signature-or-claims', detail: errorMessage(error) };
  }
  const cause = (error as { cause?: unknown }).cause;
  const causeCode =
    cause && typeof cause === 'object' && 'code' in cause ? String((cause as { code: unknown }).code) : undefined;
  return {
    ok: false,
    reason: 'keyset-unreachable',
    detail: causeCode ? `${errorMessage(error)} (cause: ${causeCode})` : errorMessage(error),
  };
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'verification failed';
}

export function createVerifier(config: Config, jtiStore: JtiStore, keyStore?: JWTVerifyGetKey): Verifier {
  // Caches the key set and refetches on an unknown key id.
  const keys = keyStore ?? createRemoteJWKSet(config.jwksUrl);

  return {
    async verify(authorizationHeader, call): Promise<VerifyResult> {
      const token = readBearer(authorizationHeader);
      if (!token) {
        return { ok: false, reason: 'no-token', detail: 'no bearer token' };
      }

      let payload: JWTPayload;
      try {
        // Signature, algorithm, token type, issuer, audience and expiry, all
        // in one call. `algorithms` is pinned so a token presented with a
        // different algorithm cannot be accepted. `requiredClaims` makes a
        // MISSING claim a failure rather than an undefined that compares
        // equal to nothing later on.
        ({ payload } = await jwtVerify(token, keys, {
          algorithms: ['ES256'],
          typ: EXPECTED_TYP,
          issuer: EXPECTED_ISSUER,
          audience: config.audience,
          clockTolerance: config.clockToleranceSeconds,
          requiredClaims: ['exp', 'jti', 'org', 'mcp_method'],
        }));
      } catch (error) {
        return classifyVerifyFailure(error);
      }

      // The organization binding. `aud` already pins the integration row, and
      // this pins the tenant independently, so the token still fails to cross
      // tenants if either one is ever issued wrongly.
      if (payload.org !== config.organizationId) {
        return { ok: false, reason: 'wrong-organization', detail: 'org claim does not match' };
      }

      if (payload.mcp_method !== call.method) {
        return {
          ok: false,
          reason: 'method-mismatch',
          detail: `token is for ${String(payload.mcp_method)}, request is ${call.method}`,
        };
      }

      if (call.method === 'tools/call') {
        if (payload.tool !== call.toolName) {
          return {
            ok: false,
            reason: 'tool-mismatch',
            detail: `token is for tool ${String(payload.tool)}, request calls ${String(call.toolName)}`,
          };
        }

        let expected: string;
        try {
          // Recomputed over the SAME object that will be dispatched, so there
          // is no window in which a checked value and a run value can differ.
          expected = argsSha256(call.toolArguments);
        } catch (error) {
          return {
            ok: false,
            reason: 'arguments-not-canonicalisable',
            detail: error instanceof CanonicalJsonError ? error.message : 'cannot canonicalise arguments',
          };
        }
        if (payload.args_sha256 !== expected) {
          return {
            ok: false,
            reason: 'arguments-mismatch',
            detail: 'args_sha256 does not match the arguments being run',
          };
        }
      }

      // Last. See the note at the top of this file.
      const notUsableAfterMs = (payload.exp as number) * 1000 + config.clockToleranceSeconds * 1000;
      const claimed = await jtiStore.claim(String(payload.jti), notUsableAfterMs);
      if (!claimed) {
        return { ok: false, reason: 'token-already-used', detail: 'jti has already been accepted' };
      }

      return { ok: true, payload };
    },
  };
}

function readBearer(header: string | undefined): string | null {
  if (!header) return null;
  const match = /^Bearer (.+)$/.exec(header.trim());
  return match?.[1]?.trim() || null;
}
