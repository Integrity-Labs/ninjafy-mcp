/**
 * Test harness.
 *
 * READ THIS BEFORE TRUSTING THE SUITE. The token minter below is written here,
 * in this repository, and Ninjafy's own minting side does not exist yet. So
 * these tests prove that this server REFUSES everything it should refuse given
 * tokens shaped the way this file shapes them. They cannot prove that the
 * shape is the one Ninjafy will actually send: a minter and a verifier written
 * by the same hand agree with each other by construction.
 *
 * That gap is why `vectors/args-sha256.json` exists. It is a language-neutral
 * statement of the one value both sides must compute identically, and both
 * sides must be tested against that file rather than against each other.
 */
import { createServer } from 'node:http';
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT, type JWTVerifyGetKey } from 'jose';
import type { AddressInfo } from 'node:net';
import { argsSha256 } from '../src/canonical-json.js';
import type { Config } from '../src/config.js';
import { createMcpHttpServer } from '../src/server.js';
import type { RefusalReason } from '../src/verify.js';
import type { Tool, ToolResult } from '../src/tools.js';

export const AUDIENCE = '3f1c8a52-6b4e-4a7d-9c21-0d5e8b7a4f93';
export const OTHER_AUDIENCE = 'a7e40d19-2c83-4f56-b0ad-91f7c6e23b48';
export const ORG = 'org_8f21c4';
export const OTHER_ORG = 'org_000999';
export const TYP = 'ninjafy-mcp-call+jwt';
export const ISSUER = 'ninjafy-customer-mcp-broker';

export const TEST_CONFIG: Config = {
  jwksUrl: new URL('https://auth.ninjafy.test/.well-known/customer-mcp-jwks.json'),
  audience: AUDIENCE,
  organizationId: ORG,
  clockToleranceSeconds: 0,
  port: 0,
};

export interface Keys {
  /** The key set this server is pointed at. */
  keyStore: JWTVerifyGetKey;
  sign(payload: Record<string, unknown>, header?: Record<string, unknown>): Promise<string>;
  /** A key that is NOT in the dedicated key set, standing in for another Ninjafy key family. */
  signWithForeignKey(payload: Record<string, unknown>, header?: Record<string, unknown>): Promise<string>;
}

export async function makeKeys(): Promise<Keys> {
  const ours = await generateKeyPair('ES256');
  const foreign = await generateKeyPair('ES256');
  const ourJwk = { ...(await exportJWK(ours.publicKey)), kid: 'customer-mcp-1', alg: 'ES256', use: 'sig' };
  const keyStore = createLocalJWKSet({ keys: [ourJwk] });

  const signer =
    (key: CryptoKey, kid: string) =>
    async (payload: Record<string, unknown>, header: Record<string, unknown> = {}) =>
      new SignJWT(payload)
        .setProtectedHeader({ alg: 'ES256', typ: TYP, kid, ...header })
        .sign(key);

  return {
    keyStore,
    sign: signer(ours.privateKey as CryptoKey, 'customer-mcp-1'),
    signWithForeignKey: signer(foreign.privateKey as CryptoKey, 'agent-session-1'),
  };
}

/** A token that is correct in every respect, for the given call. */
export function validClaims(opts: {
  method: string;
  tool?: string;
  args?: unknown;
  jti?: string;
  ttlSeconds?: number;
}): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000);
  const claims: Record<string, unknown> = {
    iss: ISSUER,
    aud: AUDIENCE,
    org: ORG,
    jti: opts.jti ?? `jti-${Math.random().toString(36).slice(2)}`,
    iat: now,
    exp: now + (opts.ttlSeconds ?? 60),
    mcp_method: opts.method,
  };
  if (opts.method === 'tools/call') {
    claims.tool = opts.tool;
    claims.args_sha256 = argsSha256(opts.args);
  }
  return claims;
}

export interface Harness {
  url: string;
  /** Every tool invocation that actually happened. Empty means nothing ran. */
  calls: Array<{ name: string; args: Record<string, unknown> }>;
  refusals: Array<{ reason: RefusalReason; detail: string }>;
  keys: Keys;
  post(body: unknown, token?: string, extraHeaders?: Record<string, string>): Promise<Response>;
  close(): Promise<void>;
}

/**
 * Wraps your own tools so every invocation is still recorded.
 *
 * The recording is the whole point of the harness - "no tool ran" is the one
 * assertion a refusal test cannot make from the status code - so swapping in
 * your own surface must not cost you it.
 */
export function recording(tools: Tool[], calls: Harness['calls']): Tool[] {
  return tools.map((tool) => ({
    definition: tool.definition,
    async run(args, meta): Promise<ToolResult> {
      calls.push({ name: tool.definition.name, args });
      return tool.run(args, meta);
    },
  }));
}

/** Tools that record every invocation, so a test can assert nothing ran. */
function spyTools(calls: Harness['calls']): Tool[] {
  const make = (name: string, readOnly: boolean): Tool => ({
    definition: {
      name,
      title: name,
      description: `${name} (test double)`,
      inputSchema: { type: 'object', properties: { value: { type: 'string' } }, additionalProperties: false },
      annotations: { readOnlyHint: readOnly, destructiveHint: false },
    },
    async run(args): Promise<ToolResult> {
      calls.push({ name, args });
      return { content: [{ type: 'text', text: `${name} ran` }] };
    },
  });
  return [make('list_tickets', true), make('add_ticket_comment', false)];
}

/**
 * @param options.tools Your own tool surface, in place of the test doubles.
 *   Every invocation is recorded either way, so the refusal tests keep working
 *   against your tools. Omit it to get the doubles.
 */
export async function startHarness(options: { tools?: Tool[] } = {}): Promise<Harness> {
  const keys = await makeKeys();
  const calls: Harness['calls'] = [];
  const refusals: Harness['refusals'] = [];

  const server = createMcpHttpServer({
    config: TEST_CONFIG,
    tools: options.tools ? recording(options.tools, calls) : spyTools(calls),
    keyStore: keys.keyStore,
    onRefusal: (reason, detail) => refusals.push({ reason, detail }),
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const url = `http://127.0.0.1:${port}/mcp`;

  return {
    url,
    calls,
    refusals,
    keys,
    async post(body, token, extraHeaders = {}) {
      return fetch(url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          ...(token ? { authorization: `Bearer ${token}` } : {}),
          ...extraHeaders,
        },
        body: JSON.stringify(body),
      });
    },
    close: () =>
      new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      ),
  };
}

export function toolsListRequest(id = 1) {
  return { jsonrpc: '2.0', id, method: 'tools/list', params: {} };
}

export function toolsCallRequest(tool: string, args: unknown, id = 2) {
  return { jsonrpc: '2.0', id, method: 'tools/call', params: { name: tool, arguments: args } };
}

// Keep the unused import of createServer from tripping noUnusedLocals if enabled later.
void createServer;
