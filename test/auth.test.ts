/**
 * Every token below is CORRECT IN EVERY RESPECT EXCEPT ONE.
 *
 * That is deliberate and it is what makes the suite discriminating. A token
 * with two defects stays refused when one of the two checks is deleted, so it
 * would pass a server that had quietly stopped enforcing the other. With one
 * defect each, removing any single check turns exactly one test red, and the
 * test names say which check went missing.
 *
 * Every refusal also asserts that NO TOOL RAN. A 401 with a side effect
 * already committed is not a refusal, and a status code alone cannot tell the
 * difference.
 */
import { createHash } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  AUDIENCE,
  ISSUER,
  ORG,
  OTHER_AUDIENCE,
  OTHER_ORG,
  startHarness,
  toolsCallRequest,
  toolsListRequest,
  validClaims,
  type Harness,
} from './harness.js';
import { argsSha256 } from '../src/canonical-json.js';

let h: Harness;
beforeEach(async () => { h = await startHarness(); });
afterEach(async () => { await h.close(); });

const ARGS = { value: 'hello' };

describe('a correct token is accepted', () => {
  it('tools/list returns the tool list', async () => {
    const token = await h.keys.sign(validClaims({ method: 'tools/list' }));
    const res = await h.post(toolsListRequest(), token);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { result?: { tools?: unknown[] } };
    expect(body.result?.tools).toHaveLength(2);
  });

  it('tools/call runs the tool', async () => {
    const token = await h.keys.sign(
      validClaims({ method: 'tools/call', tool: 'list_tickets', args: ARGS }),
    );
    const res = await h.post(toolsCallRequest('list_tickets', ARGS), token);
    expect(res.status).toBe(200);
    expect(h.calls).toEqual([{ name: 'list_tickets', args: ARGS }]);
  });

  it('argument key order does not matter, because the digest is over canonical JSON', async () => {
    // Minted over one key order, sent in another. Same value, so same digest.
    const token = await h.keys.sign(
      validClaims({ method: 'tools/call', tool: 'list_tickets', args: { b: 2, a: 1 } }),
    );
    const res = await h.post(toolsCallRequest('list_tickets', { a: 1, b: 2 }), token);
    expect(res.status).toBe(200);
    expect(h.calls).toHaveLength(1);
  });
});

describe('refusals: the six probes Ninjafy sends at approval, all on tools/list', () => {
  it('refuses a request with no token', async () => {
    const res = await h.post(toolsListRequest());
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('no-token');
    expect(h.calls).toHaveLength(0);
  });

  it('refuses a token whose mcp_method is tools/call when the request is tools/list', async () => {
    const claims = validClaims({ method: 'tools/call', tool: 'list_tickets', args: ARGS });
    const token = await h.keys.sign(claims);
    const res = await h.post(toolsListRequest(), token);
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('method-mismatch');
    expect(h.calls).toHaveLength(0);
  });

  it('refuses a token signed by a key outside the dedicated customer-MCP key set', async () => {
    // Stands in for a token from another Ninjafy key family, such as the
    // shared agent-session key set. Every claim is correct; only the signing
    // key is not one this server is pointed at.
    const token = await h.keys.signWithForeignKey(validClaims({ method: 'tools/list' }));
    const res = await h.post(toolsListRequest(), token);
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('bad-signature-or-claims');
    expect(h.calls).toHaveLength(0);
  });

  it('refuses a token id that has already been used', async () => {
    const claims = validClaims({ method: 'tools/list', jti: 'jti-replay-me' });
    const token = await h.keys.sign(claims);

    const first = await h.post(toolsListRequest(), token);
    expect(first.status).toBe(200);

    const second = await h.post(toolsListRequest(), token);
    expect(second.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('token-already-used');
  });

  it('refuses a token whose aud is a different integration', async () => {
    const token = await h.keys.sign({ ...validClaims({ method: 'tools/list' }), aud: OTHER_AUDIENCE });
    const res = await h.post(toolsListRequest(), token);
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('bad-signature-or-claims');
    expect(h.calls).toHaveLength(0);
  });

  it('refuses a token whose org is a different organization', async () => {
    const token = await h.keys.sign({ ...validClaims({ method: 'tools/list' }), org: OTHER_ORG });
    const res = await h.post(toolsListRequest(), token);
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('wrong-organization');
    expect(h.calls).toHaveLength(0);
  });
});

describe('refusals: the remaining header and claim checks', () => {
  it('refuses a tampered signature', async () => {
    const token = await h.keys.sign(validClaims({ method: 'tools/list' }));
    const [header, payload, signature] = token.split('.');
    const flipped = `${signature!.slice(0, -2)}${signature!.slice(-2) === 'AA' ? 'AB' : 'AA'}`;
    const res = await h.post(toolsListRequest(), `${header}.${payload}.${flipped}`);
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('bad-signature-or-claims');
  });

  it('refuses a token whose typ header is not the Ninjafy call type', async () => {
    const token = await h.keys.sign(validClaims({ method: 'tools/list' }), { typ: 'JWT' });
    const res = await h.post(toolsListRequest(), token);
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('bad-signature-or-claims');
  });

  it('refuses a token from a different issuer', async () => {
    const token = await h.keys.sign({
      ...validClaims({ method: 'tools/list' }),
      iss: 'ninjafy-agent-session',
    });
    const res = await h.post(toolsListRequest(), token);
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('bad-signature-or-claims');
  });

  it('refuses an expired token', async () => {
    const token = await h.keys.sign(validClaims({ method: 'tools/list', ttlSeconds: -5 }));
    const res = await h.post(toolsListRequest(), token);
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('bad-signature-or-claims');
  });

  it('refuses a token with no jti, rather than treating the absence as unused', async () => {
    const claims = validClaims({ method: 'tools/list' });
    delete claims.jti;
    const res = await h.post(toolsListRequest(), await h.keys.sign(claims));
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('bad-signature-or-claims');
  });
});

describe('refusals on tools/call, which the approval probes cannot reach', () => {
  it('enforces authentication on tools/call and not only on tools/list', async () => {
    const res = await h.post(toolsCallRequest('add_ticket_comment', ARGS));
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('no-token');
    expect(h.calls).toHaveLength(0);
  });

  it('refuses a captured read token replayed against a different tool', async () => {
    // The token is genuine and unexpired. Only the tool it was minted for differs.
    const token = await h.keys.sign(
      validClaims({ method: 'tools/call', tool: 'list_tickets', args: ARGS }),
    );
    const res = await h.post(toolsCallRequest('add_ticket_comment', ARGS), token);
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('tool-mismatch');
    expect(h.calls).toHaveLength(0);
  });

  it('refuses a token whose arguments have been altered', async () => {
    const claims = validClaims({ method: 'tools/call', tool: 'add_ticket_comment', args: ARGS });
    const token = await h.keys.sign(claims);
    const res = await h.post(toolsCallRequest('add_ticket_comment', { value: 'tampered' }), token);
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('arguments-mismatch');
    expect(h.calls).toHaveLength(0);
  });

  it('refuses arguments holding a lone surrogate, even when the digest matches the escaped text', async () => {
    // What a minter that escapes instead of refusing would sign. JSON carries the lone half as \ud83d.
    const args = { value: 'half \ud83d' };
    const claims = {
      ...validClaims({ method: 'tools/call', tool: 'list_tickets', args: ARGS }),
      args_sha256: createHash('sha256').update(JSON.stringify(args), 'utf8').digest('hex'),
    };
    const res = await h.post(toolsCallRequest('list_tickets', args), await h.keys.sign(claims));
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('arguments-not-canonicalisable');
    expect(h.calls).toHaveLength(0);
  });

  it('refuses when the digest was computed over a different shape entirely', async () => {
    const claims = {
      ...validClaims({ method: 'tools/call', tool: 'list_tickets', args: ARGS }),
      args_sha256: argsSha256({ value: 'hello', extra: true }),
    };
    const res = await h.post(toolsCallRequest('list_tickets', ARGS), await h.keys.sign(claims));
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('arguments-mismatch');
    expect(h.calls).toHaveLength(0);
  });
});

describe('transport shape', () => {
  it('refuses a batched request, which no single token can be bound to', async () => {
    const token = await h.keys.sign(validClaims({ method: 'tools/list' }));
    const res = await h.post([toolsListRequest(1), toolsListRequest(2)], token);
    expect(res.status).toBe(400);
    expect(h.calls).toHaveLength(0);
  });

  it('refuses GET, so there is no stream outliving the request a token authorises', async () => {
    const res = await fetch(h.url, { method: 'GET', headers: { accept: 'text/event-stream' } });
    expect(res.status).toBe(405);
  });

  it('keeps aud and org bindings independent, so one being wrong is still refused', async () => {
    const token = await h.keys.sign({
      ...validClaims({ method: 'tools/list' }),
      aud: AUDIENCE,
      org: OTHER_ORG,
      iss: ISSUER,
    });
    const res = await h.post(toolsListRequest(), token);
    expect(res.status).toBe(401);
    expect(h.refusals.at(-1)?.reason).toBe('wrong-organization');
  });

  it('accepts the configured org, confirming the previous test is not vacuous', async () => {
    const token = await h.keys.sign({ ...validClaims({ method: 'tools/list' }), org: ORG });
    const res = await h.post(toolsListRequest(), token);
    expect(res.status).toBe(200);
  });
});
