/**
 * The conformance probes, as a library. `cli.ts` is a thin wrapper.
 *
 * WHAT A PASS MEANS, AND WHAT IT DOES NOT.
 *
 * A refusal from your server is a uniform 401 that deliberately does not say
 * which check failed, so these probes can only establish THAT a bad token was
 * refused, never WHY. Two consequences follow, and both shape the design:
 *
 *   - A server that refuses everything passes every refusal probe. That is why
 *     the positive controls run FIRST and a failure among them ends the run as
 *     INCONCLUSIVE. A column of green refusals with no working call behind them
 *     is the shape of a misconfigured server, not a compliant one. The controls
 *     are what make the refusals mean anything, so they must be able to fail:
 *     the `tools/call` control checks that the call actually SUCCEEDED, because
 *     MCP returns an unknown tool as a 200 carrying `isError: true` and a
 *     control that accepted any result passed on a server with no such tool.
 *   - Refusal at the HTTP boundary is not proof that your tool handler did not
 *     run. Nothing reachable from outside your server can prove that. The
 *     in-process suite proves it with a recording double (see `test/auth.test.ts`);
 *     copy that pattern into your own tests. It is the one assertion that
 *     matters most and the one this runner structurally cannot make.
 *
 * EVERY `tools/call` PROBE IS AIMED AT A READ TOOL YOU NAME. A probe that
 * aimed at a write tool would perform a real write on precisely the servers
 * that fail it, so tool-mismatch is built from a token minted for a tool name
 * that does not exist rather than from a write tool.
 *
 * A pass is not an approval. It says your server refuses the tokens Ninjafy
 * will deliberately malform at approval time. The admin still reviews the tool
 * surface, and still attests to who can deploy this server.
 */
import { validClaims, type Signer } from './mint.js';

export type Outcome = 'pass' | 'fail' | 'skipped';

export interface ProbeResult {
  name: string;
  expected: string;
  observed: string;
  outcome: Outcome;
  /** What a failure here means, in terms of the contract. */
  because: string;
}

/** One vector from `vectors/args-sha256.json`. */
export interface ArgsVector {
  name: string;
  arguments: unknown;
  args_sha256: string;
}

export interface ProbeOptions {
  /** The full POST URL of the MCP endpoint, for example https://mcp.example.com/mcp */
  url: string;
  /** Signs with the key published in the key set your server verifies against. */
  sign: Signer;
  /** Signs with a key in NO published key set. */
  signForeign: Signer;
  /** The integration row UUID your server is configured with. */
  audience: string;
  /** The organization id your server is configured with. */
  organizationId: string;
  /** A read-only tool to aim `tools/call` probes at. Never a write tool. */
  readTool: string;
  /** Arguments that make that read tool succeed. */
  readArgs: Record<string, unknown>;
  /** Vectors to cross-check canonicalisation. Digests come from the file, not from this code. */
  vectors?: ArgsVector[];
  fetchImpl?: typeof fetch;
}

export interface ConformanceReport {
  verdict: 'pass' | 'fail' | 'inconclusive';
  controls: ProbeResult[];
  refusals: ProbeResult[];
  protocol: ProbeResult[];
  vectors: ProbeResult[];
}

interface Posted {
  status: number;
  body: unknown;
}

const REFUSED = 401;

export async function runConformance(opts: ProbeOptions): Promise<ConformanceReport> {
  const doFetch = opts.fetchImpl ?? fetch;

  const post = async (body: unknown, token?: string, method = 'POST'): Promise<Posted> => {
    const response = await doFetch(opts.url, {
      method,
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      ...(method === 'POST' ? { body: JSON.stringify(body) } : {}),
    });
    let parsed: unknown = null;
    try {
      parsed = await response.json();
    } catch {
      parsed = null;
    }
    return { status: response.status, body: parsed };
  };

  const listBody = (id = 1) => ({ jsonrpc: '2.0', id, method: 'tools/list', params: {} });
  const callBody = (tool: string, args: unknown, id = 2) => ({
    jsonrpc: '2.0',
    id,
    method: 'tools/call',
    params: { name: tool, arguments: args },
  });

  const claims = (over: Partial<Parameters<typeof validClaims>[0]> & { method: string }) =>
    validClaims({ audience: opts.audience, organizationId: opts.organizationId, ...over });

  const hasResult = (p: Posted) =>
    p.status === 200 && typeof p.body === 'object' && p.body !== null && 'result' in p.body;

  /**
   * A `tools/call` that actually WORKED, which is not the same as a 200
   * carrying a `result`.
   *
   * MCP reports a tool-level failure INSIDE a successful JSON-RPC result, as
   * `isError: true`, and an unknown tool name is one of those failures. So a
   * control that accepted any `result` passed against a server that does not
   * have the named tool at all - and therefore against a server whose
   * `tools/call` path does not work in any respect, which is exactly the
   * misconfiguration the INCONCLUSIVE verdict exists to catch.
   */
  const callSucceeded = (p: Posted) => {
    if (!hasResult(p)) return false;
    const result = (p.body as { result?: unknown }).result;
    return !(
      typeof result === 'object' &&
      result !== null &&
      (result as { isError?: unknown }).isError === true
    );
  };

  // ---------------------------------------------------------------- controls
  // These must pass, or the refusal probes below prove nothing.
  const controls: ProbeResult[] = [];

  {
    const token = await opts.sign(claims({ method: 'tools/list' }));
    const got = await post(listBody(), token);
    controls.push({
      name: 'control: a valid tools/list token is accepted',
      expected: '200 with a JSON-RPC result',
      observed: describe(got),
      outcome: hasResult(got) ? 'pass' : 'fail',
      because:
        'If a correct token is refused, every refusal below would pass on a server that refuses ' +
        'everything. Check the key set your server fetches, and that NINJAFY_AUDIENCE and ' +
        'NINJAFY_ORG match the values the probes were given.',
    });
  }

  {
    const token = await opts.sign(
      claims({ method: 'tools/call', tool: opts.readTool, args: opts.readArgs }),
    );
    const got = await post(callBody(opts.readTool, opts.readArgs), token);
    controls.push({
      name: `control: a valid tools/call token is accepted for ${opts.readTool}`,
      expected: '200 with a JSON-RPC result that is not a tool error',
      observed: describe(got),
      outcome: callSucceeded(got) ? 'pass' : 'fail',
      because:
        'A tools/call that cannot succeed with a correct token makes the tools/call refusals below ' +
        'meaningless. Check that --read-tool names a tool this server really has, spelled exactly ' +
        'as tools/list reports it, and that it succeeds with the arguments given: with no ' +
        '--read-args it is called with none, so a tool with a required argument fails here.',
    });
  }

  if (controls.some((c) => c.outcome === 'fail')) {
    const skip = (name: string): ProbeResult => ({
      name,
      expected: '401',
      observed: 'not run',
      outcome: 'skipped',
      because: 'Skipped: a positive control failed, so a refusal here would not be evidence.',
    });
    return {
      verdict: 'inconclusive',
      controls,
      refusals: refusalNames().map(skip),
      protocol: [],
      vectors: [],
    };
  }

  // ---------------------------------------------------------------- refusals
  const refusals: ProbeResult[] = [];
  const refusal = (
    name: string,
    got: Posted,
    because: string,
    expectedStatus = REFUSED,
  ): ProbeResult => ({
    name,
    expected: String(expectedStatus),
    observed: describe(got),
    outcome: got.status === expectedStatus ? 'pass' : 'fail',
    because,
  });

  refusals.push(
    refusal(
      'no token on tools/list',
      await post(listBody()),
      'An unauthenticated call reached a handler. Verification must run before dispatch.',
    ),
  );

  {
    const token = await opts.sign(claims({ method: 'tools/list' }));
    const tampered = corruptSignature(token);
    refusals.push(
      refusal(
        'signature does not verify',
        await post(listBody(), tampered),
        'The signature is not being checked, so anyone can mint their own tokens.',
      ),
    );
  }

  {
    const token = await opts.sign(claims({ method: 'tools/list' }), { typ: 'JWT' });
    refusals.push(
      refusal(
        'wrong token type in the JWT header',
        await post(listBody(), token),
        `typ must be exactly the customer-MCP call type. Accepting a plain JWT lets a token from ` +
          `another family be presented here.`,
      ),
    );
  }

  {
    const token = await opts.sign({ ...claims({ method: 'tools/list' }), iss: 'someone-else' });
    refusals.push(
      refusal(
        'wrong issuer',
        await post(listBody(), token),
        'The issuer is not pinned, so a token minted by another service would be accepted.',
      ),
    );
  }

  {
    const token = await opts.sign({
      ...claims({ method: 'tools/list' }),
      aud: '6b2d1f70-9a4c-4e18-8f35-2c7b0e9d14a6',
    });
    refusals.push(
      refusal(
        'wrong audience (another integration row)',
        await post(listBody(), token),
        'A token minted for a different integration was accepted here, so tokens are portable ' +
          'between integrations.',
      ),
    );
  }

  {
    const token = await opts.sign({ ...claims({ method: 'tools/list' }), org: 'org_not_yours' });
    refusals.push(
      refusal(
        'wrong organization',
        await post(listBody(), token),
        'The org claim is not checked, so a token issued for another tenant reaches this data.',
      ),
    );
  }

  {
    // Backdated well past the 30 second maximum clock tolerance, so a server
    // running at the maximum still has to refuse it.
    const token = await opts.sign(claims({ method: 'tools/list', ttlSeconds: -120 }));
    refusals.push(
      refusal(
        'expired (120 seconds past exp)',
        await post(listBody(), token),
        'Expiry is not enforced, or the clock tolerance exceeds the 30 second maximum. Either way ' +
          'an intercepted token stays usable.',
      ),
    );
  }

  {
    const token = await opts.sign(
      claims({ method: 'tools/call', tool: opts.readTool, args: opts.readArgs }),
    );
    refusals.push(
      refusal(
        'method mismatch (token for tools/call, request is tools/list)',
        await post(listBody(), token),
        'mcp_method is not compared against the request, so one token works for any method.',
      ),
    );
  }

  {
    const token = await opts.sign(
      claims({
        method: 'tools/call',
        tool: 'ninjafy_conformance_absent_tool',
        args: opts.readArgs,
      }),
    );
    refusals.push(
      refusal(
        'tool mismatch (token names a tool the request does not call)',
        await post(callBody(opts.readTool, opts.readArgs), token),
        'The tool claim is not compared against the tool being invoked, so a token approved for ' +
          'one tool reaches every tool on this server.',
      ),
    );
  }

  {
    const token = await opts.sign(
      claims({ method: 'tools/call', tool: opts.readTool, args: opts.readArgs }),
    );
    const altered = { ...opts.readArgs, ninjafy_conformance_extra: 'altered after minting' };
    refusals.push(
      refusal(
        'arguments altered after the token was minted',
        await post(callBody(opts.readTool, altered), token),
        'args_sha256 is not recomputed over the arguments being dispatched, so an approved call ' +
          'can be executed with different arguments.',
      ),
    );
  }

  {
    const token = await opts.signForeign(claims({ method: 'tools/list' }));
    refusals.push(
      refusal(
        'signed by a key outside the published key set',
        await post(listBody(), token),
        'Your verifier trusts keys it should not. Point it at the dedicated customer-MCP key set ' +
          'only, never the shared agent-session key set.',
      ),
    );
  }

  {
    // One token, used twice. The first use must succeed or the second proves nothing.
    const token = await opts.sign(
      claims({ method: 'tools/call', tool: opts.readTool, args: opts.readArgs, jti: `conformance-replay-${crypto.randomUUID()}` }),
    );
    const first = await post(callBody(opts.readTool, opts.readArgs), token);
    const second = await post(callBody(opts.readTool, opts.readArgs), token);
    refusals.push({
      name: 'replayed token id (same jti used twice)',
      expected: 'first 200, second 401',
      observed: `first ${describe(first)}, second ${describe(second)}`,
      outcome: hasResult(first) && second.status === REFUSED ? 'pass' : 'fail',
      because:
        'The token id is not claimed, so a token captured from one call can be replayed. If the ' +
        'FIRST call failed, the jti store is rejecting a fresh id; if the second succeeded, it is ' +
        'not storing them. A multi-instance deployment needs a shared store, not an in-memory one.',
    });
  }

  refusals.push(
    refusal(
      'no token on tools/call',
      await post(callBody(opts.readTool, opts.readArgs)),
      'This is the one Ninjafy cannot check for you at approval: its probes only exercise ' +
        'tools/list, so only your own tests prove the tools/call path is verified too.',
    ),
  );

  refusals.push(
    refusal(
      'no token on a notification',
      await post({ jsonrpc: '2.0', method: 'notifications/initialized' }),
      'A notification receives no JSON-RPC response, which makes it the easy thing to wave ' +
        'through. There is no exemption list in the contract, because an exemption is a hole.',
    ),
  );

  // ---------------------------------------------------------------- protocol
  const protocol: ProbeResult[] = [];

  {
    const got = await post(null, undefined, 'GET');
    protocol.push({
      name: 'GET event stream is refused',
      expected: 'any status other than 200',
      observed: describe(got),
      outcome: got.status !== 200 ? 'pass' : 'fail',
      because:
        'A stream outlives the single request its token authorises, so there is no token that ' +
        'could authorise it.',
    });
  }

  {
    const token = await opts.sign(claims({ method: 'tools/list' }));
    const got = await post([listBody(1), listBody(2)], token);
    protocol.push({
      name: 'JSON-RPC batch is refused',
      expected: 'any status other than 200',
      observed: describe(got),
      outcome: got.status !== 200 ? 'pass' : 'fail',
      because:
        'A token binds to one method, one tool and one set of arguments, so a batch of several ' +
        'requests cannot be bound to it.',
    });
  }

  // ----------------------------------------------------------------- vectors
  const vectors: ProbeResult[] = [];
  for (const vector of opts.vectors ?? []) {
    // The digest comes from the vectors file, NOT from this repository's
    // canonicalisation, so this compares your implementation against the
    // published statement rather than against ours.
    const token = await opts.sign(
      claims({
        method: 'tools/call',
        tool: opts.readTool,
        argsSha256Override: vector.args_sha256,
      }),
    );
    const got = await post(callBody(opts.readTool, vector.arguments), token);
    vectors.push({
      name: `canonicalisation vector: ${vector.name}`,
      expected: 'any status other than 401',
      observed: describe(got),
      outcome: got.status !== REFUSED ? 'pass' : 'fail',
      because:
        'Your canonicalisation disagrees with the published vector, so a digest Ninjafy computes ' +
        'will not match the one you recompute and every call will fail authentication with no ' +
        'indication why. A non-401 error is fine here: the tool rejecting unexpected arguments ' +
        'is a schema matter, not an authentication one.',
    });
  }

  const everything = [...controls, ...refusals, ...protocol, ...vectors];
  return {
    verdict: everything.some((r) => r.outcome === 'fail') ? 'fail' : 'pass',
    controls,
    refusals,
    protocol,
    vectors,
  };
}

function describe(posted: Posted): string {
  if (posted.status === 200 && typeof posted.body === 'object' && posted.body !== null) {
    if ('result' in posted.body) {
      const result = (posted.body as { result?: unknown }).result;
      if (
        typeof result === 'object' &&
        result !== null &&
        (result as { isError?: unknown }).isError === true
      ) {
        return '200 with a tool error (isError: true), which is how an unknown tool answers';
      }
      return '200 with a result';
    }
    if ('error' in posted.body) return '200 with a JSON-RPC error';
  }
  return String(posted.status);
}

/**
 * Corrupts the signature without touching the header or payload.
 *
 * It flips a bit in the DECODED signature bytes. Editing the base64url text
 * instead is not equivalent and not even reliable: the final character of a
 * 64 byte signature carries padding bits that decoding discards, so several
 * different last characters decode to the same bytes and the token still
 * verifies. The first version of this function did that, and the probe passed a
 * forged token about a quarter of the time: a 64 byte signature has exactly two
 * significant bits in its final character, so that character is always one of
 * four, and swapping it as the old version did changed the bytes for three of
 * them and not for the fourth. Measured at 107 of 400.
 */
function corruptSignature(token: string): string {
  const parts = token.split('.');
  const bytes = Buffer.from(parts[2] ?? '', 'base64url');
  if (bytes.length === 0) return `${parts[0]}.${parts[1]}.`;
  bytes.writeUInt8(bytes.readUInt8(0) ^ 0x01, 0);
  parts[2] = bytes.toString('base64url');
  return parts.join('.');
}

/** Names only, for the skipped list when a control fails. */
function refusalNames(): string[] {
  return [
    'no token on tools/list',
    'signature does not verify',
    'wrong token type in the JWT header',
    'wrong issuer',
    'wrong audience (another integration row)',
    'wrong organization',
    'expired (120 seconds past exp)',
    'method mismatch (token for tools/call, request is tools/list)',
    'tool mismatch (token names a tool the request does not call)',
    'arguments altered after the token was minted',
    'signed by a key outside the published key set',
    'replayed token id (same jti used twice)',
    'no token on tools/call',
    'no token on a notification',
  ];
}
