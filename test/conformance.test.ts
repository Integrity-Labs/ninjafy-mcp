/**
 * Proves the conformance probes over real HTTP against this reference server.
 *
 * It runs here rather than through the CLI because `config.ts` requires an
 * https key set URL and refuses to boot without one, by design. Relaxing that
 * so a test could boot the binary would weaken the server to test the tester.
 * So the probes are a library, this exercises the library against a real
 * listening socket with a local key set injected, and the CLI is a thin
 * wrapper over the same function.
 *
 * The second test is the one that matters most. A server that refuses
 * everything passes every refusal probe, so the run must report INCONCLUSIVE
 * rather than a clean sheet when a positive control fails.
 */
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { createLocalJWKSet } from 'jose';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { Config } from '../src/config.js';
import { createMcpHttpServer } from '../src/server.js';
import { createDemoTools } from '../src/tools.js';
import { foreignSigner, generateSigningKey, signerFromPrivateJwk, type Signer } from '../conformance/mint.js';
import { runConformance, type ArgsVector } from '../conformance/probes.js';

const AUDIENCE = 'd41f9c08-5b7a-4e62-9f13-8c20a6b4e715';
const ORG = 'org_conformance';
const READ_TOOL = 'list_tickets';
const READ_ARGS = { status: 'open' };

let close: (() => Promise<void>) | undefined;
let url: string;
let sign: Signer;
let signForeign: Signer;

async function startServer(config: Partial<Config> = {}) {
  const generated = await generateSigningKey();
  const keyStore = createLocalJWKSet(generated.publicJwks as Parameters<typeof createLocalJWKSet>[0]);
  sign = await signerFromPrivateJwk(generated.privateJwk, generated.kid);
  signForeign = await foreignSigner();

  const server = createMcpHttpServer({
    config: {
      jwksUrl: new URL('https://auth.ninjafy.test/.well-known/customer-mcp-jwks.json'),
      audience: AUDIENCE,
      organizationId: ORG,
      // The maximum Ninjafy permits. The expired probe is backdated well past
      // it, so a server running at the widest allowance still refuses.
      clockToleranceSeconds: 30,
      port: 0,
      ...config,
    },
    tools: createDemoTools(),
    keyStore,
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`;
  close = () => new Promise<void>((done, fail) => server.close((e) => (e ? fail(e) : done())));
}

async function loadVectors(): Promise<ArgsVector[]> {
  const here = dirname(fileURLToPath(import.meta.url));
  const parsed = JSON.parse(
    await readFile(resolve(here, '..', 'vectors', 'args-sha256.json'), 'utf8'),
  ) as { vectors: ArgsVector[] };
  // The same filter the CLI applies, so the two cannot disagree about which
  // vectors are usable.
  return parsed.vectors.filter(
    (v) => typeof v.args_sha256 === 'string' && typeof v.name === 'string',
  );
}

afterEach(async () => {
  await close?.();
  close = undefined;
});

describe('conformance probes against this server', () => {
  beforeEach(async () => {
    await startServer();
  });

  it('passes every probe, and runs the whole set', async () => {
    const report = await runConformance({
      url,
      sign,
      signForeign,
      audience: AUDIENCE,
      organizationId: ORG,
      readTool: READ_TOOL,
      readArgs: READ_ARGS,
      vectors: await loadVectors(),
    });

    const failed = [...report.controls, ...report.refusals, ...report.protocol, ...report.vectors]
      .filter((r) => r.outcome !== 'pass')
      .map((r) => `${r.name}: expected ${r.expected}, got ${r.observed}`);

    expect(failed.join('\n')).toBe('');
    expect(report.verdict).toBe('pass');

    // A shrinking probe set must not read as a pass, so the counts are pinned.
    expect(report.controls).toHaveLength(2);
    expect(report.refusals).toHaveLength(14);
    expect(report.protocol).toHaveLength(2);
    expect(report.vectors.length).toBeGreaterThan(0);
  });

  it('sends every tools/call to the named read tool and to nothing else', async () => {
    // Reads the request bodies as they go out. Inspecting probe NAMES instead
    // could not fail: a probe aimed at the wrong tool would keep its name.
    const toolsCalled: string[] = [];
    const recording: typeof fetch = async (input, init) => {
      if (typeof init?.body === 'string') {
        try {
          const parsed = JSON.parse(init.body) as { method?: string; params?: { name?: string } };
          if (parsed?.method === 'tools/call') toolsCalled.push(String(parsed.params?.name));
        } catch {
          // Not JSON: the batch probe sends an array, which is covered elsewhere.
        }
      }
      return fetch(input as string, init);
    };

    await runConformance({
      url,
      sign,
      signForeign,
      audience: AUDIENCE,
      organizationId: ORG,
      readTool: READ_TOOL,
      readArgs: READ_ARGS,
      vectors: await loadVectors(),
      fetchImpl: recording,
    });

    expect(toolsCalled.length).toBeGreaterThan(0);
    // A write tool must never be the target, and tool-mismatch must be built
    // from a token naming an absent tool rather than from a real second tool.
    expect([...new Set(toolsCalled)]).toEqual([READ_TOOL]);
  });
});

describe('a server that refuses everything', () => {
  beforeEach(async () => {
    // The audience the probes use is not the audience the server expects, so
    // every token fails, including the correct ones.
    await startServer({ audience: '00000000-0000-4000-8000-000000000000' });
  });

  it('is reported INCONCLUSIVE, not as a column of passing refusals', async () => {
    const report = await runConformance({
      url,
      sign,
      signForeign,
      audience: AUDIENCE,
      organizationId: ORG,
      readTool: READ_TOOL,
      readArgs: READ_ARGS,
      vectors: await loadVectors(),
    });

    expect(report.verdict).toBe('inconclusive');
    expect(report.controls.every((c) => c.outcome === 'fail')).toBe(true);
    // Nothing was run after the controls failed, and nothing is reported as passing.
    expect(report.refusals.every((r) => r.outcome === 'skipped')).toBe(true);
    expect(report.protocol).toEqual([]);
    expect(report.vectors).toEqual([]);
  });
});

describe('a server that does not have the named read tool', () => {
  beforeEach(async () => {
    // The server is entirely healthy. Only the name passed to --read-tool is
    // wrong, which is the likeliest operator mistake there is.
    await startServer();
  });

  it('is INCONCLUSIVE, because a tool that does not exist cannot be a positive control', async () => {
    // Before the isError check, this returned PASS with exit 0: MCP answers an
    // unknown tool with a 200 carrying a result, so a server with NO working
    // tools/call path at all passed every probe in the run.
    const report = await runConformance({
      url,
      sign,
      signForeign,
      audience: AUDIENCE,
      organizationId: ORG,
      readTool: 'definitely_not_a_tool',
      readArgs: {},
      vectors: await loadVectors(),
    });

    expect(report.verdict).toBe('inconclusive');

    const call = report.controls.find((c) => c.name.includes('definitely_not_a_tool'));
    expect(call?.outcome).toBe('fail');
    // The operator has to be able to tell this from a refusal, so the reason
    // names the tool error rather than reporting a bare 200.
    expect(call?.observed).toContain('isError');

    // tools/list is unaffected: the server is fine, the name was not.
    expect(report.controls.find((c) => c.name.includes('tools/list'))?.outcome).toBe('pass');
    // And nothing downstream is reported as having passed.
    expect(report.refusals.every((r) => r.outcome === 'skipped')).toBe(true);
    expect(report.protocol).toEqual([]);
    expect(report.vectors).toEqual([]);
  });
});
