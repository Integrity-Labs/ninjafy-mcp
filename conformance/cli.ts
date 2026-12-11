/**
 * Conformance runner, command line.
 *
 * Two steps, because your server reads its key set from an https URL that it
 * resolves at boot and will not start without:
 *
 *   1. `keygen` produces a throwaway ES256 key pair. Serve the public half,
 *      verbatim, at an https URL whose path ends in /customer-mcp-jwks.json,
 *      and point NINJAFY_JWKS_URL at it. Keep the private half away from the
 *      server.
 *   2. `probe` mints tokens with the private half and reports what your server
 *      did with each one.
 *
 * The same `probe` command is the shape Ninjafy's own approval-time check
 * takes, with the real signing key in place of the generated one. That is the
 * point of this being a library with a thin wrapper rather than a test: the
 * probes have two consumers and must not be written twice.
 *
 * THE GENERATED KEY SET MUST NEVER BACK A DEPLOYMENT NINJAFY IS EXPECTED TO
 * CALL. Its private half sits in a file on your disk; publish the pair against
 * a live server and anyone who reads that file can mint tokens it accepts.
 * Generate, test, then switch the server back to Ninjafy's key set.
 *
 * Exit codes: 0 every probe passed, 1 at least one failed, 2 the run proved
 * nothing (a positive control failed, or the arguments were unusable).
 */
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { JWK } from 'jose';
import { foreignSigner, generateSigningKey, signerFromPrivateJwk, validClaims } from './mint.js';
import { runConformance, type ArgsVector, type ProbeResult } from './probes.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const DEFAULT_KEY_DIR = 'conformance-keys';

function flag(argv: string[], name: string): string | undefined {
  const index = argv.indexOf(`--${name}`);
  if (index === -1) return undefined;
  return argv[index + 1];
}

function has(argv: string[], name: string): boolean {
  return argv.includes(`--${name}`);
}

async function keygen(argv: string[]): Promise<number> {
  const outDir = resolve(flag(argv, 'out') ?? DEFAULT_KEY_DIR);
  const generated = await generateSigningKey();
  await mkdir(outDir, { recursive: true });
  const jwksPath = join(outDir, 'jwks.json');
  const privatePath = join(outDir, 'private-jwk.json');
  await writeFile(jwksPath, `${JSON.stringify(generated.publicJwks, null, 2)}\n`, 'utf8');
  await writeFile(privatePath, `${JSON.stringify(generated.privateJwk, null, 2)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });

  process.stdout.write(
    [
      '',
      'Generated a throwaway ES256 key pair for conformance testing.',
      '',
      `  publish this     ${jwksPath}`,
      `  keep this secret ${privatePath}`,
      '',
      'Next:',
      '  1. Serve the public key set at an https URL ending in /customer-mcp-jwks.json',
      '     and set NINJAFY_JWKS_URL to it.',
      '  2. Start your server with NINJAFY_AUDIENCE and NINJAFY_ORG set to the values you',
      '     will pass to `probe`. Any UUID works while you develop, since you are minting',
      '     these tokens yourself. Generate one with:',
      '',
      `         node -e 'console.log(crypto.randomUUID())'`,
      '',
      '     The audience is matched as an exact string, so reuse that same value on both',
      '     sides. Note macOS `uuidgen` prints UPPERCASE and will not match a lowercase one.',
      '  3. Run the probe:',
      '',
      '       npm run conformance -- probe \\',
      `         --url https://your-server.example.com/mcp \\`,
      `         --key ${privatePath} \\`,
      '         --aud "$NINJAFY_AUDIENCE" --org "$NINJAFY_ORG" \\',
      '         --read-tool <a read-only tool name>',
      '',
      'This key set is for testing only. Switch NINJAFY_JWKS_URL back to Ninjafy before',
      'the server is one Ninjafy is expected to call.',
      '',
    ].join('\n'),
  );
  return 0;
}

async function loadVectors(): Promise<ArgsVector[]> {
  // Digests come from the published file, never from this repository's code.
  const path = resolve(HERE, '..', 'vectors', 'args-sha256.json');
  const parsed = JSON.parse(await readFile(path, 'utf8')) as { vectors?: ArgsVector[] };
  return (parsed.vectors ?? []).filter(
    (v) => typeof v.args_sha256 === 'string' && typeof v.name === 'string',
  );
}

async function probe(argv: string[]): Promise<number> {
  const url = flag(argv, 'url');
  const keyPath = flag(argv, 'key');
  const audience = flag(argv, 'aud');
  const organizationId = flag(argv, 'org');
  const readTool = flag(argv, 'read-tool');
  const readArgsRaw = flag(argv, 'read-args');

  if (!url || !keyPath || !audience || !organizationId) {
    process.stderr.write('probe needs --url, --key, --aud and --org. See --help.\n');
    return 2;
  }

  let readArgs: Record<string, unknown> = {};
  if (readArgsRaw) {
    try {
      readArgs = JSON.parse(readArgsRaw) as Record<string, unknown>;
    } catch {
      process.stderr.write('--read-args must be a JSON object.\n');
      return 2;
    }
  }

  const privateJwk = JSON.parse(await readFile(resolve(keyPath), 'utf8')) as JWK;
  const sign = await signerFromPrivateJwk(privateJwk, String(privateJwk.kid ?? 'conformance-1'));
  const signForeign = await foreignSigner();

  if (!readTool) {
    return listReadOnlyCandidates({ url, sign, audience, organizationId });
  }

  const report = await runConformance({
    url,
    sign,
    signForeign,
    audience,
    organizationId,
    readTool,
    readArgs,
    vectors: has(argv, 'no-vectors') ? [] : await loadVectors(),
  });

  const section = (title: string, results: ProbeResult[]) => {
    if (results.length === 0) return;
    process.stdout.write(`\n${title}\n`);
    for (const r of results) {
      const mark = r.outcome === 'pass' ? 'PASS' : r.outcome === 'skipped' ? 'SKIP' : 'FAIL';
      process.stdout.write(`  ${mark}  ${r.name}\n`);
      if (r.outcome === 'fail') {
        process.stdout.write(`        expected ${r.expected}, got ${r.observed}\n`);
        process.stdout.write(`        ${r.because}\n`);
      }
    }
  };

  section('Positive controls', report.controls);
  section('Refusals', report.refusals);
  section('Protocol', report.protocol);
  section('Canonicalisation vectors', report.vectors);

  process.stdout.write(`\nVerdict: ${report.verdict.toUpperCase()}\n`);
  if (report.verdict === 'inconclusive') {
    process.stdout.write(
      'A positive control failed, so nothing below it was run. Fix the control first: refusals\n' +
        'on a server that refuses everything are not evidence of anything.\n',
    );
    return 2;
  }
  if (report.verdict === 'pass') {
    process.stdout.write(
      'Every probe passed. This is not an approval: it says your server refuses the tokens that\n' +
        'are deliberately malformed. It cannot show that a refused call did not reach your tool\n' +
        'handler, which only your own tests can do, and it does not review your tool surface.\n',
    );
  }
  return report.verdict === 'pass' ? 0 : 1;
}

/** With no --read-tool, show what the server declares read-only and stop. */
async function listReadOnlyCandidates(opts: {
  url: string;
  sign: Awaited<ReturnType<typeof signerFromPrivateJwk>>;
  audience: string;
  organizationId: string;
}): Promise<number> {
  const token = await opts.sign(
    validClaims({
      method: 'tools/list',
      audience: opts.audience,
      organizationId: opts.organizationId,
    }),
  );
  const response = await fetch(opts.url, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
  });
  if (response.status !== 200) {
    process.stderr.write(
      `Could not list tools: the server answered ${response.status}. Check --aud, --org and the\n` +
        `key set the server is verifying against before anything else.\n`,
    );
    return 2;
  }
  const body = (await response.json()) as {
    result?: { tools?: Array<{ name: string; annotations?: { readOnlyHint?: boolean } }> };
  };
  const tools = body.result?.tools ?? [];
  const readOnly = tools.filter((t) => t.annotations?.readOnlyHint === true).map((t) => t.name);

  process.stderr.write(
    [
      '',
      '--read-tool is required, and it is not inferred.',
      '',
      'readOnlyHint is something a tool DECLARES about itself, not something anyone verified, so',
      'picking one automatically could aim every probe at a tool that writes. Name it yourself.',
      '',
      readOnly.length > 0
        ? `Tools declaring readOnlyHint: ${readOnly.join(', ')}`
        : 'No tool on this server declares readOnlyHint, so there is nothing safe to probe with.',
      '',
    ].join('\n'),
  );
  return 2;
}

function usage(): void {
  process.stdout.write(
    [
      '',
      'Conformance runner for a customer-hosted Ninjafy MCP server.',
      '',
      '  npm run conformance -- keygen [--out <dir>]',
      '  npm run conformance -- probe --url <url> --key <private-jwk.json> \\',
      '      --aud <uuid> --org <id> --read-tool <name> [--read-args <json>] [--no-vectors]',
      '',
      'Exit codes: 0 all passed, 1 a probe failed, 2 the run proved nothing.',
      '',
    ].join('\n'),
  );
}

const [command, ...rest] = process.argv.slice(2);
let code: number;
switch (command) {
  case 'keygen':
    code = await keygen(rest);
    break;
  case 'probe':
    code = await probe(rest);
    break;
  default:
    usage();
    code = command === undefined || command === '--help' ? 0 : 2;
}
process.exit(code);
