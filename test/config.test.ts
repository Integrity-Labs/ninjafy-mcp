/**
 * Boot-time refusals. Each of these would otherwise be a server that runs and
 * accepts things it cannot verify, which is worse than a server that will not
 * start.
 */
import { describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';

const COMPLETE = {
  NINJAFY_JWKS_URL: 'https://auth.ninjafy.test/.well-known/customer-mcp-jwks.json',
  NINJAFY_AUDIENCE: '3f1c8a52-6b4e-4a7d-9c21-0d5e8b7a4f93',
  NINJAFY_ORG: 'org_8f21c4',
} as NodeJS.ProcessEnv;

describe('configuration fails closed', () => {
  it('accepts a complete configuration, so the refusals below are not vacuous', () => {
    const config = loadConfig({ ...COMPLETE });
    expect(config.audience).toBe(COMPLETE.NINJAFY_AUDIENCE);
    expect(config.clockToleranceSeconds).toBe(0);
  });

  it.each(['NINJAFY_JWKS_URL', 'NINJAFY_AUDIENCE', 'NINJAFY_ORG'])(
    'refuses to start without %s',
    (missing) => {
      const env = { ...COMPLETE };
      delete env[missing];
      expect(() => loadConfig(env)).toThrow(new RegExp(`${missing} is required`));
    },
  );

  it('refuses a key set URL that is not the dedicated customer-MCP one', () => {
    // The shared key set serves a different token family. A verifier pointed
    // at it accepts any key in it.
    expect(() =>
      loadConfig({ ...COMPLETE, NINJAFY_JWKS_URL: 'https://auth.ninjafy.test/.well-known/jwks.json' }),
    ).toThrow(/dedicated customer-MCP key set/);
  });

  it('refuses a key set URL that is not https', () => {
    expect(() =>
      loadConfig({ ...COMPLETE, NINJAFY_JWKS_URL: 'http://auth.ninjafy.test/.well-known/customer-mcp-jwks.json' }),
    ).toThrow(/must be https/);
  });

  it('refuses a short name where the integration row UUID is required', () => {
    expect(() => loadConfig({ ...COMPLETE, NINJAFY_AUDIENCE: 'my-crm' })).toThrow(/row UUID/);
  });

  it('refuses a clock tolerance wider than Ninjafy allows', () => {
    expect(() => loadConfig({ ...COMPLETE, NINJAFY_CLOCK_TOLERANCE_SECONDS: '31' })).toThrow(/at most 30/);
    expect(loadConfig({ ...COMPLETE, NINJAFY_CLOCK_TOLERANCE_SECONDS: '30' }).clockToleranceSeconds).toBe(30);
  });
});
