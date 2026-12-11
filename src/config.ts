/**
 * Configuration, resolved once at boot.
 *
 * THERE IS NO WAY TO TURN AUTHENTICATION OFF. Every value this server needs to
 * verify a Ninjafy token is required, has no default, and is read exactly once
 * at startup. A missing or malformed value stops the process before it
 * listens, so the failure is a crash on deploy rather than a server that is
 * quietly accepting anything.
 *
 * There is deliberately no `DISABLE_AUTH` or `DEV_MODE` escape hatch. A switch
 * that disables verification is the switch that eventually ships enabled.
 */

/** The largest clock skew allowance Ninjafy permits when checking `exp`. */
const MAX_CLOCK_TOLERANCE_SECONDS = 30;

export interface Config {
  /** Ninjafy's DEDICATED customer-MCP key set. Never the shared key set. */
  jwksUrl: URL;
  /** The integration's row UUID, issued by Ninjafy. No approval screen serves it yet. */
  audience: string;
  /** The owning organization's Ninjafy id. No approval screen serves it yet. */
  organizationId: string;
  /** Seconds of clock skew allowed when checking `exp`. At most 30. */
  clockToleranceSeconds: number;
  port: number;
}

function required(name: string): string {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') {
    throw new Error(
      `${name} is required and has no default. This server cannot verify Ninjafy tokens without it, ` +
        `and it will not start without verification.`,
    );
  }
  return raw.trim();
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const previous = process.env;
  process.env = env;
  try {
    const jwksRaw = required('NINJAFY_JWKS_URL');
    let jwksUrl: URL;
    try {
      jwksUrl = new URL(jwksRaw);
    } catch {
      throw new Error(`NINJAFY_JWKS_URL is not a URL: ${jwksRaw}`);
    }
    if (jwksUrl.protocol !== 'https:') {
      throw new Error(`NINJAFY_JWKS_URL must be https, got ${jwksUrl.protocol}`);
    }
    // The shared agent-session key set must never be used to verify these
    // tokens: it carries keys minted for a different purpose, and a verifier
    // pointed at it accepts any key in it.
    if (!jwksUrl.pathname.endsWith('/customer-mcp-jwks.json')) {
      throw new Error(
        `NINJAFY_JWKS_URL must be the dedicated customer-MCP key set, whose path ends in ` +
          `/customer-mcp-jwks.json. Got ${jwksUrl.pathname}. The shared key set serves a different ` +
          `token family and must not be used here.`,
      );
    }

    const audience = required('NINJAFY_AUDIENCE');
    if (!UUID_RE.test(audience)) {
      throw new Error(
        `NINJAFY_AUDIENCE must be the integration row UUID Ninjafy issues for this ` +
          `integration, not a short name. Got ${JSON.stringify(audience)}.`,
      );
    }

    const organizationId = required('NINJAFY_ORG');

    const toleranceRaw = process.env.NINJAFY_CLOCK_TOLERANCE_SECONDS?.trim();
    const clockToleranceSeconds = toleranceRaw ? Number(toleranceRaw) : 0;
    if (!Number.isInteger(clockToleranceSeconds) || clockToleranceSeconds < 0) {
      throw new Error(`NINJAFY_CLOCK_TOLERANCE_SECONDS must be a non-negative integer`);
    }
    if (clockToleranceSeconds > MAX_CLOCK_TOLERANCE_SECONDS) {
      throw new Error(
        `NINJAFY_CLOCK_TOLERANCE_SECONDS must be at most ${MAX_CLOCK_TOLERANCE_SECONDS}. A wider ` +
          `window extends how long a token stays replayable.`,
      );
    }

    const portRaw = process.env.PORT?.trim();
    const port = portRaw ? Number(portRaw) : 8080;
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`PORT must be a valid port number`);
    }

    return { jwksUrl, audience, organizationId, clockToleranceSeconds, port };
  } finally {
    process.env = previous;
  }
}
