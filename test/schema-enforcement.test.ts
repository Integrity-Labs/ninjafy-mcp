/**
 * What a closed schema does NOT buy you.
 *
 * `additionalProperties: false` is published in `tools/list` and read by
 * Ninjafy and by the approving admin. It is a declaration, and this server
 * does not enforce it: the digest covers whatever arguments were actually
 * sent, so a token minted over an object carrying a forbidden property is
 * perfectly valid and the property reaches the tool.
 *
 * That is worth a test rather than a comment, because the reasonable reading
 * of "closed schema" is that something closes it. Validating arguments is the
 * tool's own job, and this is the test that says so out loud.
 *
 * It doubles as the check that a customer can run this harness against their
 * OWN tools and still get the recording the refusal tests depend on.
 */
import { afterEach, describe, expect, it } from 'vitest';
import type { Tool, ToolResult } from '../src/tools.js';
import { startHarness, toolsCallRequest, validClaims, type Harness } from './harness.js';

let harness: Harness | undefined;
afterEach(async () => {
  await harness?.close();
  harness = undefined;
});

/** Records exactly what it was handed, with a schema that forbids extras. */
function strictTool(seen: Array<Record<string, unknown>>): Tool {
  return {
    definition: {
      name: 'lookup_order',
      title: 'Look up an order',
      description: 'A customer tool with a closed schema.',
      inputSchema: {
        type: 'object',
        properties: { order_id: { type: 'string' } },
        required: ['order_id'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async run(args): Promise<ToolResult> {
      seen.push(args);
      return { content: [{ type: 'text', text: 'ok' }] };
    },
  };
}

describe('a closed inputSchema', () => {
  it('does NOT stop an undeclared argument reaching the tool, so the tool must check', async () => {
    const seen: Array<Record<string, unknown>> = [];
    harness = await startHarness({ tools: [strictTool(seen)] });

    // `smuggled` is forbidden by the schema. The token is minted over the same
    // object that is sent, so the digest matches and verification succeeds.
    const args = { order_id: 'A-1', smuggled: 'arrives anyway' };
    const token = await harness.keys.sign(validClaims({ method: 'tools/call', tool: 'lookup_order', args }));
    const response = await harness.post(toolsCallRequest('lookup_order', args), token);

    expect(response.status).toBe(200);
    expect(seen).toHaveLength(1);
    // The documented, deliberate behaviour: the transport did not filter it.
    expect(seen[0]).toEqual(args);
    expect(seen[0]?.smuggled).toBe('arrives anyway');
  });

  it('still records invocations when the harness runs your own tools', async () => {
    // Without this, swapping in your own surface would silently cost you the
    // "no tool ran" assertion that every refusal test depends on.
    const seen: Array<Record<string, unknown>> = [];
    harness = await startHarness({ tools: [strictTool(seen)] });

    const args = { order_id: 'A-2' };
    const token = await harness.keys.sign(validClaims({ method: 'tools/call', tool: 'lookup_order', args }));
    await harness.post(toolsCallRequest('lookup_order', args), token);

    expect(harness.calls).toEqual([{ name: 'lookup_order', args }]);

    // And a refused call reaches neither the recorder nor the tool.
    harness.calls.length = 0;
    seen.length = 0;
    await harness.post(toolsCallRequest('lookup_order', args)); // no token
    expect(harness.calls).toEqual([]);
    expect(seen).toEqual([]);
  });
});
