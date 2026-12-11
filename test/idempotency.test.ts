/**
 * A write tool must honour `_meta.idempotencyKey`.
 *
 * Ninjafy may execute an approved write long after it was requested, and an
 * approval that is retried must not act twice. The tool therefore records its
 * result against the key and returns that record on a replay, instead of
 * repeating the effect.
 */
import { describe, expect, it } from 'vitest';
import { createDemoTools } from '../src/tools.js';

describe('the demo write tool', () => {
  it('acts once for a given idempotency key and replays the recorded result', async () => {
    const write = createDemoTools().find((t) => t.definition.name === 'add_ticket_comment')!;
    const args = { ticket_id: 'T-1', comment: 'Replaced the toner.' };

    const first = await write.run(args, { idempotencyKey: 'key-1' });
    const second = await write.run(args, { idempotencyKey: 'key-1' });

    expect(second).toEqual(first);
  });

  it('treats a different key as a different write', async () => {
    const write = createDemoTools().find((t) => t.definition.name === 'add_ticket_comment')!;
    const a = await write.run({ ticket_id: 'T-1', comment: 'one' }, { idempotencyKey: 'key-a' });
    const b = await write.run({ ticket_id: 'T-1', comment: 'two' }, { idempotencyKey: 'key-b' });
    expect(b).not.toEqual(a);
  });

  it('publishes a closed schema for every tool, so approved arguments are the only arguments', () => {
    for (const tool of createDemoTools()) {
      expect(tool.definition.inputSchema.additionalProperties).toBe(false);
    }
  });

  it('annotates the read tool read-only and the write tool not read-only', () => {
    const tools = createDemoTools();
    expect(tools.find((t) => t.definition.name === 'list_tickets')!.definition.annotations.readOnlyHint).toBe(true);
    expect(tools.find((t) => t.definition.name === 'add_ticket_comment')!.definition.annotations.readOnlyHint).toBe(false);
  });
});
