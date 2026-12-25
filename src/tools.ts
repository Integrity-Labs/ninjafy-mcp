/**
 * The tool surface.
 *
 * Four rules Ninjafy checks at approval, and one it cannot check:
 *
 *   - CLOSED SCHEMAS. Every `inputSchema` sets `additionalProperties: false`.
 *     An open schema means the arguments a human approved are not the only
 *     arguments the tool can receive.
 *   - TOOLS ONLY. No resources, prompts, sampling or elicitation. A server
 *     that can initiate requests back to the client is refused.
 *   - STABLE NAMES. A renamed tool is a new tool and needs approving again, so
 *     treat these names as part of your published interface.
 *   - HONEST ANNOTATIONS. `readOnlyHint` and `destructiveHint` inform the
 *     reviewing admin. They do not decide anything on their own.
 *
 * The rule nobody can check for you: the tier a tool is approved at describes
 * what the tool DECLARES. Giving a tool approved as a read a write side effect
 * defeats the entire approval, and no check from Ninjafy would see it.
 *
 * AND THE HALF A CLOSED SCHEMA DOES NOT BUY YOU. `additionalProperties: false`
 * is a DECLARATION, published in `tools/list`. Nothing in this server enforces
 * it: an argument object carrying a property the schema forbids is verified
 * (the digest covers whatever was actually sent) and dispatched, and your
 * `run` receives the extra property. The schema tells Ninjafy and the
 * approving admin what the tool accepts; validating that the arguments match
 * it is YOUR tool's job, before it acts on them. Treat `args` as untrusted
 * input that merely arrived with a valid token.
 */

/** A JSON Schema object, as published in `tools/list`. */
export interface ToolInputSchema {
  type: 'object';
  properties: Record<string, unknown>;
  required?: string[];
  additionalProperties: false;
}

export interface ToolDefinition {
  name: string;
  title: string;
  description: string;
  inputSchema: ToolInputSchema;
  annotations: {
    readOnlyHint: boolean;
    destructiveHint: boolean;
    idempotentHint?: boolean;
  };
}

export interface ToolCallMeta {
  /**
   * Ninjafy sends this on write calls, at `params._meta.idempotencyKey`: beside the
   * arguments, so it isn't covered by `args_sha256`. An approved call may execute long after
   * it was requested, and a retried approval must not act twice, so a write
   * tool must return the recorded result rather than repeating the effect.
   */
  idempotencyKey?: string;
}

export interface ToolResult {
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
  /** MCP permits further result fields, such as structured content. */
  [key: string]: unknown;
}

export interface Tool {
  definition: ToolDefinition;
  run(args: Record<string, unknown>, meta: ToolCallMeta): Promise<ToolResult>;
}

/** A tool must return within this long. Longer work returns a job handle. */
export const TOOL_TIMEOUT_MS = 20_000;
/** Results are bounded. Anything larger returns a reference, not the payload. */
export const MAX_RESULT_CHARS = 32_000;

export function boundedText(text: string): ToolResult {
  if (text.length <= MAX_RESULT_CHARS) {
    return { content: [{ type: 'text', text }] };
  }
  return {
    content: [
      {
        type: 'text',
        text:
          `${text.slice(0, MAX_RESULT_CHARS)}\n\n[truncated at ${MAX_RESULT_CHARS} characters. ` +
          `Return a reference or a job handle for results this large.]`,
      },
    ],
  };
}

/**
 * Two demo tools, one of each kind.
 *
 * Replace these with your own. The shape is the point: a read that is honestly
 * annotated read-only, and a write that honours an idempotency key.
 */
export function createDemoTools(): Tool[] {
  const tickets = new Map<string, { id: string; title: string; status: string }>([
    ['T-1', { id: 'T-1', title: 'Printer on level 3 is offline', status: 'open' }],
    ['T-2', { id: 'T-2', title: 'New starter needs a laptop', status: 'closed' }],
  ]);

  // Replayed writes answer from here instead of acting again.
  const completedWrites = new Map<string, ToolResult>();

  return [
    {
      definition: {
        name: 'list_tickets',
        title: 'List tickets',
        description:
          'List tickets in the internal tracker, optionally filtered by status. Reads only; changes nothing.',
        inputSchema: {
          type: 'object',
          properties: {
            status: { type: 'string', enum: ['open', 'closed'], description: 'Only tickets with this status.' },
          },
          additionalProperties: false,
        },
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      },
      async run(args) {
        const status = args.status as string | undefined;
        const rows = [...tickets.values()].filter((t) => !status || t.status === status);
        return boundedText(JSON.stringify(rows, null, 2));
      },
    },
    {
      definition: {
        name: 'add_ticket_comment',
        title: 'Add a comment to a ticket',
        description:
          'Append a comment to a ticket. This writes to the tracker and is visible to its users.',
        inputSchema: {
          type: 'object',
          properties: {
            ticket_id: { type: 'string', description: 'The ticket to comment on, for example T-1.' },
            comment: { type: 'string', minLength: 1, description: 'The comment text.' },
          },
          required: ['ticket_id', 'comment'],
          additionalProperties: false,
        },
        // Only adds, so not destructive. Not idempotent either: the same arguments
        // with a new idempotency key add a second comment.
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
      },
      async run(args, meta) {
        // Idempotency first: a retry must not append a second comment.
        if (meta.idempotencyKey) {
          const previous = completedWrites.get(meta.idempotencyKey);
          if (previous) return previous;
        }

        const ticketId = String(args.ticket_id);
        const ticket = tickets.get(ticketId);
        if (!ticket) {
          return { content: [{ type: 'text', text: `No such ticket: ${ticketId}` }], isError: true };
        }

        const result = boundedText(
          JSON.stringify({ ticket_id: ticketId, comment_added: String(args.comment) }, null, 2),
        );
        if (meta.idempotencyKey) completedWrites.set(meta.idempotencyKey, result);
        return result;
      },
    },
  ];
}
