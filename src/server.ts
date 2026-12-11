/**
 * Streamable HTTP MCP server, stateless, JSON responses.
 *
 * The request path, in order, and the order is the design:
 *
 *   1. POST only. The GET event stream is refused, because a stream outlives
 *      the single request its token authorises.
 *   2. Read the body under a size cap.
 *   3. Refuse a JSON-RPC batch. A token binds to one method, one tool and one
 *      set of arguments, so a batch of several requests cannot be bound to it.
 *   4. VERIFY, once, before anything is dispatched.
 *   5. Hand the SAME parsed object to the transport. Nothing re-reads or
 *      re-parses the body, so what was verified is what runs.
 *
 * A refusal is a uniform 401 that does not say which check failed. The precise reason is logged
 * here and never returned: telling a caller which check it failed turns this
 * endpoint into an oracle for probing the others.
 */
import { createServer as createHttpServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from 'node:http';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type CallToolResult,
} from '@modelcontextprotocol/sdk/types.js';
import type { JWTVerifyGetKey } from 'jose';
import type { Config } from './config.js';
import { InMemoryJtiStore, type JtiStore } from './jti-store.js';
import { createVerifier, type IncomingCall, type RefusalReason } from './verify.js';
import { createDemoTools, TOOL_TIMEOUT_MS, type Tool } from './tools.js';

const MAX_BODY_BYTES = 1_000_000;
const SERVER_INFO = { name: 'ninjafy-customer-mcp-reference', version: '0.1.0' };

export interface Deps {
  config: Config;
  tools?: Tool[];
  jtiStore?: JtiStore;
  /** Called on every refusal. Tests and operators use this; callers never see it. */
  onRefusal?: (reason: RefusalReason, detail: string) => void;
  /** Test-only: a local key set in place of the remote fetch. See createVerifier. */
  keyStore?: JWTVerifyGetKey;
}

export function createMcpHttpServer(deps: Deps): HttpServer {
  const tools = deps.tools ?? createDemoTools();
  const jtiStore = deps.jtiStore ?? new InMemoryJtiStore();
  const verifier = createVerifier(deps.config, jtiStore, deps.keyStore);
  const byName = new Map(tools.map((t) => [t.definition.name, t]));

  return createHttpServer(async (req, res) => {
    try {
      // 1. POST only. No event stream, no session teardown.
      if (req.method !== 'POST') {
        res.writeHead(405, { 'content-type': 'application/json', allow: 'POST' }).end(
          JSON.stringify({ error: 'Only POST is supported. This server does not serve an event stream.' }),
        );
        return;
      }

      // 2. Body, capped.
      let raw: string;
      try {
        raw = await readBody(req);
      } catch {
        res.writeHead(413, { 'content-type': 'application/json' }).end(
          JSON.stringify({ error: 'Request body too large.' }),
        );
        return;
      }

      let body: unknown;
      try {
        body = JSON.parse(raw);
      } catch {
        res.writeHead(400, { 'content-type': 'application/json' }).end(
          JSON.stringify({ error: 'Body is not JSON.' }),
        );
        return;
      }

      // 3. No batches.
      if (Array.isArray(body)) {
        res.writeHead(400, { 'content-type': 'application/json' }).end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32600, message: 'Batched requests are not supported.' },
          }),
        );
        return;
      }

      const call = describeCall(body);

      // 4. Verify. Every request, including notifications.
      const verdict = await verifier.verify(req.headers.authorization, call);
      if (!verdict.ok) {
        deps.onRefusal?.(verdict.reason, verdict.detail);
        // eslint-disable-next-line no-console
        console.warn(`[auth] refused ${call.method}: ${verdict.reason} (${verdict.detail})`);
        res
          .writeHead(401, { 'content-type': 'application/json', 'www-authenticate': 'Bearer' })
          .end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }

      // 5. Dispatch the object that was verified.
      const mcp = buildMcpServer(byName);
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined, // stateless
        enableJsonResponse: true,
        maxRequestBodySize: MAX_BODY_BYTES,
      });
      res.on('close', () => {
        void transport.close();
        void mcp.close();
      });
      await mcp.connect(transport);
      await transport.handleRequest(req, res, body);
    } catch (error) {
      // eslint-disable-next-line no-console
      console.error('[server] unhandled', error);
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json' }).end(
          JSON.stringify({ error: 'Internal error' }),
        );
      }
    }
  });
}

/** What the token must be bound to, read from the parsed body. */
export function describeCall(body: unknown): IncomingCall {
  const message = (body ?? {}) as { method?: unknown; params?: Record<string, unknown> };
  const method = typeof message.method === 'string' ? message.method : '';
  if (method !== 'tools/call') return { method };
  const params = message.params ?? {};
  return {
    method,
    toolName: typeof params.name === 'string' ? params.name : undefined,
    toolArguments: params.arguments,
  };
}

function buildMcpServer(byName: Map<string, Tool>): Server {
  const mcp = new Server(SERVER_INFO, { capabilities: { tools: {} } });

  mcp.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [...byName.values()].map((t) => t.definition),
  }));

  mcp.setRequestHandler(CallToolRequestSchema, async (request): Promise<CallToolResult> => {
    const tool = byName.get(request.params.name);
    if (!tool) {
      return { content: [{ type: 'text', text: `Unknown tool: ${request.params.name}` }], isError: true };
    }
    const meta = request.params._meta as { idempotencyKey?: string } | undefined;
    const args = (request.params.arguments ?? {}) as Record<string, unknown>;

    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        tool.run(args, { idempotencyKey: meta?.idempotencyKey }),
        new Promise<never>((_, reject) => {
          timer = setTimeout(
            () => reject(new Error(`tool exceeded ${TOOL_TIMEOUT_MS}ms; return a job handle instead`)),
            TOOL_TIMEOUT_MS,
          );
        }),
      ]);
    } catch (error) {
      return {
        content: [{ type: 'text', text: error instanceof Error ? error.message : 'tool failed' }],
        isError: true,
      };
    } finally {
      if (timer) clearTimeout(timer);
    }
  });

  return mcp;
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
