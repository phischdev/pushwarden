import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { log } from './env.ts';

const KEEPALIVE_MS = 30_000;
const MAX_SESSIONS = 50;
const MAX_BODY = 64 * 1024;
const digest = (s: string): Buffer => createHash('sha256').update(s).digest();

interface Session {
  transport: StreamableHTTPServerTransport;
  active: number;
  used: number;
}

class HttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function readBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > MAX_BODY) throw new HttpError(413, 'Request too large');
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString());
  } catch {
    throw new HttpError(400, 'Invalid JSON');
  }
}

/**
 * MCP over HTTP that accepts exactly one caller: Airlock, identified by a bearer token.
 * Only because of that may tools trust `_meta.authenticatedAgentId` (see callerOf).
 * `host` limits it to one of our addresses, for a service that is also in networks where nobody should reach it.
 * With sessions, because a cancellation arrives as a request of its own and must find the call it belongs to.
 */
export function serveMcp(port: number, token: string, build: () => McpServer, host?: string): Server {
  if (token.length < 32) throw new Error('bearer token too short');
  const expected = digest(`Bearer ${token}`);
  const sessions = new Map<string, Session>();

  const makeRoom = (): void => {
    if (sessions.size < MAX_SESSIONS) return;
    const idle = [...sessions].filter(([, s]) => s.active === 0).sort(([, a], [, b]) => a.used - b.used)[0];
    if (idle === undefined) throw new HttpError(503, 'Too many sessions');
    sessions.delete(idle[0]);
    void idle[1].transport.close();
  };

  const open = async (): Promise<Session> => {
    makeRoom();
    const session: Session = {
      active: 0,
      used: Date.now(),
      transport: new StreamableHTTPServerTransport({ sessionIdGenerator: randomUUID, onsessioninitialized: (id) => void sessions.set(id, session) }),
    };
    session.transport.onclose = () => {
      const id = session.transport.sessionId;
      if (id !== undefined) sessions.delete(id);
    };
    // The SDK's own types disagree about optional properties; the transport is a valid Transport.
    await build().connect(session.transport as Parameters<McpServer['connect']>[0]);
    return session;
  };

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (!timingSafeEqual(digest(req.headers.authorization ?? ''), expected)) {
      log('unauthorized', { remote: req.socket.remoteAddress });
      throw new HttpError(401, 'Unauthorized');
    }
    const body = req.method === 'POST' ? await readBody(req) : undefined;
    const id = req.headers['mcp-session-id'];
    const session = typeof id === 'string' ? sessions.get(id) : await open();
    if (session === undefined) throw new HttpError(404, 'Session not found'); // the client starts a new session
    const { transport } = session;
    session.active += 1;
    // An approval can take hours. SSE comments keep idle timeouts in between (undici: 5 min) from cutting the call.
    const ping = setInterval(() => {
      if (res.headersSent && !res.writableEnded) res.write(': keepalive\n\n');
    }, KEEPALIVE_MS);
    res.on('close', () => {
      clearInterval(ping);
      session.active -= 1;
      session.used = Date.now();
      // The connection broke before the answer: end the call, as an explicit cancellation would.
      const requestId = (body as { id?: unknown } | undefined)?.id;
      if (!res.writableEnded && (typeof requestId === 'number' || typeof requestId === 'string'))
        transport.onmessage?.({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId, reason: 'connection closed' } });
      if (transport.sessionId === undefined) void transport.close(); // was not an initialize request
    });
    await transport.handleRequest(req, res, body);
  };

  const server = createServer((req, res) => {
    handle(req, res).catch((error: unknown) => {
      const known = error instanceof HttpError;
      if (!known) log('request_failed');
      if (res.headersSent) return void res.end();
      res.writeHead(known ? error.status : 500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32001, message: known ? error.message : 'Internal error' }, id: null }));
    });
  });
  server.requestTimeout = 30_000; // receiving the request only, not answering it
  server.listen(port, host, () => log('listening', { port, ...(host === undefined ? {} : { host }) }));
  return server;
}

/** The agent Airlock authenticated by token. Airlock drops any value the agent itself sent under this key. */
export function callerOf(extra: { _meta?: Record<string, unknown> | undefined }): string | null {
  const id = extra._meta?.authenticatedAgentId;
  return typeof id === 'string' && id !== '' ? id : null;
}

export const reply = (text: string, isError = false) => ({ content: [{ type: 'text' as const, text }], isError });

/** A stray rejection (a browser answering nonsense, say) must not end the service and everyone's waiting logins. */
export const surviveStrayRejections = (): void => void process.on('unhandledRejection', () => log('unhandled_rejection'));
