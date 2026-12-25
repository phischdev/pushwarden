// Demo MCP server: to try things out (compose/) and for Airlock's acceptance test (realm/test-airlock.sh).
// Only returns text. Logs one JSON line per tool call with what really came over the wire (arguments and _meta, raw,
// before the SDK). So use it with test values only.
import { createServer } from 'node:http';
import { NodeStreamableHTTPServerTransport } from '@modelcontextprotocol/node';
import { ProtocolError, ProtocolErrorCode, Server } from '@modelcontextprotocol/server';

const inputSchema = {
  type: 'object',
  properties: {
    text: { type: 'string' },
    // Airlock hides fields with this name by default ("key"); the acceptance test checks that it stays visible.
    key: { type: 'string' },
    // Makes a call fail, for the acceptance test: the first call with this text "runs" (log line "executed") and then answers
    // with this error message. "http404" answers with HTTP 404 instead, without running.
    failure: { type: 'string', enum: ['session not found', 'invalid session', 'http404', 'iserror'] },
  },
  required: ['text'],
  additionalProperties: false,
};
const names = ['echo', 'ask_echo', 'never', 'unlisted'];
const failedOnce = new Set();
const log = (o) => console.log(JSON.stringify({ time: new Date().toISOString(), ...o }));

function mcpServer() {
  const s = new Server({ name: 'warden-probe', version: '1.0.0' }, { capabilities: { tools: {} } });
  s.setRequestHandler('tools/list', () => ({
    tools: names.map((name) => ({ name, description: `Probe: ${name}`, inputSchema })),
  }));
  s.setRequestHandler('tools/call', (req) => {
    const { name, arguments: a = {} } = req.params;
    if (!names.includes(name)) throw new ProtocolError(ProtocolErrorCode.InvalidParams, 'unknown tool');
    log({ event: 'executed', tool: name, text: a.text });
    if (a.failure && a.failure !== 'http404' && !failedOnce.has(a.text)) {
      failedOnce.add(a.text);
      if (a.failure === 'iserror') {
        return { isError: true, content: [{ type: 'text', text: 'session not found' }] };
      }
      throw new ProtocolError(ProtocolErrorCode.InvalidRequest, a.failure);
    }
    return { content: [{ type: 'text', text: `${name}: ${a.text}` }] };
  });
  return s;
}

createServer(async (req, res) => {
  try {
    const chunks = [];
    let length = 0;
    for await (const c of req) {
      length += c.length;
      if (length > 1_000_000) return void res.writeHead(413).end();
      chunks.push(c);
    }
    const raw = Buffer.concat(chunks).toString();
    const body = raw ? JSON.parse(raw) : undefined;
    if (body?.method === 'tools/call') {
      const { name, arguments: a, _meta } = body.params ?? {};
      log({ event: 'received', tool: name, arguments: a, _meta });
      if (a?.failure === 'http404' && !failedOnce.has(a.text)) {
        failedOnce.add(a.text);
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: -32001, message: 'Session not found' } }));
        return;
      }
    }
    // Stateless: a fresh server per request, so there are no sessions that could expire.
    const s = mcpServer();
    const t = new NodeStreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => void t.close());
    await s.connect(t);
    await t.handleRequest(req, res, body);
  } catch (e) {
    log({ event: 'error', message: String(e) });
    if (!res.headersSent) res.writeHead(400);
    res.end();
  }
}).listen(8080, '0.0.0.0', () => log({ event: 'ready' }));
// PID 1 in the container: without a handler, SIGTERM would be ignored and "down" would wait 10 s.
process.on('SIGTERM', () => process.exit(0));
