import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer, type RequestListener, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, type TestContext } from 'node:test';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { LoginStop } from '../src/browser-login/status.ts';
import { StoreClient } from '../src/browser-login/store-client.ts';
import { reply, serveMcp } from '../src/shared/mcp-http.ts';

const token = 'TOKEN-'.repeat(8);

async function listen(t: TestContext, server: Server): Promise<string> {
  if (!server.listening) await once(server, 'listening');
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`;
}
const plain = (t: TestContext, answer: RequestListener) => listen(t, createServer(answer).listen(0, '127.0.0.1'));

/** A gateway whose resolve tool does what `resolve` does. */
function gateway(t: TestContext, resolve: () => Promise<ReturnType<typeof reply>>): Promise<string> {
  const build = () => {
    const server = new McpServer({ name: 'gateway', version: '1' });
    server.registerTool('secrets/resolve', {}, resolve);
    return server;
  };
  return listen(t, serveMcp(0, token, build, '127.0.0.1'));
}

/** Asks and returns the status the login ends with, and what was logged on the way. */
async function ask(t: TestContext, url: string, signal = new AbortController().signal, bearer = token) {
  const written = t.mock.method(console, 'log', () => undefined);
  const client = new StoreClient({ url, token: bearer, provider: 'secrets', self: 'browser-login', privateKey: {} });
  const status = await client.resolve('shop', signal).then(
    () => 'ok',
    (e: unknown) => (e instanceof LoginStop ? e.status : `unexpected ${String(e)}`),
  );
  const lines = written.mock.calls.map((c) => JSON.parse(String((c.arguments as unknown[])[0])) as Record<string, unknown>);
  written.mock.restore();
  assert.ok(!JSON.stringify(lines).includes('TOKEN-'));
  return { status, lines: lines.filter((l) => l.event === 'gateway_unavailable').map(({ tool, reason }) => ({ tool, reason })) };
}

test('a refusal by the gateway is not_approved and no outage', async (t) => {
  const url = await gateway(t, async () => reply('Request denied by operator', true));
  assert.deepEqual(await ask(t, url), { status: 'not_approved', lines: [] });
});

test('a gateway that is down is not a refusal', async (t) => {
  const server = createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address() as AddressInfo;
  server.close();
  await once(server, 'close');
  assert.deepEqual(await ask(t, `http://127.0.0.1:${port}/mcp`), { status: 'gateway_unavailable', lines: [{ tool: 'resolve', reason: 'ECONNREFUSED' }] });
});

test('a gateway that answers with an error is not a refusal', async (t) => {
  const url = await plain(t, (_, res) => res.writeHead(503).end('TOKEN- in an error page'));
  assert.deepEqual(await ask(t, url), { status: 'gateway_unavailable', lines: [{ tool: 'resolve', reason: 'HTTP 503' }] });
});

test('a gateway that does not accept our token is not a refusal', async (t) => {
  const url = await gateway(t, async () => reply('{}'));
  const { status, lines } = await ask(t, url, undefined, 'TOKEN-other');
  assert.equal(status, 'gateway_unavailable');
  assert.equal(lines.length, 1);
});

test('a gateway that stops while the call waits is not a refusal', async (t) => {
  let stop = (): void => undefined;
  const server = serveMcp(0, token, () => {
    const mcp = new McpServer({ name: 'gateway', version: '1' });
    mcp.registerTool('secrets/resolve', {}, () => (stop(), new Promise<never>(() => undefined)));
    return mcp;
  }, '127.0.0.1');
  stop = () => void setTimeout(() => server.closeAllConnections(), 50);
  const { status, lines } = await ask(t, await listen(t, server));
  assert.equal(status, 'gateway_unavailable');
  assert.equal(lines.length, 1);
});

test('an agent that hangs up is no outage', async (t) => {
  const agent = new AbortController();
  const url = await gateway(t, () => {
    setTimeout(() => agent.abort(), 20);
    return new Promise<never>(() => undefined);
  });
  assert.deepEqual(await ask(t, url, agent.signal), { status: 'failed', lines: [] });
});
