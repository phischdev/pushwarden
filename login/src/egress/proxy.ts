import { createServer, type Server } from 'node:http';
import { connect, type Socket } from 'node:net';
import { pipeline } from 'node:stream';
import { parseTarget, publicAddresses } from './addresses.ts';

const OPEN_MS = 15_000; // name lookup and connecting, together
const DIAL_MS = 5_000;
const IDLE_MS = 120_000;
const MAX_ADDRESSES = 4;
const MAX_OPEN = 200;

export interface ProxyOptions {
  addresses?: (name: string) => Promise<string[]>;
  port?: number;
  only?: string[];
  openMs?: number;
}

function dial(host: string, port: number): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const s = connect({ host, port });
    const timer = setTimeout(() => s.destroy(new Error('timeout')), DIAL_MS);
    s.on('error', (e) => (clearTimeout(timer), reject(e)));
    s.once('connect', () => (clearTimeout(timer), resolve(s)));
  });
}

async function dialAny(addresses: string[], port: number, client: Socket): Promise<Socket | undefined> {
  for (const a of addresses.slice(0, MAX_ADDRESSES)) {
    if (client.destroyed) return undefined;
    const s = await dial(a, port).catch(() => undefined);
    if (s !== undefined) return s;
  }
  return undefined;
}

/** Options are for tests; the defaults are the policy. */
export function egressProxy(refused: (host: string, reason: string) => void, { addresses = publicAddresses, port = 443, only, openMs = OPEN_MS }: ProxyOptions = {}): Server {
  let open = 0;
  // With a list of names the client is Bitwarden's CLI. It takes our 403 for an answer of the server and logs out.
  const no = only === undefined ? '403 Forbidden' : '502 Bad Gateway';
  const server = createServer((_req, res) => res.writeHead(403).end());
  server.on('connect', (req, socket, head) => {
    const client = socket as Socket;
    let deadline: NodeJS.Timeout | undefined;
    const refuse = (status: string, reason: string): void => {
      clearTimeout(deadline);
      if (client.destroyed) return;
      refused(String(req.url).slice(0, 200), reason);
      client.write(`HTTP/1.1 ${status}\r\n\r\n`);
      client.destroySoon(); // do not wait for the other side to close as well
    };
    client.on('error', () => client.destroy());
    const name = parseTarget(req.url ?? '');
    if (name === null) return refuse(no, 'not a name on port 443');
    if (only !== undefined && !only.includes(name.toLowerCase())) return refuse(no, 'not an allowed name');
    if (open >= MAX_OPEN) return refuse('503 Service Unavailable', 'too many connections');
    open += 1;
    client.once('close', () => (open -= 1));
    deadline = setTimeout(() => refuse('504 Gateway Timeout', 'too slow'), openMs);
    void (async () => {
      const found = await addresses(name).catch(() => null);
      if (found === null) return refuse('502 Bad Gateway', 'name lookup failed');
      if (found.length === 0) return refuse(no, 'not a public address');
      const upstream = await dialAny(found, port, client);
      if (upstream === undefined) return refuse('502 Bad Gateway', 'unreachable');
      clearTimeout(deadline);
      if (client.destroyed || client.writableEnded) return void upstream.destroy();
      for (const s of [client, upstream]) s.setTimeout(IDLE_MS, () => s.destroy());
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length > 0) upstream.write(head);
      // pipeline passes a normal end on only after everything is written, and cleans up both sides on an error
      pipeline(upstream, client, () => upstream.destroy());
      pipeline(client, upstream, () => undefined);
    })();
  });
  return server;
}
