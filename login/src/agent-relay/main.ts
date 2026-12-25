// Makes an agent's browser reachable for browser-login. Chromium opens its DevTools port on 127.0.0.1 only, often a new
// one at every start, and writes it to DevToolsActivePort in its profile. This runs in the network namespace of the
// agent's container and forwards one fixed address to whatever port is current.
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { connect, createServer } from 'node:net';
import { env, log } from '../shared/env.ts';

const IDLE_MS = 300_000;

/** Current port, or null while no browser runs. The agent controls this file: at worst it picks another port of its own. */
export async function currentPort(path: string): Promise<number | null> {
  try {
    // NONBLOCK: opening a pipe put there instead would otherwise hang for good
    const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
    try {
      if (!(await file.stat()).isFile()) return null;
      const { buffer, bytesRead } = await file.read(Buffer.alloc(64), 0, 64, 0);
      const first = buffer.toString('latin1', 0, bytesRead).split('\n')[0] ?? '';
      const port = /^\d{1,5}$/.test(first) ? Number(first) : 0;
      return port > 0 && port < 65_536 ? port : null;
    } finally {
      await file.close();
    }
  } catch {
    return null;
  }
}

if (import.meta.main) {
  // TARGET_PORT instead of PORT_FILE: a browser with a fixed port, such as the login browser in compose/login.yaml
  const fixed = process.env.TARGET_PORT;
  const portFile = fixed ? '' : env('PORT_FILE');
  const target = (): Promise<number | null> => (fixed ? Promise.resolve(Number(fixed)) : currentPort(portFile));
  const server = createServer((client) => {
    client.on('error', () => client.destroy());
    client.setTimeout(IDLE_MS, () => client.destroy());
    void target().then((port) => {
      if (port === null || client.destroyed) return client.destroy();
      const browser = connect(port, '127.0.0.1');
      browser.on('error', () => client.destroy());
      browser.on('close', () => client.destroy());
      client.on('close', () => browser.destroy());
      client.pipe(browser).pipe(client);
    });
  });
  server.maxConnections = 20;
  // A fixed address, not 0.0.0.0: the container may also sit in networks that have no business with this port.
  server.listen(Number(env('PORT')), env('LISTEN'), () => log('listening', { address: env('LISTEN'), port: env('PORT') }));
}
