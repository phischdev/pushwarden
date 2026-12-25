import { isIP } from 'node:net';
import { chromium, type Browser } from 'playwright-core';

const CONNECT_MS = 5_000;

/**
 * Connects to a browser at a configured address. Only the id is taken from what the endpoint answers: an agent may have
 * replaced its browser with something that tries to send us elsewhere.
 */
export async function connect(address: string): Promise<Browser> {
  // noDefaults: Playwright would otherwise change downloads, focus and media settings of the agent's running browser
  return chromium.connectOverCDP(await endpoint(address), { timeout: 20_000, noDefaults: true });
}

/** Chromium answers on its DevTools port only when asked for an IP address or localhost, so names cannot work. */
export function assertAddress(address: string): void {
  const u = new URL(address);
  if (u.protocol !== 'http:' || isIP(u.hostname) === 0 || u.port === '') throw new Error(`browser address must look like http://10.0.0.1:9223, got ${address}`);
}

const MAX_ANSWER = 16 * 1024;

/** The endpoint may be hostile and stream without end. */
async function limited(response: Response): Promise<string> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of (response.body ?? []) as unknown as AsyncIterable<Uint8Array>) {
    size += chunk.length;
    if (size > MAX_ANSWER) throw new Error('answer too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString();
}

export async function endpoint(address: string): Promise<string> {
  const base = new URL(address);
  const response = await fetch(new URL('/json/version', base), { signal: AbortSignal.timeout(CONNECT_MS), redirect: 'error' });
  const { webSocketDebuggerUrl } = JSON.parse(await limited(response)) as { webSocketDebuggerUrl?: unknown };
  const id = typeof webSocketDebuggerUrl === 'string' ? /\/devtools\/browser\/([\w-]{1,64})$/.exec(webSocketDebuggerUrl)?.[1] : undefined;
  if (id === undefined) throw new Error('not a browser endpoint');
  return `ws://${base.host}/devtools/browser/${id}`;
}
