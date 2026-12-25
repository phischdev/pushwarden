import { spawn } from 'node:child_process';
import { readFile, stat } from 'node:fs/promises';
import { text } from 'node:stream/consumers';
import { fileURLToPath } from 'node:url';
import { log } from '../shared/env.ts';
import { Slots } from '../shared/slots.ts';
import { AmbiguousEntry, NeedsSetup, type Backend } from './backend.ts';
import type { ReadAnswer, ReadRequest } from './bw-read.ts';
import type { BitwardenItem } from './item.ts';

const READ_MS = 50_000; // below the 60 s after which Airlock gives up
const SYNC_EVERY_MS = 15 * 60_000;
const MAX_AGE_MS = 24 * 60 * 60_000;
const MISS_PAUSE_MS = 30_000;
const reader = fileURLToPath(new URL('./bw-read.ts', import.meta.url));

export interface BitwardenOptions {
  /** Session key of the CLI. Missing or empty until the setup was done. */
  sessionFile: string;
  /** The CLI's data.json. Only a successful sync replaces it. */
  dataFile: string;
  /** What the reader needs from our environment, e.g. the proxy. */
  env: NodeJS.ProcessEnv;
  /** The clock, for tests. */
  now?: () => number;
}

/**
 * Bitwarden through its official CLI. Every request opens the vault in a process of its own that answers with one
 * result and ends: the long-running service never holds more than the entry it was asked for.
 */
export function bitwardenBackend(o: BitwardenOptions): Backend {
  const readers = new Slots(2); // each one is a whole CLI in memory
  const syncs = new Slots(1);
  const now = o.now ?? Date.now;
  let synced = 0; // how many syncs have worked
  let rejected = false; // Bitwarden logged us out, e.g. after a new master password

  const read = async (request: ReadRequest): Promise<ReadAnswer> => {
    const session = (await readFile(o.sessionFile, 'utf8').catch(() => '')).trim();
    if (session === '') throw new NeedsSetup();
    // A group of its own, so that a timeout also ends the CLI the reader has started
    const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', reader], { env: { ...o.env, BW_SESSION: session, BW_DATA: o.dataFile }, detached: true, stdio: ['pipe', 'pipe', 'ignore'] });
    const kill = (): void => {
      try {
        process.kill(-child.pid!, 'SIGKILL');
      } catch {
        // already gone
      }
    };
    const timer = setTimeout(kill, READ_MS);
    const ended = new Promise<number | null>((resolve) => child.on('error', () => resolve(1)).on('close', resolve));
    child.stdin.on('error', () => undefined).end(JSON.stringify(request));
    try {
      const out = await text(child.stdout);
      if ((await ended) !== 0) throw new Error('reader failed');
      return JSON.parse(out) as ReadAnswer;
    } finally {
      clearTimeout(timer);
      kill();
    }
  };

  const ask = async (request: ReadRequest): Promise<ReadAnswer> => {
    if (rejected) throw new NeedsSetup();
    // With a revoked API key syncing fails like offline; an old copy must not live on for ever
    const copy = await stat(o.dataFile).catch(() => null);
    if (copy === null) throw new NeedsSetup();
    if (now() - copy.mtimeMs > MAX_AGE_MS) throw new Error('last sync is too old');
    const a = await readers.run(() => read(request));
    if (a.status === 'needs_setup') throw new NeedsSetup();
    if (a.status === 'ambiguous') throw new AmbiguousEntry();
    return a;
  };

  // Syncing takes as long as reading, so it does not happen on every request. It needs no open vault.
  let last = 'ok';
  const refresh = (): Promise<void> =>
    syncs.run(async () => {
      let status = 'sync_failed';
      try {
        const a = await read({ want: 'sync' });
        status = a.status === 'ok' ? 'ok' : a.status === 'needs_setup' ? 'store_needs_setup' : 'sync_failed';
        if (status !== 'sync_failed') rejected = status === 'store_needs_setup';
      } catch (error) {
        if (error instanceof NeedsSetup) status = 'store_needs_setup';
      }
      if (status !== last) log('bitwarden', { status }); // once, not every 15 minutes
      last = status;
      if (status === 'store_needs_setup') throw new NeedsSetup();
      if (status !== 'ok') throw new Error('sync failed');
      synced += 1;
    });
  const inBackground = (): void => void refresh().catch(() => undefined);
  inBackground();
  setInterval(inBackground, SYNC_EVERY_MS).unref();

  // A name we do not know may have been added a minute ago, so a miss syncs. Agents can ask for any name without an
  // approval: misses share a running sync, and after it ends the next one has to wait.
  let missSync: Promise<void> | null = null;
  let missSyncEnded = -Infinity;
  const syncAfterMiss = async (): Promise<void> => {
    if (missSync === null && now() - missSyncEnded < MISS_PAUSE_MS) return;
    missSync ??= refresh()
      .catch(() => undefined)
      .finally(() => {
        missSyncEnded = now();
        missSync = null;
      });
    await missSync;
  };

  const item = async (query: string): Promise<BitwardenItem | null> => (await ask({ want: 'item', query })).item ?? null;
  return {
    names: async () => (await ask({ want: 'names' })).names ?? [],
    item: async (query) => {
      const before = synced;
      const found = await item(query);
      if (found !== null) return found;
      await syncAfterMiss();
      // Reading again starts a whole CLI, so only if there is something new, or to report that the setup is needed
      return synced !== before || rejected ? item(query) : null;
    },
    refresh,
  };
}
