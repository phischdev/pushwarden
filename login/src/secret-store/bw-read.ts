// Opens the vault for one request: read, answer on stdout, end. Or only syncs, which leaves the vault closed.
// Never calls unlock, lock or logout: each of them makes the stored session key worthless.
//
// Works on a copy of the CLI's data in memory. The CLI rewrites that file in place, and an answer like 403 from anything on
// the way makes it log out and empty it. This way only a successful sync gets back to the disk, in one step.
// Started by backend-bitwarden.ts.
import { execFile } from 'node:child_process';
import { copyFile, mkdtemp, open, rename, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { text } from 'node:stream/consumers';
import { env } from '../shared/env.ts';
import { AmbiguousEntry, one, search, siteOf } from './backend.ts';
import type { BitwardenItem } from './item.ts';

export type ReadRequest = { want: 'sync' } | { want: 'names' } | { want: 'item'; query: string };
export interface ReadAnswer {
  status: 'ok' | 'needs_setup' | 'unreachable' | 'ambiguous';
  names?: string[];
  item?: BitwardenItem | null;
}

interface Run {
  ok: boolean;
  out: string;
}

/** The session key goes by environment: that is the only way the CLI offers besides an argument everybody could see. */
const cli = (dir: string) => (args: string[]): Promise<Run> =>
  new Promise((resolve) => {
    const child = execFile(process.env.BW_BIN ?? 'bw', args, { env: { ...process.env, BITWARDENCLI_APPDATA_DIR: dir, BW_NOINTERACTION: 'true' }, timeout: 40_000, maxBuffer: 64 * 1024 * 1024 }, (error, out) => resolve({ ok: !error, out }));
    child.stdin?.end();
  });

interface FullItem extends BitwardenItem {
  type: number;
  deletedDate?: string | null;
  archivedDate?: string | null;
}

/** Logins only, and only the fields this service uses; notes and other fields stay here. */
export function logins(items: FullItem[]): BitwardenItem[] {
  return items.filter((i) => i.type === 1 && !i.deletedDate && !i.archivedDate).map(({ id, name, login }) => ({ id, name, login }) as BitwardenItem);
}

type Cli = ReturnType<typeof cli>;

async function state(run: Cli): Promise<string> {
  return (JSON.parse((await run(['status'])).out) as { status: string }).status;
}

async function answer(request: ReadRequest, run: Cli): Promise<ReadAnswer> {
  if (request.want === 'sync') {
    if ((await run(['sync'])).ok) return { status: 'ok' };
    // After a new master password the CLI is logged out; anything else is the network
    return { status: (await state(run)) === 'unauthenticated' ? 'needs_setup' : 'unreachable' };
  }
  // The CLI matches a URL by its autofill rules, anything else by its search. That one also looks at usernames, notes and
  // ids, so search() from backend.ts decides which of its hits count, before anything is said about how many there are.
  const list = await run(
    request.want === 'names' ? ['list', 'items'] : siteOf(request.query) ? ['list', 'items', '--url', request.query.trim()] : ['list', 'items', '--search', request.query],
  );
  if (!list.ok) {
    if ((await state(run)) !== 'unlocked') return { status: 'needs_setup' };
    throw new Error('list failed');
  }
  const items = logins(JSON.parse(list.out) as FullItem[]);
  if (request.want === 'names') return { status: 'ok', names: items.map((i) => i.name) };
  try {
    return { status: 'ok', item: one(siteOf(request.query) ? items : search(items, request.query), request.query) };
  } catch (error) {
    if (error instanceof AmbiguousEntry) return { status: 'ambiguous' };
    throw error;
  }
}

async function replace(from: string, to: string): Promise<void> {
  const next = `${to}.next`; // on the disk, next to its target: only there a rename is one step
  await copyFile(from, next);
  const file = await open(next, 'r+');
  await file.sync();
  await file.close();
  await rename(next, to);
}

if (import.meta.main) {
  const data = env('BW_DATA');
  const dir = await mkdtemp(join(tmpdir(), 'bw-'));
  try {
    const request = JSON.parse(await text(process.stdin)) as ReadRequest;
    const copy = join(dir, 'data.json');
    await copyFile(data, copy);
    const result = await answer(request, cli(dir));
    if (request.want === 'sync' && result.status === 'ok') await replace(copy, data);
    process.stdout.write(JSON.stringify(result));
  } catch {
    process.exitCode = 1; // without a message: it could quote the vault
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
