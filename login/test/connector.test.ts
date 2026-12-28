// What every connector behind backend.ts has to do, whatever the entries come from.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { AmbiguousEntry, NeedsSetup, type Backend } from '../src/secret-store/backend.ts';
import { bitwardenBackend } from '../src/secret-store/backend-bitwarden.ts';
import { encryptVault, fileBackend } from '../src/secret-store/backend-file.ts';
import type { BitwardenItem } from '../src/secret-store/item.ts';

const entry = (name: string, password = 'p', id = `id-${name}`, uri = 'https://shop.test/'): BitwardenItem => ({ id, name, login: { uris: [{ uri }], password } });
const first = [entry('shop'), entry('shop old'), entry('twice', 'p', '1'), entry('twice', 'p', '2'), entry('mail', 'p', 'id-mail', 'https://mail.example.org/')];

interface Connector {
  backend: Backend;
  /** Someone edits entries elsewhere. */
  change(items: BitwardenItem[]): Promise<void> | void;
}

async function file(): Promise<Connector> {
  const path = join(mkdtempSync(join(tmpdir(), 'c-')), 'vault');
  const key = randomBytes(32).toString('base64');
  const change = async (items: BitwardenItem[]): Promise<void> => writeFileSync(path, await encryptVault(items, key));
  await change(first);
  return { backend: fileBackend(path, key), change };
}

const fake = () => {
  const dir = mkdtempSync(join(tmpdir(), 'c-'));
  const raw = (items: BitwardenItem[]) => items.map((i) => ({ type: 1, ...i }));
  const server = (answer: 'ok' | 'offline' | 'logout' | 'crash', items = first): void => writeFileSync(join(dir, 'server'), JSON.stringify({ answer, items: raw(items) }));
  server('ok');
  writeFileSync(join(dir, 'data.json'), JSON.stringify({ status: 'unlocked', items: raw(first) }));
  writeFileSync(join(dir, 'key'), 'key\n');
  const start = (now?: () => number) => bitwardenBackend({ ...(now ? { now } : {}), sessionFile: join(dir, 'key'), dataFile: join(dir, 'data.json'), env: { PATH: process.env.PATH, BW_BIN: new URL('./fake-bw.mjs', import.meta.url).pathname, FAKE_SERVER: join(dir, 'server') } });
  const syncs = (): number => readFileSync(join(dir, 'server.syncs'), 'utf8').length;
  return { start, server, syncs, dir };
};

async function bitwarden(): Promise<Connector> {
  const { start, server } = fake();
  return { backend: start(), change: (items) => server('ok', items) };
}

for (const [name, create] of Object.entries({ file, bitwarden })) {
  // Lookup as in Bitwarden's CLI (backend.ts, find): search term or the URL of a page
  test(`${name}: names, search term, website, unknown, ambiguous`, async () => {
    const { backend } = await create();
    assert.deepEqual((await backend.names()).sort(), ['mail', 'shop', 'shop old', 'twice', 'twice']);
    assert.deepEqual(await backend.item('shop'), first[0]); // all five hit on shop.test or the name; the name wins
    assert.deepEqual(await backend.item('SHOP Old'), first[1]);
    assert.equal((await backend.item('old'))?.name, 'shop old');
    assert.equal((await backend.item('example.org'))?.name, 'mail'); // host name of the website
    assert.equal((await backend.item('https://login.example.org/x'))?.name, 'mail'); // autofill on another subdomain
    assert.equal(await backend.item('https://example.com/'), null);
    assert.equal(await backend.item('nothing'), null);
    await assert.rejects(backend.item('sho'), AmbiguousEntry);
    await assert.rejects(backend.item('twice'), AmbiguousEntry);
    await assert.rejects(backend.item('https://shop.test/login'), AmbiguousEntry);
  });

  // find can be on allow for an agent, so a search must not tell anything about an entry that find does not return
  test(`${name}: username, notes, id and path look like no match`, async () => {
    const { backend, change } = await create();
    const github = { ...entry('GitHub', 'p', '7f3k9aaa-0000', 'https://github.com/reset/7f3k9'), notes: 'recovery 7f3k9-qx2mv' };
    github.login!.username = 'erika';
    const other = { ...entry('Bücher', 'p', 'id-b', 'https://books.example.org/'), notes: 'my github recovery' };
    await change([github, other]);
    await backend.refresh();
    for (const q of ['7f3k9', 'qx2mv', 'erika', 'github 7f', 'github erika', 'git recovery', '7f3k9aaa', 'github reset', 'recovery', 'com 7f']) assert.equal(await backend.item(q), null, q);
    // "GitHub" is also in the notes of the other entry: that must not make it ambiguous
    for (const q of ['git', 'hub GIT', 'github.com', 'git com', 'https://github.com/login']) assert.equal((await backend.item(q))?.name, 'GitHub', q);
    for (const q of ['bücher', 'BUCHER', 'books', 'büch example']) assert.equal((await backend.item(q))?.name, 'Bücher', q);
  });

  test(`${name}: a change arrives with refresh, a new entry on its own`, async () => {
    const { backend, change } = await create();
    await backend.names();
    await change([entry('shop', 'new'), entry('added')]);
    await backend.refresh();
    assert.equal((await backend.item('shop'))?.login?.password, 'new');
    await change([entry('added later')]);
    assert.equal((await backend.item('added later'))?.name, 'added later');
  });
}

test('bitwarden: nothing that goes wrong while syncing harms the stored state', async () => {
  const { start, server, dir } = fake();
  const backend = start();
  await backend.refresh();
  const before = readFileSync(join(dir, 'data.json'), 'utf8');
  for (const answer of ['offline', 'crash'] as const) {
    server(answer);
    await assert.rejects(backend.refresh(), (e) => !(e instanceof NeedsSetup));
    assert.equal((await backend.item('shop'))?.name, 'shop');
  }
  server('logout'); // after a new master password, but also after a stray 403
  await assert.rejects(backend.refresh(), NeedsSetup);
  await assert.rejects(backend.item('shop'), NeedsSetup);
  assert.equal(readFileSync(join(dir, 'data.json'), 'utf8'), before);
  server('ok');
  await backend.refresh();
  assert.equal((await backend.item('shop'))?.name, 'shop');
});

test('bitwarden: no key, no data or a stale copy', async () => {
  const { start, server, dir } = fake();
  writeFileSync(join(dir, 'key'), '');
  const backend = start();
  await assert.rejects(backend.names(), NeedsSetup);
  writeFileSync(join(dir, 'key'), 'key'); // after the setup, without a restart
  assert.equal((await backend.names()).length, first.length);
  server('offline');
  const old = Date.now() / 1000 - 25 * 3600;
  utimesSync(join(dir, 'data.json'), old, old);
  await assert.rejects(backend.names(), /too old/);
  rmSync(join(dir, 'data.json'));
  await assert.rejects(backend.names(), NeedsSetup);
});

test('bitwarden: many at once, also while syncing', async () => {
  const backend = fake().start();
  const items = Promise.all(Array.from({ length: 6 }, () => backend.item('shop')));
  await backend.refresh();
  assert.ok((await items).every((i) => i?.name === 'shop'));
});

test('bitwarden: unknown names cannot make it sync again and again', async () => {
  const { start, server, syncs } = fake();
  let clock = Date.now();
  const backend = start(() => clock);
  await backend.refresh();
  const before = syncs();
  assert.deepEqual(await Promise.all(['no 1', 'no 2', 'no 3'].map((q) => backend.item(q))), [null, null, null]);
  for (const q of ['no 4', 'no 5']) assert.equal(await backend.item(q), null);
  assert.equal(syncs() - before, 1);

  server('ok', [entry('added')]);
  assert.equal(await backend.item('added'), null); // still in the pause
  clock += 30_000;
  assert.equal((await backend.item('added'))?.name, 'added');
  assert.equal(syncs() - before, 2);
});

test('bitwarden: a failed sync after an unknown name also starts the pause', async () => {
  const { start, server, syncs } = fake();
  const backend = start(() => 1);
  await backend.refresh();
  const before = syncs();
  server('offline');
  for (const q of ['no 1', 'no 2', 'no 3']) assert.equal(await backend.item(q), null);
  assert.equal(syncs() - before, 1);
});

test('bitwarden: a hit only in the notes or the username takes the same way as no match', async () => {
  const { start, server, syncs } = fake();
  const secret = { ...entry('shop'), notes: 'pin 4711', login: { ...entry('shop').login, username: 'erika' } };
  server('ok', [secret, { ...secret, id: '2', name: 'mail' }]);
  for (const q of ['nothing', '4711', 'erika', 'shop 4711']) {
    const backend = start(() => 1); // new for each: the pause after a sync would hide the difference
    await backend.refresh();
    const before = syncs();
    assert.equal(await backend.item(q), null, q);
    assert.equal(syncs() - before, 1, q);
  }
});
