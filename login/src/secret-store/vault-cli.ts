// Edits the file vault. Entries have the shape of `bw get item`; they come in on stdin and are never printed.
//   vault-cli add < item.json | list | remove <name>
import { randomBytes } from 'node:crypto';
import { open, readFile, rename, stat } from 'node:fs/promises';
import { dirname } from 'node:path';
import { unlinkSync } from 'node:fs';
import { text } from 'node:stream/consumers';
import { env, secretFile } from '../shared/env.ts';
import { decryptVault, encryptVault } from './backend-file.ts';
import { toSecret, type BitwardenItem } from './item.ts';

const path = env('VAULT_FILE');
const key = secretFile('VAULT_KEY_FILE');

const fail = (message: string, code = 1): never => {
  console.error(message);
  process.exit(code);
};

// Written by root, the service could no longer read its vault
const owner = (await stat(dirname(path))).uid;
if (process.getuid?.() !== owner) fail(`run this as uid ${owner}, the owner of ${dirname(path)}`);

const read = async (): Promise<BitwardenItem[]> => {
  const content = await readFile(path, 'utf8').catch((e: NodeJS.ErrnoException) => (e.code === 'ENOENT' ? null : Promise.reject(e)));
  return content === null ? [] : decryptVault(content, key);
};
const write = async (items: BitwardenItem[]): Promise<void> => {
  const next = `${path}.${randomBytes(4).toString('hex')}`; // a crash must not leave half a vault behind
  const file = await open(next, 'wx', 0o600);
  try {
    await file.writeFile(await encryptVault(items, key));
    await file.sync();
  } finally {
    await file.close();
  }
  await rename(next, path);
};

const [command, name] = process.argv.slice(2);
if (!['add', 'list', 'remove'].includes(command ?? '')) fail('usage: vault-cli add < item.json | list | remove <name>', 2);

// Two edits at once would lose one of them
const lock = `${path}.lock`;
if (command !== 'list') {
  await open(lock, 'wx').then((f) => f.close(), () => fail(`another edit is running; if not, delete ${lock}`));
  process.on('exit', () => unlinkSync(lock));
}
const items = await read();
switch (command) {
  case 'add': {
    let item: BitwardenItem;
    try {
      item = JSON.parse(await text(process.stdin)) as BitwardenItem;
      if (typeof item.name !== 'string' || item.name === '') throw new Error();
      toSecret(item); // same checks as at login time
    } catch {
      fail('Not a usable entry: needs name, login.uris with an https address, valid totp and passkey fields.');
      break;
    }
    await write([...items.filter((i) => i.name !== item.name), item]);
    console.log(`saved: ${item.name}`);
    break;
  }
  case 'list':
    console.log(items.map((i) => i.name).join('\n'));
    break;
  case 'remove':
    if (!items.some((i) => i.name === name)) fail('no such entry');
    await write(items.filter((i) => i.name !== name));
    console.log(`removed: ${name}`);
    break;
}
