import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileBackend } from '../src/secret-store/backend-file.ts';
import { currentPort } from '../src/agent-relay/main.ts';

test('add, replace, list, remove; nothing secret on the way', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vault-'));
  const key = randomBytes(32).toString('base64');
  writeFileSync(join(dir, 'key'), key);
  const file = join(dir, 'vault');
  const cli = (args: string[], input = '') =>
    spawnSync(process.execPath, ['src/secret-store/vault-cli.ts', ...args], { input, encoding: 'utf8', env: { VAULT_FILE: file, VAULT_KEY_FILE: join(dir, 'key') } });
  const item = (password: string) => JSON.stringify({ name: 'shop', login: { uris: [{ uri: 'https://shop.test/' }], username: 'u', password } });

  assert.equal(cli(['add'], item('first-secret')).status, 0);
  const second = cli(['add'], item('second-secret'));
  assert.equal(second.stdout.trim(), 'saved: shop');
  assert.equal(cli(['list']).stdout.trim(), 'shop');
  assert.ok(!readFileSync(file, 'utf8').includes('second-secret'));
  assert.equal((await fileBackend(file, key).item('shop'))?.login?.password, 'second-secret');

  const bad = cli(['add'], item('third-secret').replace('https://', 'http://'));
  assert.equal(bad.status, 1);
  assert.ok(!(bad.stdout + bad.stderr).includes('third-secret'));
  assert.equal(cli(['remove', 'shop']).status, 0);
  assert.equal(cli(['remove', 'shop']).status, 1);
  assert.ok(!existsSync(`${file}.lock`));
  writeFileSync(`${file}.lock`, '');
  assert.match(cli(['add'], item('x')).stderr, /another edit/);
  assert.equal(cli(['list']).status, 0);
});

test('relay reads only a plausible port', async () => {
  const file = join(mkdtempSync(join(tmpdir(), 'port-')), 'DevToolsActivePort');
  assert.equal(await currentPort(file), null);
  for (const [content, want] of [['38123\n/devtools/browser/x', 38123], ['0\n', null], ['99999', null], ['80;rm', null], ['', null]] as const) {
    writeFileSync(file, content);
    assert.equal(await currentPort(file), want, content);
  }
  const pipe = `${file}.pipe`;
  execFileSync('mkfifo', [pipe]);
  assert.equal(await currentPort(pipe), null); // must not hang
});
