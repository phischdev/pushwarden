import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { test } from 'node:test';
import { fences } from '../src/browser-login/handover.ts';
import { APPROVED_CALL, coveredAgent, RECEIPT, receiptOf } from '../src/shared/receipt.ts';

const tool = 'browser-login/login';
const website = 'https://shop.test';
const by = (change: object = {}, args: object = {}) => ({ [APPROVED_CALL]: { agent: 'agent-a', tool, args: { entry: 'shop', website, ...args }, ...change } });

test('an approved login covers its own entry and names the agent', () => {
  assert.equal(coveredAgent(by(), tool, 'shop', website), 'agent-a');
});

test('nothing else is covered', () => {
  for (const meta of [undefined, {}, { [APPROVED_CALL]: 'agent-a' }, { [RECEIPT]: 'x' }, by({ tool: 'browser-login/find' }), by({ agent: '' }), by({ args: {} }), by({}, { entry: 'Shop' }), by({}, { website: 'https://shop.test/' })])
    assert.equal(coveredAgent(meta, tool, 'shop', website), null, JSON.stringify(meta));
  assert.equal(coveredAgent(by(), tool, 'bank', website), null);
  assert.equal(coveredAgent(by(), tool, 'shop', 'https://evil.test'), null);
});

test('receiptOf takes a non-empty string only', () => {
  assert.equal(receiptOf({ [RECEIPT]: 'abc' }), 'abc');
  for (const meta of [undefined, {}, { [RECEIPT]: '' }, { [RECEIPT]: 1 }]) assert.equal(receiptOf(meta), null);
});

test('the process that talks to an agent\'s browser reads our code, not our secrets', () => {
  const secret = new URL('../../.fence-test', import.meta.url).pathname;
  let outside = secret;
  try {
    writeFileSync(secret, 'secret');
  } catch {
    outside = '/etc/passwd'; // the folder above is not writable everywhere
  }
  const own = new URL('../package.json', import.meta.url).pathname;
  const run = (script: string, args: string[]) => spawnSync(process.execPath, [...args, '-e', script], { encoding: 'utf8' });
  const read = (p: string) => `process.stdout.write(String(require('fs').readFileSync(${JSON.stringify(p)}).length > 0))`;
  assert.equal(run(read(own), fences).stdout, 'true');
  for (const p of [outside, `/proc/${process.pid}/environ`]) {
    assert.equal(run(read(p), []).stdout, 'true', `control: ${p}`);
    assert.match(run(read(p), fences).stderr, /ERR_ACCESS_DENIED/, p);
  }
  const library = new URL('../src/browser-login/browsers.ts', import.meta.url).href;
  assert.equal(run(`import(${JSON.stringify(library)}).then(() => process.stdout.write('loaded'))`, fences).stdout, 'loaded');
  assert.match(run("require('child_process').execFileSync('/bin/true')", fences).stderr, /ERR_ACCESS_DENIED/);
});
