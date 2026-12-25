// node --test nix/login-lock.test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

const file = join(mkdtempSync(join(tmpdir(), 'lock-')), 'airlock.json');
const lock = new URL('./login-lock.mjs', import.meta.url).pathname;
const levels = { read: { tools: ['find'] }, use: { tools: ['login'], includes: ['read'] }, all: { includes: ['use'] } };
const store = { allow: ['secrets/resolve', 'secrets/get'] };
const run = (agent, { group = { match: 'browser-login/*', levels }, service = store, more = {} } = {}) => {
  writeFileSync(file, JSON.stringify({ tool_groups: { login: group, vault: { match: ['secrets/*'], levels: { get: { tools: ['get'] } } } }, agents: { 'agent-a': agent, 'browser-login': service }, ...more }));
  const r = spawnSync(process.execPath, [lock, file], { encoding: 'utf8' });
  assert.ok(r.status === 0 || /is on allow/.test(r.stderr), r.stderr); // a crash is no verdict
  return r.status;
};
const services = ['login'];

test('stops a login on allow, however it is written', () => {
  for (const allow of ['login', 'login:use', 'login:all', 'browser-login/login']) assert.equal(run({ services, allow: [allow] }), 1, allow);
  assert.equal(run({ services, allow: ['login:use'], ask: ['login'] }), 1);
  assert.equal(run({ services, allow: ['login:write'] }, { group: { match: 'browser-login/*' } }), 1);
});

test('lets a login on ask or deny through', () => {
  assert.equal(run({ services }), 0);
  assert.equal(run({ services, allow: ['login:read'], ask: ['login:use'] }), 0);
  assert.equal(run({ services: [], allow: [] }), 0);
  assert.equal(run({ services, allow: ['login:use'] }, { service: { allow: ['secrets/resolve'], ask: ['secrets/get'] } }), 0);
});

test('still reads raw names, patterns, profiles and aliases', () => {
  assert.equal(run({ allow: ['browser-login/*'] }), 1);
  assert.equal(run({ tool_overrides: { 'x/y': { alias_of: 'browser-login/login' } }, allow: ['x/y'] }), 1);
  assert.equal(run({ ask: ['browser-login/login'] }, { more: { profiles: { p: { allow: ['*'] } } } }), 1);
  assert.equal(run({ allow: ['browser-login/find'], ask: ['browser-login/login'] }), 0);
});

// Airlock would ask or refuse here (a closer node, a deny), the lock stops the build all the same.
test('is stricter than Airlock: a closer ask or a deny does not count', () => {
  assert.equal(run({ services, allow: ['login'], ask: ['login:use'] }), 1);
  assert.equal(run({ services, allow: ['login:use'], deny: ['login'] }), 1);
});

test('sees secrets/get allowed through a node', { todo: 'only the raw name counts; the server uses the raw name' }, () => {
  assert.equal(run({ services, allow: ['login:use'] }, { service: { services: ['vault'], allow: ['vault:get'] } }), 1);
});
