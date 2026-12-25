import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Failure } from '../static/api.js';
import { createSession } from '../static/session.js';
import { app } from '../static/state.js';

const LIMIT = { timeout: 5000 }; // a flow that never ends fails instead of hanging
const session = (o) => createSession({
  once: async (id, what, fn) => { app.busy = {}; try { await fn(); } finally { app.busy = null; } },
  withPasskey: async () => ({}), load: async () => { app.view = 'list'; }, device: () => 'Mac', opened() {}, push: async () => {},
  ask: async () => true, api: async () => null, showError() {}, showLogin() { app.view = 'login'; }, ...o,
});
const lost = async () => { throw new Failure('', 'unknown'); };

test('after signing in, the buttons do not wait for notifications', LIMIT, async () => {
  let push = 0;
  const done = session({ push: () => { push++; return new Promise(() => {}); } }).login().then(() => 'done');
  assert.equal(await Promise.race([done, new Promise((r) => setTimeout(r, 200, 'locked'))]), 'done');
  assert.deepEqual([push, app.busy, app.view], [1, null, 'list']);
});

test('unclear sign-in: the page looks whether it worked', LIMIT, async () => {
  await session({ withPasskey: lost }).login();
  assert.equal(app.view, 'list');
  await assert.rejects(session({ withPasskey: lost, load: async () => { app.view = 'login'; } }).login(), { code: 'unknown' });
});

test('unclear sign-out: the page looks whether it worked', LIMIT, async () => {
  const errors = [], showError = (err) => errors.push(err.code);
  app.view = 'manage';
  await session({ api: lost, showError, load: async () => {} }).logout();
  assert.deepEqual([app.view, errors], ['manage', ['unknown']]);
  await session({ api: lost, showError, load: async () => { app.view = 'login'; } }).logout();
  assert.deepEqual([app.view, errors.length], ['login', 1]);
});
