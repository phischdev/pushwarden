import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createCeremony } from '../static/ceremony.js';

const LIMIT = { timeout: 5000 }; // a flow that never ends fails instead of hanging
const buffer = new Uint8Array([1]).buffer;
const credential = { id: 'x', rawId: buffer, type: 'public-key', response: { clientDataJSON: buffer } };
const tick = () => new Promise(setImmediate);

// page: a ceremony where every step waits until the test lets it go on.
function page() {
  const seen = { calls: [], errors: [], pending: [] }, app = { busy: null, prompting: false }, steps = {};
  const step = (name, signal) => new Promise((ok, no) => {
    steps[name] = ok;
    signal?.addEventListener('abort', () => no(new DOMException('', 'AbortError')));
  });
  const ceremony = createCeremony({
    app, credentials: () => ({ get: ({ signal }) => step('passkey', signal) }),
    api: (_, path, body, { signal } = {}) => { seen.calls.push(path); return step(path.split('/').at(-1), signal); },
    pending: { show: () => seen.pending.push('show'), sent: () => seen.pending.push('sent'), hide: () => seen.pending.push('hide') },
    lock() {}, say() {}, showError: (err) => seen.errors.push(err.message), promptClosed() {},
  });
  const begin = { publicKey: { challenge: 'AQ', allowCredentials: [] } };
  return { app, ceremony, seen, async go(name, value = { begin, passkey: credential, finish: { message: 'Done.' } }[name]) { steps[name](value); await tick(); } };
}
const start = (p, results = []) => p.ceremony.once('r1', { title: 't', facts: [] }, async (signal) => { results.push(await p.ceremony.withPasskey('/api/x', signal)); });
const CANCELLED = 'Passkey prompt cancelled. Nothing happened.';

test('“Cancel” ends the flow in every step before the answer is sent', LIMIT, async () => {
  for (const until of [[], ['begin']]) {
    const p = page(), results = [], done = start(p, results);
    for (const s of until) await p.go(s);
    p.ceremony.stop(true);
    await done;
    assert.deepEqual([p.seen.calls, results, p.seen.errors, p.app.busy], [['/api/x/begin'], [], [CANCELLED], null], `after ${until}`);
  }
});

test('“Cancel” at the moment the passkey answers still keeps the answer from being sent', LIMIT, async () => {
  const p = page(), done = start(p);
  await p.go('begin');
  p.go('passkey');
  p.ceremony.stop(true);
  await done;
  assert.deepEqual([p.seen.calls, p.seen.errors], [['/api/x/begin'], [CANCELLED]]);
});

test('once the answer is sent, “Cancel” is off and claims nothing', LIMIT, async () => {
  const p = page(), results = [], done = start(p, results);
  await p.go('begin');
  await p.go('passkey');
  assert.deepEqual(p.seen.pending, ['show', 'sent']);
  p.ceremony.stop(true);
  await p.go('finish');
  await done;
  assert.deepEqual([results, p.seen.errors], [[{ message: 'Done.' }], []]);
});

test('“Cancel” after sending does not turn an error into “Nothing happened”', LIMIT, async () => {
  const p = page(), done = start(p);
  await p.go('begin');
  await p.go('passkey');
  p.ceremony.stop(true);
  await p.go('finish', Promise.reject(new Error('unclear')));
  await done;
  assert.deepEqual(p.seen.errors, ['unclear']);
});

test('a request that is gone ends the prompt with its own message', LIMIT, async () => {
  const p = page(), done = start(p);
  await p.go('begin');
  p.ceremony.stop(false);
  await done;
  assert.match(p.seen.errors[0], /^Already done\./);
});

test('only one flow at a time', LIMIT, async () => {
  const p = page(), done = start(p);
  await start(p);
  assert.equal(p.seen.calls.length, 1);
  p.ceremony.stop(true);
  await done;
});
