// After a change the page has to show the new state, even if an older answer was still on its way.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createClients } from '../static/clients.js';
import { latest } from '../static/logic.js';
import { createRules } from '../static/rules.js';

const LIMIT = { timeout: 5000 }; // a flow that never ends fails instead of hanging
const tick = () => new Promise(setImmediate);

test('latest: a call during a run asks for exactly one more', LIMIT, async () => {
  let runs = 0, go;
  const run = latest(() => { runs++; return new Promise((r) => { go = r; }); });
  const first = run();
  run(); run();
  assert.equal(run.unlessRunning(), first);
  go(); await tick();
  assert.equal(runs, 2);
  go(); await first;
  assert.equal(runs, 2);
  run();
  assert.equal(runs, 3);
});

test('latest: a failed run does not block the next', LIMIT, async () => {
  const run = latest(async () => { throw new Error('x'); });
  await assert.rejects(run());
  await assert.rejects(run());
});

// Just enough of a page: elements remember their children, buttons can be found by their text.
function el(tag, props = {}, ...kids) {
  return { tag, props, kids: kids.filter((k) => k != null), hidden: false, setAttribute() {}, append(...k) { this.kids.push(...k); }, replaceChildren(...k) { this.kids = k; } };
}
const button = (text, cls, onclick) => el('button', { onclick }, text);
const find = (e, text) => (e.kids?.includes(text) && e.props.onclick ? e : (e.kids || []).reduce((hit, k) => hit || find(k, text), null));

// server: answers a GET with the state from when it was asked, but only once the test calls release().
function server(state) {
  const waiting = [];
  return {
    release: async () => { waiting.splice(0).forEach((go) => go()); await tick(); },
    api: (method, path) => {
      if (method !== 'GET') { state.now = state.after; return state.fail ? Promise.reject(state.fail) : Promise.resolve({ message: 'Done.' }); }
      const old = state.now;
      return path.endsWith('/config') ? Promise.resolve([]) : new Promise((r) => { waiting.push(() => r(old)); });
    },
  };
}
const common = { el, button, isOpen: () => true, isBusy: () => false, onWorked() {}, onError() {}, onFail() {}, say() {}, ask: async () => true, now: Date.now };

for (const fail of [null, Object.assign(new Error('unclear'), { code: 'unknown' })]) {
  const how = fail ? 'an unclear answer' : 'success';

  test(`rules: revoking during a refresh shows the new state (${how})`, LIMIT, async () => {
    const rule = { id: 1, group: 'always', text: 'r', who: [{ label: 'a' }], what: [{ label: 'b' }] };
    const root = el('main'), failed = [], s = server({ now: [rule], after: [], fail });
    const stub = { open() {}, refresh() {} };
    const rules = createRules({ ...common, root, api: s.api, onFail: (err) => failed.push(err), catalogIn: () => stub, clientsIn: () => stub });
    rules.open(); await s.release();
    rules.tick(); // still under way when the rule is revoked
    find(root, 'Revoke').props.onclick(); await tick();
    await s.release(); await s.release();
    assert.equal(find(root, 'Revoke'), null);
    assert.deepEqual(failed, fail ? [fail] : []);
  });

  test(`clients: pausing during a refresh shows the new state (${how})`, LIMIT, async () => {
    const client = (paused) => [{ key: 'a:x', label: 'x', name: 'x', detail: { services: [], rules: [], fixed: [], paused } }];
    const root = el('div'), failed = [], s = server({ now: client(null), after: client({ rule: 1, text: 'p' }), fail });
    const clients = createClients({ ...common, root, api: s.api, onFail: (err) => failed.push(err) });
    clients.open(); await s.release();
    const row = root.kids[0].kids[0];
    row.replaceWith = (next) => { next.firstChild = { focus() {} }; root.kids[0].kids[0] = next; };
    row.kids[0].props.onclick();
    clients.refresh(); // still under way when the client is paused
    find(root, 'Pause').props.onclick(); await tick();
    await s.release(); await s.release();
    assert.ok(JSON.stringify(root).includes('Paused'));
    assert.deepEqual(failed, fail ? [fail] : []);
  });
}
