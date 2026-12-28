// The two areas under Rules › Active, and the tools behind “2 of 3 tools”.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createClients } from '../static/clients.js';
import { toolNames } from '../static/configrules.js';
import { createRules } from '../static/rules.js';
import { all, button, el, find, text } from './page.mjs';

const NOTE = 'These rules can only be changed in airlock.yaml. While a server is offline, rules for its tools can be missing. Airlock’s own tools for asking you are left out.', UNREAD = 'Couldn’t check the server’s config. There may be more rules than these.';
const words = (...l) => l.map((label) => ({ label }));
const own = { id: 'r1', group: 'always', deny: true, text: 'own', who: words('agent-a'), what: words('files') };
const some = { deny: false, text: 'some', who: words('agent-a'), what: words('files', '2 of 3 tools'), tools: ['list', 'read'] };
const never = { deny: true, text: 'never', who: words('agent-a'), what: words('mail') };
const common = { el, button, isOpen: () => true, isBusy: () => false, onWorked() {}, onError() {}, onFail() {}, now: Date.now };

// areas opens the page; config is what the server answers, an error or a promise.
async function areas(rules, config) {
  const root = el('main'), stub = { open() {}, refresh() {} };
  const api = async (_, path) => { const x = path.endsWith('/config') ? await config : rules; if (x instanceof Error) throw x; return x; };
  const page = createRules({ ...common, root, api, catalogIn: () => stub, clientsIn: () => stub });
  page.open();
  await new Promise(setImmediate);
  const [mine, fixed] = all(root, (e) => e.tag === 'section');
  return { root, mine, fixed, active: root.kids[1] };
}
const cards = (area) => all(area, (e) => e.tag === 'article').map((e) => e.props['aria-label']);

test('own rules and rules from the config are in separate areas', async () => {
  const { mine, fixed } = await areas([own], [never, some]);
  assert.deepEqual([mine, fixed].map((a) => text(all(a, (e) => e.tag === 'h2')[0])), ['Your rules', 'Pre-configured']);
  assert.deepEqual([cards(mine), cards(fixed)], [['own'], ['never', 'some']]);
  assert.match(text(mine), /Always/);
  assert.ok(text(fixed).includes(NOTE));
  assert.equal(all(fixed, (e) => e.props?.class === 'icon icon-lock').length, 1); // at the heading, not on every rule
  for (const a of [mine, fixed]) assert.equal(a.props['aria-labelledby'], all(a, (e) => e.tag === 'h2')[0].props.id);
});

test('rules from the config last forever', async () => {
  const { fixed } = await areas([], [never, some]);
  assert.deepEqual(all(fixed, (e) => e.tag === 'article').map((e) => text(e).match(/May( not)? always/)?.[0]), ['May not always', 'May always']);
});

test('rules from the config have no buttons', async () => {
  const { mine, fixed } = await areas([own], [never, some]);
  assert.ok(find(mine, 'Unblock …'));
  assert.equal(all(fixed, (e) => e.tag === 'button').length, 0);
});

test('an empty area claims only what is known', async () => {
  const none = await areas([], []);
  assert.equal(text(none.mine), 'Your rules None yet.');
  assert.equal(text(none.fixed), 'Pre-configured No allow or block rules for the tools the servers offer right now.');
  assert.equal(text((await areas([own], new Promise(() => {}))).fixed), 'Pre-configured Loading …');
});

test('an unreadable config is reported, with and without own rules', async () => {
  for (const rules of [[], [own]]) {
    const { mine, fixed } = await areas(rules, new Error('x'));
    assert.equal(text(fixed), `Pre-configured ${UNREAD}`);
    assert.deepEqual(cards(mine), rules.map((r) => r.text));
  }
});

test('a block by the user is noted on the config rule and leads to the block', async () => {
  const { active, fixed } = await areas([own], [{ ...some, clash: { kind: 'none', text: 'No effect', rule: own.id } }]);
  const seen = [];
  globalThis.CSS = { escape: (s) => s };
  globalThis.matchMedia = () => ({ matches: true });
  active.querySelector = (q) => (q === '[data-rule="r1"]' ? { scrollIntoView: () => seen.push('scrolled'), classList: { add: (c) => seen.push(c), remove() {} } } : null);
  all(fixed, (e) => e.props?.class === 'notice warn clash')[0].props.onclick();
  assert.deepEqual(seen, ['scrolled', 'shown']);
});

test('toolNames: names the tools and stays unfolded when redrawn', () => {
  const open = new Set(), first = toolNames(el, some, open);
  assert.equal(text(first), 'Which tools list read');
  assert.equal(first.props.open, undefined);
  assert.equal(first.kids[0].props['aria-label'], 'Which tools: some');
  first.open = true; first.on.toggle();
  const again = toolNames(el, some, open);
  assert.equal(again.props.open, '');
  assert.equal(toolNames(el, { ...some, text: 'other' }, open).props.open, undefined);
  again.open = false; again.on.toggle();
  assert.equal(toolNames(el, some, open).props.open, undefined);
  assert.equal(toolNames(el, never, open), null);
});

// unfold opens the only client of the view.
async function unfold(detail) {
  const root = el('div');
  const clients = createClients({ ...common, root, api: async () => [{ key: 'a:agent-a', label: 'agent-a', name: 'agent-a', detail }] });
  await clients.open();
  const row = root.kids[0].kids[0];
  let shown;
  row.replaceWith = (next) => { next.firstChild = { focus() {} }; shown = next; };
  row.kids[0].props.onclick();
  return shown;
}

test('the client view names the tools as well', async () => {
  const shown = await unfold({ services: [], outside: [], rules: [], fixed: [never, some] });
  const lines = all(shown, (e) => e.tag === 'li' && e.props.class?.startsWith('tone')).map(text);
  assert.deepEqual(lines, ['never Pre-configured', 'some Pre-configured Which tools list read']);
});

const direct = { deny: false, text: 'direct', who: words('agent-a'), what: words('store', '2 tools'), tools: ['get', 'refresh'], note: 'By tool name.' };

test('a rule for tools without a service says so, in both views', async () => {
  const { fixed } = await areas([], [direct, some]);
  const notes = all(fixed, (e) => e.tag === 'article').map((a) => all(a, (e) => e.tag === 'small').map(text).join());
  assert.deepEqual(notes, ['By tool name.', '']);
  const shown = await unfold({ services: [], outside: [{ text: 'store › 2 tools', tools: ['get', 'refresh'] }], rules: [], fixed: [direct] });
  assert.deepEqual(all(shown, (e) => e.tag === 'h3').map(text), ['Tools without a service', 'Rules']);
  assert.deepEqual(all(shown, (e) => e.tag === 'li' && !e.props.class).map(text).slice(0, 1), ['store › 2 tools Which tools get refresh']);
  assert.match(text(shown), /direct Pre-configured By tool name\. Which tools get refresh/);
});
