import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as c from '../static/catalog.js';
import { button, el, text } from './page.mjs';

// Group names are free to choose, the page must not expect any.
const nodes = [{ key: 'tv', label: 'tv', children: [
  { key: 'tv:admin', label: 'admin', children: [{ key: 'mj/fire-tv__install_apk', label: 'install-apk', name: 'tv_admin_install-apk', original: 'mj/fire-tv__install_apk', description: 'Puts an app on the device' }] },
  { key: 'tv:normal', label: 'normal', children: [{ key: 'mj/fire-tv__tap', label: 'tap', name: 'tv_normal_tap', original: 'mj/fire-tv__tap' }] }] }];

test('flatten knows the whole path', () => {
  assert.deepEqual(c.flatten(nodes).map((n) => n.path.join('›')), ['tv', 'tv›admin', 'tv›admin›install-apk', 'tv›normal', 'tv›normal›tap']);
});

test('iconOf: services and tools, none for groups', () => {
  assert.deepEqual(c.flatten(nodes).map(c.iconOf), ['service', '', 'tool', '', 'tool']);
});

test('searchNodes: all words, also in description and original name', () => {
  const keys = (q) => c.searchNodes(c.flatten(nodes), q).map((n) => n.key);
  assert.deepEqual(keys('INSTALL'), ['mj/fire-tv__install_apk']);
  assert.deepEqual(keys('device tv'), ['mj/fire-tv__install_apk']);
  assert.deepEqual(keys('normal'), ['tv:normal', 'mj/fire-tv__tap']);
  assert.deepEqual(keys('fire-tv__tap'), ['mj/fire-tv__tap']);
  assert.deepEqual(keys('  '), []);
  assert.deepEqual(keys('tap install'), []);
});

test('searchNodes: also by the name the agent sees', () => {
  assert.deepEqual(c.searchNodes(c.flatten(nodes), 'tv_admin_install').map((n) => n.key), ['mj/fire-tv__install_apk']);
});

test('tools without a service: says which ones a client can call', async () => {
  const root = el('div'), data = { nodes: [], connections: [], unsorted: [{ name: 'store/get', callable: true }, { name: 'store/odd' }] };
  await c.createCatalog({ root, el, button, api: async () => data, searchField: () => ({ node: el('div'), input: { value: '' } }),
    isOpen: () => true, isBusy: () => false, onWorked() {}, onError(e) { throw e; } }).open();
  assert.match(text(root), /In no service: 2 .*only if its own entry there names it\. store\/get a client can call it store\/odd/);
});
