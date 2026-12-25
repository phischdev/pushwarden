import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as c from '../static/catalog.js';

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
