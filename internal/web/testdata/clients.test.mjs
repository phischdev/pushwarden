import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as c from '../static/clients.js';

test('ago', () => {
  const now = new Date(2026, 11, 19, 12, 0).getTime(), min = 60000;
  assert.deepEqual([0, 59000, 5 * min, 59 * min, 60 * min, 23.9 * 60 * min, 3 * 24 * 60 * min].map((d) => c.ago(now - d, now)),
    ['just now', 'just now', '5 min ago', '59 min ago', '1 h ago', '23 h ago', '16 Dec']);
});

test('summary also counts rules from the config', () => {
  assert.equal(c.summary({ services: [1], rules: [], fixed: [] }), '1 service · no rules');
  assert.equal(c.summary({ services: [], rules: [], fixed: [1] }), 'no services · 1 rule');
  assert.equal(c.summary({ services: [1, 2], rules: [1], fixed: [1] }), '2 services · 2 rules');
});

test('share', () => {
  assert.deepEqual([c.share({ has: 18, of: 18 }), c.share({ has: 12, of: 18 })], ['all 18', '12 of 18']);
});

test('flat: only a group with a single client of the same name is dropped', () => {
  const one = { key: 'a:agent-a', label: 'agent-a' }, other = { key: 'a:agent-a-inbox', label: 'inbox' };
  assert.deepEqual(c.flat([{ label: 'agent-a', children: [one] }]), [one]);
  assert.equal(c.flat([{ label: 'agent-a', children: [other] }])[0].children.length, 1);
  assert.equal(c.flat([{ label: 'agent-a', children: [one, other] }])[0].children.length, 2);
});
