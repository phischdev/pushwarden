import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as r from '../static/rules.js';

const rule = (group, id) => ({ group, id });

test('sections: fixed order, empty ones left out, every rule exactly once', () => {
  const got = r.sections([rule('always', 1), rule('time', 2), rule('always', 3)]);
  assert.deepEqual(got.map((s) => [s.title, s.rules.map((x) => x.id)]), [['Time-limited', [2]], ['Always', [1, 3]]]);
  assert.deepEqual(r.sections([]), []);
});

test('logQuery searches for agent and path, not for session or “everything”', () => {
  const c = (...l) => l.map((label) => ({ label }));
  assert.equal(r.logQuery({ who: c('agent-a', 'project-x'), what: c('firetv', 'elevated', 'everything') }), 'agent-a firetv elevated');
  assert.equal(r.logQuery({ who: c('agent-a'), what: c('firetv', 'elevated', 'install-apk') }), 'agent-a firetv elevated install-apk');
});

test('origin', () => {
  const when = () => '18 Dec, 14:02';
  assert.equal(r.origin({ by: 'iPhone, App', created: 'x' }, when), 'Set on iPhone, App, 18 Dec, 14:02');
  assert.equal(r.origin({ created: 'x' }, when), 'Set, 18 Dec, 14:02');
  assert.equal(r.origin({}, when), '');
});

test('TestChosenTimeSaysWhatWasPicked', () => {
  const rule = (min, more) => ({ group: 'time', created: '2026-01-01T10:00:00.200Z', expires: new Date(Date.parse('2026-01-01T10:00:00Z') + min * 60000).toISOString(), ...more });
  assert.equal(r.chosenTime(rule(15)), '15 min');
  assert.equal(r.chosenTime(rule(180)), '3 h');
  assert.equal(r.chosenTime(rule(3 * 1440)), '3 days');
  assert.equal(r.chosenTime({ group: 'always' }), 'always');
  assert.equal(r.chosenTime({ group: 'session' }), 'always');
  assert.equal(r.chosenTime({}), 'always');
  assert.equal(r.chosenTime({ group: 'time', expires: '2026-01-01T10:00:00Z' }), '');
});
