import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as r from '../static/rules.js';

const rule = (group, id) => ({ group, id });

test('sections: feste Reihenfolge, Leeres fehlt, jede Regel genau einmal', () => {
  const got = r.sections([rule('always', 1), rule('time', 2), rule('always', 3)]);
  assert.deepEqual(got.map((s) => [s.title, s.rules.map((x) => x.id)]), [['Time-limited', [2]], ['Always', [1, 3]]]);
  assert.deepEqual(r.sections([]), []);
});

test('sections: Festes aus der Konfiguration steht nach den eigenen dauerhaften Regeln', () => {
  const got = r.sections([rule('always', 1)], [{ id: 2 }]);
  assert.deepEqual(got.map((s) => [s.title, s.rules.map((x) => [x.id, Boolean(x.fixed)])]), [['Always', [[1, false], [2, true]]]]);
  assert.equal(r.sections([], [{ id: 2 }])[0].title, 'Always');
});

test('logQuery sucht nach Agent und Pfad, nicht nach Sitzung oder „everything“', () => {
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
