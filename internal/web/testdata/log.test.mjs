import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as l from '../static/log.js';

test('activityPath names only what differs from the default', () => {
  const ask = { kind: '', you: false, q: ' ' };
  assert.equal(l.activityPath(ask), '/api/activity');
  assert.equal(l.activityPath({ kind: 'auto-blocked', you: true, q: ' a&b c ' }, '12-34', 'x/1'), '/api/activity?kind=auto-blocked&you=1&q=a%26b+c&before=12-34&burst=x%2F1');
});

test('addTerm extends the search without repeating anything', () => {
  assert.equal(l.addTerm('', 'agent-a'), 'agent-a');
  assert.equal(l.addTerm('agent-a ', 'firetv'), 'agent-a firetv');
  assert.equal(l.addTerm('Agent-A firetv', 'agent-a'), 'Agent-A firetv');
});

test('burstText', () => {
  assert.deepEqual(l.burstText({ count: 395, span_ms: 11974 }, 'auto-blocked'), { what: '395 auto-blocked', span: '12 s' });
  assert.equal(l.burstText({ count: 300, open: true, span_ms: 0 }, 'auto-blocked').what, '300+ auto-blocked');
});

test('coverage admits when only a part was searched', () => {
  const when = () => '16 December';
  assert.equal(l.coverage('', null, true, when), 'Searched the whole log.');
  assert.equal(l.coverage('', null, false, when), 'This is where the log begins.');
  assert.equal(l.coverage('1-2', 'x', true, when), 'Searched back to 16 December.');
  assert.equal(l.coverage('1-2', 'x', false, when), 'Read back to 16 December.');
});

test('dayLabel', () => {
  const now = new Date(2026, 11, 18, 0, 5);
  assert.equal(l.dayLabel(new Date(2026, 11, 18, 0, 1), now), 'Today');
  assert.equal(l.dayLabel(new Date(2026, 11, 17, 23, 59), now), 'Yesterday');
  assert.equal(l.dayLabel(new Date(2026, 11, 16, 12), now), 'Wednesday 16 December');
});

test('every filter pill exists once', () => {
  assert.equal(new Set(l.KINDS.map(([k]) => k)).size, l.KINDS.length);
});

test("events: a pill of their own, short words, and only the important ones stand out", () => {
  assert.deepEqual(l.KINDS.at(-1), ["event", "Events"]);
  assert.deepEqual(l.outcomeWord("code for a new passkey issued"), ["code for a new passkey", "warn"]);
  assert.deepEqual(l.outcomeWord("emergency stop"), ["emergency stop", "denied"]);
  assert.deepEqual(l.outcomeWord("rule revoked"), ["rule revoked", "event"]);
});

test("rows and pills share the names of the colours", () => {
  const pills = new Set(l.KINDS.map(([kind]) => kind));
  for (const o of ["allowed", "approved", "denied", "blocked", "error", "timeout", "aborted", "running", "waiting"]) {
    assert.ok(pills.has(l.outcomeWord(o)[1].split(" ")[0]), o);
  }
});
