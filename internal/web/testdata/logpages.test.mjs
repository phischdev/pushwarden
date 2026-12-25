import { test } from 'node:test';
import assert from 'node:assert/strict';
import { emptyBook, put, gap, cursorAt, unfinished } from '../static/logpages.js';

const at = (n) => new Date(1.8e12 + n * 1000).toISOString();
const call = (n, o = {}) => ({ id: `c${n}`, pos: n, at: at(n), kind: 'approved', ...o });
const event = (n) => ({ id: `e${n}`, at: at(n), kind: 'event' });
const cur = (n) => `${n}-${1.8e12 + n * 1000}`;
const ids = (book) => book.items.map((i) => i.id).join(' ');

test('Seiten hängen sich unten an, ohne Lücke und ohne Doppelte', () => {
  let b = put(emptyBook, { items: [call(9), event(8), call(7)], next: cur(7), since: 's1' });
  assert.equal(b.next, cur(7));
  b = put(b, { items: [call(6), event(5)], next: cur(4), since: 's2' }, b.next);
  b = put(b, { items: [call(2)] }, b.next);
  assert.equal(ids(b), 'c9 e8 c7 c6 e5 c2');
  assert.equal(b.next, '');
});

test('Auffrischen ersetzt nur die oberste Seite und lässt den Rest samt Ende stehen', () => {
  let b = put(emptyBook, { items: [call(9, { kind: 'open' }), call(7)], next: cur(7) });
  b = put(b, { items: [call(6), event(5), call(4)], next: cur(4), since: 'tief' }, b.next);
  b = put(b, { items: [call(11), event(10), call(9, { kind: 'denied' })], next: cur(9) });
  assert.equal(ids(b), 'c11 e10 c9 c7 c6 e5 c4');
  assert.equal(b.items[2].kind, 'denied');
  assert.deepEqual([b.next, b.since], [cur(4), 'tief']);
});

test('Eine Folge, die oben weiterwächst, steht nur einmal da', () => {
  let b = put(emptyBook, { items: [call(20, { id: 'old', burst: { count: 5 } }), call(10)], next: cur(10) });
  b = put(b, { items: [call(20, { id: 'old', at: at(30), burst: { count: 9 } })], next: cur(20) });
  assert.equal(ids(b), 'old c10');
  assert.equal(b.items[0].burst.count, 9);
});

test('gap erkennt, dass zwischen neu und alt etwas fehlt', () => {
  const b = put(emptyBook, { items: [call(9), call(7)], next: cur(7) });
  assert.equal(gap(b, { items: [call(30)], next: cur(20) }), true);
  assert.equal(gap(b, { items: [call(12), call(9)], next: cur(9) }), false);
  assert.equal(gap(b, { items: [call(30)], next: '' }), false);
  assert.equal(gap(emptyBook, { items: [], next: cur(3) }), false);
});

test('Ein Aufruf weiter unten, der fertig wird, wird an seiner Stelle ersetzt', () => {
  let b = put(emptyBook, { items: [call(9), call(7)], next: cur(7) });
  b = put(b, { items: [call(6), call(5, { kind: 'open' }), call(4)], next: cur(4) }, b.next);
  const [waiting] = unfinished(b, { next: cur(7) });
  assert.equal(waiting.id, 'c5');
  assert.equal(cursorAt(waiting), `6-${1.8e12 + 5001}`);
  b = put(b, { items: [call(5), call(4)], next: cur(4) }, cursorAt(waiting));
  assert.equal(ids(b), 'c9 c7 c6 c5 c4');
  assert.equal(b.items[3].kind, 'approved');
  assert.deepEqual(unfinished(b, { next: '' }), []);
});

test('Ereignisse allein: Die Zeit trennt die Seiten', () => {
  const only = (n) => `9007199254740991-${1.8e12 + n * 1000}`;
  let b = put(emptyBook, { items: [event(9), event(8)], next: only(8) });
  b = put(b, { items: [event(3)] }, b.next);
  assert.equal(ids(b), 'e9 e8 e3');
});
