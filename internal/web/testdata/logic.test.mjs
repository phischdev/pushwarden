// Läuft nicht mit go test. Von Hand: node --test internal/web/testdata/logic.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import * as l from '../static/logic.js';

test('TestPushOnlyInInstalledApp', () => {
  for (const permission of ['default', 'granted', 'denied']) {
    assert.equal(l.pushStep({ installed: false, supported: true, permission }), 'guide');
  }
  assert.equal(l.pushStep({ installed: true, supported: true, permission: 'default' }), 'offer');
  assert.equal(l.pushStep({ installed: true, supported: true, permission: 'granted' }), 'subscribe');
  assert.equal(l.pushStep({ installed: true, supported: true, permission: 'denied' }), 'blocked');
  assert.equal(l.pushStep({ installed: true, supported: false }), 'unsupported');
  assert.equal(l.isInstalled({ iosStandalone: undefined, displayMode: false }), false);
  assert.equal(l.isInstalled({ iosStandalone: true, displayMode: false }), true);
  assert.equal(l.isInstalled({ displayMode: true }), true);
});

test('TestNotificationsClosedWhenNothingPending', async () => {
  assert.equal(l.nothingPending({ airlock: true, requests: [] }), true);
  assert.equal(l.nothingPending({ airlock: true, requests: [{}] }), false);
  assert.equal(l.nothingPending({ airlock: false, requests: [] }), false); // Airlock weg heißt nicht erledigt
  assert.equal(l.nothingPending(null), false);
  let open = 2, tries = 0;
  const reg = { getNotifications: async () => Array.from({ length: open }, () => ({ close() { if (tries > 2) open--; } })) };
  while (await l.closeNotifications(reg)) tries++;
  assert.equal(open, 0);
});

test('foreground', () => {
  const f = (visible, focused, prompting) => l.foreground({ visible, focused, prompting });
  assert.equal(f(true, true, false), true);
  assert.equal(f(true, false, false), false);
  assert.equal(f(false, true, false), false);
  assert.equal(f(true, false, true), true); // Passkey-Fenster hat den Fokus
  assert.equal(f(false, false, true), null); // keinen Verlust melden
});

test('seen nur bei sichtbarer Liste im Vordergrund', () => {
  const s = (o) => l.seenNow({ foreground: true, listOpen: true, onScreen: ['a', 'b'], confirmed: new Set(['a']), ...o });
  assert.deepEqual(s({}), ['b']);
  assert.deepEqual(s({ foreground: false }), []);
  assert.deepEqual(s({ foreground: null }), []);
  assert.deepEqual(s({ listOpen: false }), []);
  assert.deepEqual(s({ onScreen: [] }), []);
});

test('remaining', () => {
  assert.equal(l.remaining('2026-01-01T00:05:00Z', Date.parse('2026-01-01T00:00:55Z')), '4:05 left');
  assert.equal(l.remaining('2026-01-01T02:05:00Z', Date.parse('2026-01-01T00:00:00Z')), '2 h 5 min left');
  assert.equal(l.remaining('2026-01-01T00:00:00Z', Date.parse('2026-01-01T00:00:00Z')), 'expired');
  assert.equal(l.remaining('0001-01-01T00:00:00Z', Date.now()), 'expired');
});

test('base64url und Passkey-Umwandlung', () => {
  const all = Uint8Array.from({ length: 256 }, (_, i) => i);
  assert.deepEqual(l.fromB64(l.toB64(all)), all);
  assert.ok(!/[+/=]/.test(l.toB64(all)));
  const g = l.getOptions({ publicKey: { challenge: 'AQI', allowCredentials: [{ type: 'public-key', id: 'Aw' }], rpId: 'x', userVerification: 'required' } });
  assert.deepEqual([...g.challenge, ...g.allowCredentials[0].id], [1, 2, 3]);
  assert.equal(g.userVerification, 'required');
  const c = l.createOptions({ publicKey: { challenge: 'AQ', user: { id: 'Ag', name: 'p' } } });
  assert.deepEqual([...c.user.id], [2]);
  assert.deepEqual(c.excludeCredentials, []);
  assert.ok(l.sameBytes(new Uint8Array([1]).buffer, new Uint8Array([1])));
  assert.ok(!l.sameBytes(null, new Uint8Array([1])));
});

test('Meldungen sind Sätze', () => {
  for (const n of ['NotAllowedError', 'AbortError', 'InvalidStateError', 'sonst', undefined]) assert.match(l.passkeyMessage(n), /\.$/);
  for (const s of [400, 403, 404, 409, 429, 500]) assert.match(l.authMessage('/api/register/begin', s), /\.$/);
});

test('deviceName', () => {
  assert.equal(l.deviceName('(iPhone; CPU)', 5, true), 'iPhone, App');
  assert.equal(l.deviceName('(Macintosh; Intel)', 0, false), 'Mac');
  assert.equal(l.deviceName('(Macintosh; Intel)', 5, false), 'iPad');
});

const rect = (top, o = {}) => ({ left: 10, top, width: 200, height: 52, ...o });
// spot spielt Messungen [Zeit, oben, Scrollstand, scrollt der Nutzer, liegt frei] durch.
const spot = (...steps) => steps.reduce((s, [now, top, scrollY = 0, userScroll = false, free = true]) => l.track(s, rect(top), { now, scrollY, userScroll, free }), null);
const tap = (s, o = {}) => l.tapCounts({ spot: s, key: 'r1 once', now: 1000, read: true, detail: 1, down: { key: 'r1 once', rect: s?.rect, counted: true }, ...o });

test('Tipp zählt erst, wenn der Knopf 400 ms an derselben Stelle steht', () => {
  assert.equal(tap(spot([0, 300])), true);
  assert.equal(tap(spot([700, 300])), false);
  assert.equal(tap(spot([600, 300])), true);
  // I1: Ein Hinweis darüber verschwindet, die Karte rückt 87 px hoch.
  assert.equal(tap(spot([0, 300], [900, 213])), false);
  assert.equal(tap(spot([0, 300], [500, 213])), true);
  // Bleibt er stehen, sperrt eine Änderung anderswo nichts.
  assert.equal(tap(spot([0, 300], [900, 300], [950, 300])), true);
  // Langsames Wandern zählt als Bewegung, auch wenn jeder Schritt klein ist.
  assert.equal(tap(spot([0, 300], [940, 302], [960, 304], [980, 306])), false);
  assert.equal(tap(null), false);
});

test('eigenes Scrollen sperrt nur während des Schwungs', () => {
  assert.equal(tap(spot([0, 300], [800, 200, 100, true])), true);
  assert.equal(tap(spot([0, 300], [950, 200, 100, true])), false);
  // Rutscht beim Scrollen zugleich das Layout, gilt die volle Frist.
  assert.equal(tap(spot([0, 300], [800, 113, 100, true])), false);
  // Verschiebt der Browser den Scrollstand selbst, ist das kein Scrollen des Nutzers.
  assert.equal(tap(spot([0, 300], [800, 387, -87, false])), false);
  // Gleicht er damit eine Änderung oben aus, steht der Knopf still.
  assert.equal(tap(spot([0, 300], [900, 300, -87, false])), true);
});

test('Drücken und Loslassen müssen denselben Knopf an derselben Stelle treffen', () => {
  const s = spot([0, 300]), down = { key: 'r1 once', rect: rect(300), counted: true };
  assert.equal(tap(s, { down }), true);
  assert.equal(tap(s, { down: { ...down, key: 'r1 tool15m' } }), false);
  assert.equal(tap(s, { down: { ...down, key: '' } }), false);
  assert.equal(tap(s, { down: { ...down, rect: rect(387) } }), false);
  // War er beim Drücken noch frisch, hilft langes Halten nicht.
  assert.equal(tap(s, { down: { ...down, counted: false } }), false);
});

test('verdeckt oder außerhalb des Bildes beginnt die Frist neu', () => {
  // N1: Der Knopf stand still, lag aber bis eben unter „Noch 1 offene Anfrage“.
  assert.equal(tap(spot([0, 300], [100, 300, 0, false, false], [900, 300])), false);
  assert.equal(tap(spot([0, 300], [100, 300, 0, false, false], [500, 300])), true);
  assert.equal(tap(spot([0, 300], [100, 300, 0, false, false])), false);
  // Auch Scrollen des Nutzers kürzt das nicht ab.
  assert.equal(tap(spot([0, 300, 0, false, false], [800, 200, 100, true])), false);
});

test('Werkzeug und Agent müssen einmal 400 ms frei zu sehen gewesen sein', () => {
  const read = (...steps) => steps.reduce((s, [now, free]) => l.trackRead(s, { now, free }), null);
  assert.equal(read([0, true]).done, false);
  assert.equal(read([0, true], [399, true]).done, false);
  assert.equal(read([0, true], [400, true]).done, true);
  // Bis zum Verdecken war der Name lange genug zu sehen, danach bleibt es dabei.
  assert.equal(read([0, true], [500, false]).done, true);
  assert.equal(read([0, true], [500, false], [510, false]).done, true);
  assert.equal(read([0, true], [300, false], [350, true], [700, true]).done, false);
  assert.equal(read([0, false], [5000, false]).done, false);
  assert.equal(tap(spot([0, 300]), { read: false }), false);
});

test('ohne Drücken gilt nur ein Tastenklick immer', () => {
  const moved = spot([0, 300], [990, 213]), still = spot([0, 300]);
  assert.equal(tap(moved, { down: null, read: false, detail: 0 }), true);
  // Finger, deren Drücken verloren ging: Seite hing, pointercancel, Doppeltipp.
  assert.equal(tap(moved, { down: null }), false);
  assert.equal(tap(still, { down: null }), true);
  assert.equal(tap(still, { down: null, detail: 2 }), true);
  assert.equal(tap(still, { down: null, read: false }), false);
  assert.equal(tap(spot([0, 300], [900, 300, 0, false, false]), { down: null }), false);
});

test('pressFor: Drücken verfällt 1 s nach dem Loslassen', () => {
  const held = { up: null }, done = { up: 100 };
  assert.equal(l.pressFor(null, 50), null);
  assert.equal(l.pressFor(done, 110), done);
  assert.equal(l.pressFor(held, 3000), held);
  assert.equal(l.pressFor(done, 1200), null);
});

test('kurze Meldungen passen in die Kopfzeile, lange und Fehler nicht', () => {
  for (const t of ['Freigegeben.', 'Abgelehnt.', l.WAIT_HINT]) assert.equal(l.isBrief(t, false), true, t);
  assert.equal(l.isBrief('Abgelehnt.', true), false);
  assert.equal(l.isBrief('Freigegeben, dazu 1 weitere wartende Anfrage.', false), false);
  assert.equal(l.isBrief('Donaudampfschifffahrt.', false), false); // ein Wort bricht nicht um
});

test('probePoints liegen im Rechteck', () => {
  for (const [w, h] of [[200, 52], [30, 16]]) {
    const ps = l.probePoints({ left: 10, top: 20, width: w, height: h });
    assert.equal(ps.length, 5);
    for (const [x, y] of ps) assert.ok(x > 10 && x < 10 + w && y > 20 && y < 20 + h);
  }
});

test('Reihenfolge bleibt, Neues kommt unten dazu', () => {
  assert.deepEqual(l.stableOrder(['b', 'c', 'x'], ['a', 'b', 'c', 'd']), ['b', 'c', 'a', 'd']);
  assert.deepEqual(l.stableOrder([], ['a', 'b']), ['a', 'b']);
});

test('Ereignisstrom wird im Takt neu geöffnet, außer nach voll', () => {
  assert.equal(l.shouldOpen({ state: null, full: false }), true);
  assert.equal(l.shouldOpen({ state: 2, full: false }), true); // CLOSED, z. B. nach einem 502
  assert.equal(l.shouldOpen({ state: 0, full: false }), false);
  assert.equal(l.shouldOpen({ state: 1, full: false }), false);
  assert.equal(l.shouldOpen({ state: 2, full: true }), false);
  assert.equal(l.pollEvery({ full: true, foreground: true }), 2000);
  assert.equal(l.pollEvery({ full: true, foreground: false }), 5000);
  assert.equal(l.pollEvery({ full: false, foreground: true }), 5000);
});

test('linesLeft', () => {
  const f = (scrollTop) => l.linesLeft({ scrollHeight: 1000, clientHeight: 300, scrollTop, lineHeight: 20 });
  assert.equal(f(0), 35);
  assert.equal(f(690), 1);
  assert.equal(f(699), 0); // Rundung
  assert.equal(l.linesLeft({ scrollHeight: 100, clientHeight: 100, scrollTop: 0, lineHeight: 20 }), 0);
});

test('codeFromHash nimmt nur einen ganzen Code', () => {
  assert.equal(l.codeFromHash('#code=0123456789ABCDEFGHJK'), '0123456789ABCDEFGHJK');
  for (const h of ['', '#', '#code=', '#code=abc', '#code=0123456789ABCDEFGHJK1', '#x=0123456789ABCDEFGHJK']) assert.equal(l.codeFromHash(h), '');
});

test('mayPull: nur oben, ein Finger, normale Größe, nichts markiert', () => {
  const ok = { touches: 1, scrollY: 0, scale: 1, selecting: false, inner: false, allowed: true };
  assert.equal(l.mayPull(ok), true);
  assert.equal(l.mayPull({ ...ok, scrollY: -3 }), true);
  for (const o of [{ touches: 2 }, { scrollY: 5 }, { scale: 1.4 }, { selecting: true }, { inner: true }, { allowed: false }]) assert.equal(l.mayPull({ ...ok, ...o }), false, JSON.stringify(o));
});

test('pullOffset: Gummiband', () => {
  const f = (dy) => l.pullOffset(dy, 800);
  assert.equal(f(-20), 0);
  assert.ok(f(40) > 20 && f(40) < 24);
  assert.ok(f(200) - f(160) < f(80) - f(40)); // wird zäher
  assert.ok(f(150) >= l.PULL_AT && f(100) < l.PULL_AT);
  assert.ok(f(5000) < 800);
});

test('spokes: Striche erscheinen nacheinander', () => {
  assert.deepEqual(l.spokes(0, 8), Array(8).fill(0));
  assert.deepEqual(l.spokes(l.PULL_AT, 8), Array(8).fill(1));
  assert.deepEqual(l.spokes(20 + (l.PULL_AT - 20) / 2, 8), [1, 1, 1, 1, 0, 0, 0, 0]);
});

test('share: Anteil der verbleibenden Zeit für die Zeitleiste', () => {
  const a = '2026-12-22T10:00:00Z', b = '2026-12-22T10:10:00Z', at = (m) => Date.parse('2026-12-22T10:00:00Z') + m * 60000;
  assert.equal(l.share(a, b, at(0)), 1);
  assert.equal(l.share(a, b, at(5)), 0.5);
  assert.equal(l.share(a, b, at(11)), 0);
  assert.equal(l.share(a, b, at(-1)), 1);
  assert.equal(l.share(b, a, at(5)), 0, 'Ende vor Anfang');
  assert.equal(l.share(undefined, b, at(5)), 0, 'ohne Anfang');
});

test('timeline: setzt die Breite als scaleX und färbt kurz vor Ablauf', () => {
  const el = (tag, props = {}, ...kids) => ({ tag, props, kids, style: {}, classList: { on: new Set(), toggle(c, v) { if (v) this.on.add(c); else this.on.delete(c); } } });
  const t = l.timeline(el, '2026-12-22T10:00:00Z', '2026-12-22T10:10:00Z');
  t.update(Date.parse('2026-12-22T10:09:00Z'));
  assert.equal(t.node.kids[0].style.transform, 'scaleX(0.1000)');
  assert.ok(t.node.classList.on.has('low'));
});
