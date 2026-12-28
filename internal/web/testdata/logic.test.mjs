// Not part of go test. Run it with: node --test internal/web/testdata/*.test.mjs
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
  assert.equal(l.nothingPending({ airlock: false, requests: [] }), false); // Airlock being away does not mean done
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
  assert.equal(f(true, false, true), true); // the passkey window has the focus
  assert.equal(f(false, false, true), null); // do not report a loss
});

test('seen only with the list visible in the foreground', () => {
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

test('base64url and passkey conversion', () => {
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

test('messages are sentences', () => {
  for (const n of ['NotAllowedError', 'AbortError', 'InvalidStateError', 'other', undefined]) assert.match(l.passkeyMessage(n), /\.$/);
  for (const s of [400, 403, 404, 409, 429, 500]) assert.match(l.authMessage('/api/register/begin', s), /\.$/);
});

test('deviceName', () => {
  assert.equal(l.deviceName('(iPhone; CPU)', 5, true), 'iPhone, App');
  assert.equal(l.deviceName('(Macintosh; Intel)', 0, false), 'Mac');
  assert.equal(l.deviceName('(Macintosh; Intel)', 5, false), 'iPad');
});

const rect = (top, o = {}) => ({ left: 10, top, width: 200, height: 52, ...o });
// spot plays measurements [time, top, scroll position, user is scrolling, visible].
const spot = (...steps) => steps.reduce((s, [now, top, scrollY = 0, userScroll = false, free = true]) => l.track(s, rect(top), { now, scrollY, userScroll, free }), null);
const tap = (s, o = {}) => l.tapCounts({ spot: s, key: 'r1 once', now: 1000, read: true, detail: 1, down: { key: 'r1 once', rect: s?.rect, counted: true }, ...o });

test('a tap counts only once the button has been in the same place for 400 ms', () => {
  assert.equal(tap(spot([0, 300])), true);
  assert.equal(tap(spot([700, 300])), false);
  assert.equal(tap(spot([600, 300])), true);
  // A notice above disappears and the card moves up by 87 px.
  assert.equal(tap(spot([0, 300], [900, 213])), false);
  assert.equal(tap(spot([0, 300], [500, 213])), true);
  // While it stays put, a change elsewhere blocks nothing.
  assert.equal(tap(spot([0, 300], [900, 300], [950, 300])), true);
  // Slow drifting counts as movement, even if every step is small.
  assert.equal(tap(spot([0, 300], [940, 302], [960, 304], [980, 306])), false);
  assert.equal(tap(null), false);
});

test('own scrolling blocks only during the momentum', () => {
  assert.equal(tap(spot([0, 300], [800, 200, 100, true])), true);
  assert.equal(tap(spot([0, 300], [950, 200, 100, true])), false);
  // If the layout moves while scrolling, the full wait applies.
  assert.equal(tap(spot([0, 300], [800, 113, 100, true])), false);
  // If the browser changes the scroll position itself, that is not the user scrolling.
  assert.equal(tap(spot([0, 300], [800, 387, -87, false])), false);
  // If that makes up for a change above, the button stands still.
  assert.equal(tap(spot([0, 300], [900, 300, -87, false])), true);
});

test('press and release have to hit the same button in the same place', () => {
  const s = spot([0, 300]), down = { key: 'r1 once', rect: rect(300), counted: true };
  assert.equal(tap(s, { down }), true);
  assert.equal(tap(s, { down: { ...down, key: 'r1 tool15m' } }), false);
  assert.equal(tap(s, { down: { ...down, key: '' } }), false);
  assert.equal(tap(s, { down: { ...down, rect: rect(387) } }), false);
  // If it was too fresh when pressed, holding it for long does not help.
  assert.equal(tap(s, { down: { ...down, counted: false } }), false);
});

test('covered or off screen, the wait starts again', () => {
  // The button stood still, but was under “1 more open request” until just now.
  assert.equal(tap(spot([0, 300], [100, 300, 0, false, false], [900, 300])), false);
  assert.equal(tap(spot([0, 300], [100, 300, 0, false, false], [500, 300])), true);
  assert.equal(tap(spot([0, 300], [100, 300, 0, false, false])), false);
  // The user's scrolling does not shorten that either.
  assert.equal(tap(spot([0, 300, 0, false, false], [800, 200, 100, true])), false);
});

test('tool and agent have to be visible for 400 ms once', () => {
  const read = (...steps) => steps.reduce((s, [now, free]) => l.trackRead(s, { now, free }), null);
  assert.equal(read([0, true]).done, false);
  assert.equal(read([0, true], [399, true]).done, false);
  assert.equal(read([0, true], [400, true]).done, true);
  // The name was visible for long enough before it was covered, and that stays true.
  assert.equal(read([0, true], [500, false]).done, true);
  assert.equal(read([0, true], [500, false], [510, false]).done, true);
  assert.equal(read([0, true], [300, false], [350, true], [700, true]).done, false);
  assert.equal(read([0, false], [5000, false]).done, false);
  assert.equal(tap(spot([0, 300]), { read: false }), false);
});

test('without a press only a click from the keyboard always counts', () => {
  const moved = spot([0, 300], [990, 213]), still = spot([0, 300]);
  assert.equal(tap(moved, { down: null, read: false, detail: 0 }), true);
  // Fingers whose press got lost: the page hung, pointercancel, double tap.
  assert.equal(tap(moved, { down: null }), false);
  assert.equal(tap(still, { down: null }), true);
  assert.equal(tap(still, { down: null, detail: 2 }), true);
  assert.equal(tap(still, { down: null, read: false }), false);
  assert.equal(tap(spot([0, 300], [900, 300, 0, false, false]), { down: null }), false);
});

test('pressFor: a press expires 1 s after letting go', () => {
  const held = { up: null }, done = { up: 100 };
  assert.equal(l.pressFor(null, 50), null);
  assert.equal(l.pressFor(done, 110), done);
  assert.equal(l.pressFor(held, 3000), held);
  assert.equal(l.pressFor(done, 1200), null);
});

test('short messages fit in the header, long ones and errors do not', () => {
  for (const t of ['Approved.', 'Denied.', l.WAIT_HINT]) assert.equal(l.isBrief(t, false), true, t);
  assert.equal(l.isBrief('Denied.', true), false);
  assert.equal(l.isBrief('Approved, plus 1 more waiting request.', false), false);
  assert.equal(l.isBrief('Incomprehensibility.', false), false); // a word does not wrap
});

test('probePoints are inside the rectangle', () => {
  for (const [w, h] of [[200, 52], [30, 16]]) {
    const ps = l.probePoints({ left: 10, top: 20, width: w, height: h });
    assert.equal(ps.length, 5);
    for (const [x, y] of ps) assert.ok(x > 10 && x < 10 + w && y > 20 && y < 20 + h);
  }
});

test('the order stays, new ones are added at the bottom', () => {
  assert.deepEqual(l.stableOrder(['b', 'c', 'x'], ['a', 'b', 'c', 'd']), ['b', 'c', 'a', 'd']);
  assert.deepEqual(l.stableOrder([], ['a', 'b']), ['a', 'b']);
});

test('the event stream is reopened regularly, except after “full”', () => {
  assert.equal(l.shouldOpen({ state: null, full: false }), true);
  assert.equal(l.shouldOpen({ state: 2, full: false }), true); // CLOSED, for example after a 502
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
  assert.equal(f(699), 0); // rounding
  assert.equal(l.linesLeft({ scrollHeight: 100, clientHeight: 100, scrollTop: 0, lineHeight: 20 }), 0);
});

test('codeFromHash accepts only a whole code', () => {
  assert.equal(l.codeFromHash('#code=0123456789ABCDEFGHJK'), '0123456789ABCDEFGHJK');
  for (const h of ['', '#', '#code=', '#code=abc', '#code=0123456789ABCDEFGHJK1', '#x=0123456789ABCDEFGHJK']) assert.equal(l.codeFromHash(h), '');
});

test('mayPull: only at the top, one finger, normal size, nothing selected', () => {
  const ok = { touches: 1, scrollY: 0, scale: 1, selecting: false, inner: false, allowed: true };
  assert.equal(l.mayPull(ok), true);
  assert.equal(l.mayPull({ ...ok, scrollY: -3 }), true);
  for (const o of [{ touches: 2 }, { scrollY: 5 }, { scale: 1.4 }, { selecting: true }, { inner: true }, { allowed: false }]) assert.equal(l.mayPull({ ...ok, ...o }), false, JSON.stringify(o));
});

test('pullOffset: a rubber band', () => {
  const f = (dy) => l.pullOffset(dy, 800);
  assert.equal(f(-20), 0);
  assert.ok(f(40) > 20 && f(40) < 24);
  assert.ok(f(200) - f(160) < f(80) - f(40)); // gets stiffer
  assert.ok(f(150) >= l.PULL_AT && f(100) < l.PULL_AT);
  assert.ok(f(5000) < 800);
});

test('spokes appear one after the other', () => {
  assert.deepEqual(l.spokes(0, 8), Array(8).fill(0));
  assert.deepEqual(l.spokes(l.PULL_AT, 8), Array(8).fill(1));
  assert.deepEqual(l.spokes(20 + (l.PULL_AT - 20) / 2, 8), [1, 1, 1, 1, 0, 0, 0, 0]);
});

test('share: the part of the time that is left', () => {
  const a = '2026-12-22T10:00:00Z', b = '2026-12-22T10:10:00Z', at = (m) => Date.parse('2026-12-22T10:00:00Z') + m * 60000;
  assert.equal(l.share(a, b, at(0)), 1);
  assert.equal(l.share(a, b, at(5)), 0.5);
  assert.equal(l.share(a, b, at(11)), 0);
  assert.equal(l.share(a, b, at(-1)), 1);
  assert.equal(l.share(b, a, at(5)), 0, 'end before start');
  assert.equal(l.share(undefined, b, at(5)), 0, 'without a start');
});

test('timeline: sets the width as scaleX and changes colour shortly before expiry', () => {
  const el = (tag, props = {}, ...kids) => ({ tag, props, kids, style: {}, classList: { on: new Set(), toggle(c, v) { if (v) this.on.add(c); else this.on.delete(c); } } });
  const t = l.timeline(el, '2026-12-22T10:00:00Z', '2026-12-22T10:10:00Z');
  t.update(Date.parse('2026-12-22T10:09:00Z'));
  assert.equal(t.node.kids[0].style.transform, 'scaleX(0.1000)');
  assert.ok(t.node.classList.on.has('low'));
});

test('TestMiddleKeepsTheEnd', () => {
  assert.equal(l.middle('living-room'), 'living-room');
  const cut = l.middle('/sdcard/Download/moonfin-androidtv-v2.1.0-release.apk');
  assert.ok(cut.startsWith('/sdcard') && cut.includes(' … ') && cut.endsWith('v2.1.0-release.apk'), cut);
  assert.equal([...cut].length, 32);
  assert.equal(l.middle('a\n\nb'), 'a b');
  assert.ok(!l.middle('😀'.repeat(50)).includes('\ufffd'));
});
