// Decisions of the page without access to browser or network, so that each can be tested alone
// (node --test internal/web/testdata/logic.test.mjs).

// latest runs work one at a time, so that no older answer overwrites a newer one. A call during a run asks for one
// more run, because the answer under way may be from before the change; the promise covers that run, too.
// unlessRunning is for timers, which have no change to show.
export function latest(work) {
  let running = null, again = false;
  async function go() {
    try {
      do { again = false; await work(); } while (again);
    } finally { running = null; }
  }
  const run = () => {
    if (running) again = true; else running = go();
    return running;
  };
  run.unlessRunning = () => running || run();
  return run;
}

export const isInstalled = ({ iosStandalone, displayMode }) => iosStandalone === true || displayMode === true;

// pushStep: what the page offers about notifications.
export function pushStep({ installed, supported, permission }) {
  if (!installed) return 'guide';
  if (!supported) return 'unsupported';
  if (permission === 'granted') return 'subscribe';
  return permission === 'denied' ? 'blocked' : 'offer';
}

// foreground: true or false is reported, null means: report nothing. The window for Face ID or Touch ID takes the
// focus from the page although the user is sitting right in front of it.
export function foreground({ visible, focused, prompting }) {
  if (visible && (focused || prompting)) return true;
  return prompting ? null : false;
}

// seenNow: which requests are now reported as shown.
export const seenNow = ({ foreground, listOpen, onScreen, confirmed }) =>
  foreground === true && listOpen ? onScreen.filter((id) => !confirmed.has(id)) : [];

// nothingPending is only true if Airlock has said so.
export const nothingPending = (state) => Boolean(state && state.airlock) && state.requests.length === 0;

// closeNotifications closes all and says whether some may be left. Safari ignores close() for the first 30 s or so,
// so the page asks again every second.
export async function closeNotifications(registration) {
  const list = await registration.getNotifications();
  for (const n of list) n.close();
  return list.length > 0;
}

export function remaining(expires, now) {
  const s = Math.floor((Date.parse(expires) - now) / 1000);
  if (!(s > 0)) return 'expired';
  return s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min left` : `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')} left`;
}

export function fromB64(s) {
  const raw = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}

export function toB64(buf) {
  let raw = '';
  for (const b of new Uint8Array(buf)) raw += String.fromCharCode(b);
  return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function sameBytes(a, b) {
  const x = new Uint8Array(a || []), y = new Uint8Array(b || []);
  return x.length === y.length && x.every((v, i) => v === y[i]);
}

const ids = (list) => (list || []).map((c) => ({ ...c, id: fromB64(c.id) }));

export function getOptions({ publicKey: o }) {
  return { ...o, challenge: fromB64(o.challenge), allowCredentials: ids(o.allowCredentials) };
}

export function createOptions({ publicKey: o }) {
  return { ...o, challenge: fromB64(o.challenge), user: { ...o.user, id: fromB64(o.user.id) }, excludeCredentials: ids(o.excludeCredentials) };
}

export function credentialJSON(c) {
  const r = c.response, out = { clientDataJSON: toB64(r.clientDataJSON) };
  if (r.attestationObject) out.attestationObject = toB64(r.attestationObject);
  if (r.authenticatorData) out.authenticatorData = toB64(r.authenticatorData);
  if (r.signature) out.signature = toB64(r.signature);
  if (r.userHandle) out.userHandle = toB64(r.userHandle);
  return { id: c.id, rawId: toB64(c.rawId), type: c.type, response: out };
}

export function passkeyMessage(name) {
  switch (name) {
    case 'NotAllowedError':
    case 'AbortError':
      return 'Passkey prompt cancelled. Nothing happened.';
    case 'InvalidStateError':
      return 'This device already has a passkey for Warden.';
    case 'NotSupportedError':
      return 'This device can’t create the kind of passkey needed.';
  }
  return 'The passkey prompt didn’t work. Try again.';
}

// authMessage: sentences for the sign-in routes, which only return short texts.
export function authMessage(path, status) {
  if (path.startsWith('/api/register/')) {
    if (status === 409) return 'This passkey is already registered.';
    if (status === 429) return 'Too many wrong codes. Wait a minute.';
    if (status === 403 || status === 400) {
      return path.endsWith('begin') ? 'The code is wrong or expired. Get a new one in Settings on a signed-in device.' : 'The passkey was not created. Get a new code and start again.';
    }
  }
  if (path.startsWith('/api/login/') && status === 403) return 'Sign-in refused. Try again.';
  if (status === 503) return 'Overloaded right now, please try again shortly.';
  if (status === 404) return 'That no longer exists.';
  return 'Something went wrong in Warden. Try again.';
}

export function deviceName(ua, touch, installed) {
  const device = /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) || (/Macintosh/.test(ua) && touch > 1) ? 'iPad' : /Macintosh/.test(ua) ? 'Mac' : 'Browser';
  return installed ? `${device}, App` : device;
}

// Protection against accidental taps. A tap only counts if this very button has been for a while where the finger hits
// it. What moved it does not matter: only its position is measured.
export const SETTLE = 400;
const SCROLL_SETTLE = 150;

const near = (a, b) => Math.abs(a - b) <= 3;
const sameBox = (a, b) => near(a.left, b.left) && near(a.width, b.width) && near(a.height, b.height);
const samePlace = (a, b) => sameBox(a, b) && near(a.top, b.top);

// probePoints: the centre and just inside the corners, where rounded corners still belong to the button.
export function probePoints({ left, top, width, height }) {
  const dx = Math.min(8, width / 4), dy = Math.min(8, height / 4), right = left + width, bottom = top + height;
  return [[left + width / 2, top + height / 2], [left + dx, top + dy], [right - dx, top + dy], [left + dx, bottom - dy], [right - dx, bottom - dy]];
}

// track follows the position of a button: since is when it came to rest. If only the user scrolled (same position in
// the document), the shorter wait since scrolled applies instead. While the button is not fully visible, it is not at
// rest.
export function track(prev, rect, { now, scrollY, userScroll, free }) {
  const doc = rect.top + scrollY, fresh = { rect, doc, since: free ? now : Infinity, scrolled: -Infinity };
  if (!free || !prev || prev.since === Infinity) return fresh;
  // rect keeps its first value, otherwise slow drifting would never be noticed.
  if (samePlace(prev.rect, rect)) return { ...prev, doc };
  if (userScroll && sameBox(prev.rect, rect) && near(prev.doc, doc)) return { ...prev, rect, scrolled: now };
  return fresh;
}

// trackRead remembers whether tool and agent of a card have been visible for long enough once. Every change is
// measured, so the previous state held until this measurement.
export function trackRead(prev, { now, free }) {
  if (prev?.done || (prev && now - prev.since >= SETTLE)) return { since: Infinity, done: true };
  return { since: !free ? Infinity : Math.min(prev?.since ?? Infinity, now), done: false };
}

export const settled = (spot, now) => Boolean(spot) && now - spot.since >= SETTLE && now - spot.scrolled >= SCROLL_SETTLE;

// pressFor: the press that belongs to a click. 1 s after letting go it belongs to none.
export const pressFor = (down, now) => (down && (down.up === null || now - down.up <= 1000) ? down : null);

// tapCounts decides about a click. detail 0 comes from a key or a screen reader; those follow the focus, not the
// position. down is what was under the finger when it pressed. It can be missing, for example if the page hung; even
// then the button has to be at rest and visible.
export function tapCounts({ spot, key, now, down, read, detail }) {
  if (detail === 0) return true;
  if (!read || !settled(spot, now)) return false;
  return !down || (down.counted && down.key === key && samePlace(down.rect, spot.rect));
}

export const WAIT_HINT = 'Wait a moment, then tap';
// isBrief: fits next to the buttons in the header, even at 320 px (two lines of twelve characters).
export const isBrief = (text, error) => !error && text.length <= 24 && text.split(' ').every((w) => w.length <= 12);

export function stableOrder(before, next) {
  const open = new Set(next), old = new Set(before);
  return [...before.filter((id) => open.has(id)), ...next.filter((id) => !old.has(id))];
}

// shouldOpen: state is EventSource.readyState. After an error status the browser gives up by itself (2). After “full”
// (full) it stays closed, otherwise many tabs would push each other out in turn.
export const shouldOpen = ({ state, full }) => !full && (state === null || state === 2);
export const pollEvery = ({ full, foreground }) => (full && foreground ? 2000 : 5000);

export function linesLeft({ scrollHeight, clientHeight, scrollTop, lineHeight }) {
  const left = scrollHeight - clientHeight - scrollTop;
  return left < 4 ? 0 : Math.ceil(left / lineHeight);
}

// codeFromHash reads the one-time code from a link such as /#code=ABCD…; anything else gives ''.
export const codeFromHash = (hash) => /^#code=([0-9A-Z]{20})$/.exec(hash)?.[1] || '';

// Pull to refresh: from PULL_AT on (distance after damping) the page reloads.
export const PULL_AT = 72;
// A rubber band as in iOS: at first a good half of the finger's way, then stiffer and stiffer, never more than height.
export const pullOffset = (dy, height) => (dy <= 0 ? 0 : (1 - 1 / ((dy * 0.55) / height + 1)) * height);
// spokes: opacity of the spokes. They appear one after the other, at PULL_AT all are there. The first points stay
// empty, because the wheel is still behind the header then.
export const spokes = (px, n) => Array.from({ length: n }, (_, i) => Math.max(0, Math.min(1, ((px - 20) / (PULL_AT - 20)) * n - i)));
// Only at the very top, with one finger, at normal size and without selected text. Zoomed in, the finger moves the
// view; while selecting, it drags the selection.
export const mayPull = ({ touches, scrollY, scale, selecting, inner, allowed }) =>
  Boolean(allowed) && touches === 1 && scrollY <= 0 && scale < 1.01 && !selecting && !inner;

// share: the part of the time left until expiry, 1 at the start, 0 at the end. 0 without valid times.
export function share(start, end, now) {
  const s = Date.parse(start), e = Date.parse(end);
  if (!(e > s)) return 0;
  return Math.min(1, Math.max(0, (e - now) / (e - s)));
}

// timeline: a line on the upper edge that shrinks until expiry, for waiting requests and time-limited rules. update(now)
// sets the width every second; the smooth motion is CSS only, so that prefers-reduced-motion can turn it off.
export function timeline(el, start, end) {
  const bar = el('span'), node = el('div', { class: 'timeline', 'aria-hidden': 'true' }, bar);
  return {
    node,
    update(now) {
      const f = share(start, end, now);
      bar.style.transform = `scaleX(${f.toFixed(4)})`;
      node.classList.toggle('low', f < 0.2);
    },
  };
}

// middle shortens a long value for one line and keeps its end: for a path or file name, that is what tells two apart.
export function middle(text, max = 32) {
  const chars = [...text.replace(/\s+/g, ' ')];
  if (chars.length <= max) return chars.join('');
  const head = Math.floor((max - 3) / 3);
  return `${chars.slice(0, head).join('')} … ${chars.slice(head + 3 - max).join('')}`;
}
