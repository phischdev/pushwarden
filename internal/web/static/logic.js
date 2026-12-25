// Entscheidungen der Seite ohne Zugriff auf Browser oder Netz, damit sie sich einzeln prüfen lassen
// (node --test internal/web/testdata/logic.test.mjs).

export const isInstalled = ({ iosStandalone, displayMode }) => iosStandalone === true || displayMode === true;

// pushStep: was die Seite zu Mitteilungen anbietet.
export function pushStep({ installed, supported, permission }) {
  if (!installed) return 'guide';
  if (!supported) return 'unsupported';
  if (permission === 'granted') return 'subscribe';
  return permission === 'denied' ? 'blocked' : 'offer';
}

// foreground: true oder false wird gemeldet, null heißt: nichts melden. Das Fenster für Face ID oder
// Touch ID nimmt der Seite den Fokus, obwohl der Nutzer gerade davor sitzt.
export function foreground({ visible, focused, prompting }) {
  if (visible && (focused || prompting)) return true;
  return prompting ? null : false;
}

// seenNow: welche Anfragen jetzt als angezeigt bestätigt werden.
export const seenNow = ({ foreground, listOpen, onScreen, confirmed }) =>
  foreground === true && listOpen ? onScreen.filter((id) => !confirmed.has(id)) : [];

// nothingPending ist nur dann wahr, wenn Airlock das auch gesagt hat.
export const nothingPending = (state) => Boolean(state && state.airlock) && state.requests.length === 0;

// closeNotifications schließt alles und sagt, ob noch etwas übrig sein kann. Safari ignoriert close() in
// den ersten rund 30 s, deshalb fragt die Seite jede Sekunde wieder.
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

// authMessage: Sätze für die Routen der Anmeldung, die nur kurze Texte liefern.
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
  if (path.startsWith('/api/passkeys/') && status === 409) return 'The last passkey can’t be removed.';
  if (status === 404) return 'That no longer exists.';
  return 'Something went wrong in Warden. Try again.';
}

export function deviceName(ua, touch, installed) {
  const device = /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) || (/Macintosh/.test(ua) && touch > 1) ? 'iPad' : /Macintosh/.test(ua) ? 'Mac' : 'Browser';
  return installed ? `${device}, App` : device;
}

// Tippschutz. Ein Tipp gilt nur, wenn genau dieser Knopf schon eine Weile dort steht, wo der Finger ihn
// trifft. Wodurch er sich bewegt hat, ist gleichgültig: Gemessen wird nur seine Lage.
export const SETTLE = 400;
const SCROLL_SETTLE = 150;

const near = (a, b) => Math.abs(a - b) <= 3;
const sameBox = (a, b) => near(a.left, b.left) && near(a.width, b.width) && near(a.height, b.height);
const samePlace = (a, b) => sameBox(a, b) && near(a.top, b.top);

// probePoints: Mitte und knapp innerhalb der Ecken, wo auch runde Ecken noch dazugehören.
export function probePoints({ left, top, width, height }) {
  const dx = Math.min(8, width / 4), dy = Math.min(8, height / 4), right = left + width, bottom = top + height;
  return [[left + width / 2, top + height / 2], [left + dx, top + dy], [right - dx, top + dy], [left + dx, bottom - dy], [right - dx, bottom - dy]];
}

// track führt die Lage eines Knopfs fort: since ist der Beginn der Ruhe. Hat nur der Nutzer gescrollt
// (gleiche Lage im Dokument), gilt stattdessen die kürzere Frist seit scrolled. Ist der Knopf nicht ganz
// frei zu sehen, beginnt die Ruhe erst, wenn er es wieder ist.
export function track(prev, rect, { now, scrollY, userScroll, free }) {
  const doc = rect.top + scrollY, fresh = { rect, doc, since: free ? now : Infinity, scrolled: -Infinity };
  if (!free || !prev || prev.since === Infinity) return fresh;
  // rect bleibt der Anfangswert, sonst fiele langsames Wandern nie auf.
  if (samePlace(prev.rect, rect)) return { ...prev, doc };
  if (userScroll && sameBox(prev.rect, rect) && near(prev.doc, doc)) return { ...prev, rect, scrolled: now };
  return fresh;
}

// trackRead merkt, ob Werkzeug und Agent einer Karte schon einmal lange genug frei zu sehen waren.
// Gemessen wird bei jeder Änderung, bis zu dieser Messung galt also der vorige Zustand.
export function trackRead(prev, { now, free }) {
  if (prev?.done || (prev && now - prev.since >= SETTLE)) return { since: Infinity, done: true };
  return { since: !free ? Infinity : Math.min(prev?.since ?? Infinity, now), done: false };
}

export const settled = (spot, now) => Boolean(spot) && now - spot.since >= SETTLE && now - spot.scrolled >= SCROLL_SETTLE;

// pressFor: das Drücken zu einem Klick. 1 s nach dem Loslassen gehört es zu keinem mehr.
export const pressFor = (down, now) => (down && (down.up === null || now - down.up <= 1000) ? down : null);

// tapCounts entscheidet über einen Klick. detail 0 kommt von Taste oder Vorlesehilfe; die folgen dem Fokus
// und nicht der Stelle. down ist, was beim Drücken unter dem Finger lag. Es kann fehlen, etwa wenn die
// Seite hing; auch dann muss der Knopf ruhig und frei dastehen.
export function tapCounts({ spot, key, now, down, read, detail }) {
  if (detail === 0) return true;
  if (!read || !settled(spot, now)) return false;
  return !down || (down.counted && down.key === key && samePlace(down.rect, spot.rect));
}

export const WAIT_HINT = 'Wait a moment, then tap';
// isBrief: passt neben die Knöpfe der Kopfzeile, auch bei 320 px (zwei Zeilen zu zwölf Zeichen).
export const isBrief = (text, error) => !error && text.length <= 24 && text.split(' ').every((w) => w.length <= 12);

export function stableOrder(before, next) {
  const open = new Set(next), old = new Set(before);
  return [...before.filter((id) => open.has(id)), ...next.filter((id) => !old.has(id))];
}

// shouldOpen: state ist EventSource.readyState. Nach einem Fehlerstatus gibt der Browser von sich aus auf
// (2). Nach „voll“ bleibt es dabei, sonst verdrängten sich viele Tabs reihum.
export const shouldOpen = ({ state, full }) => !full && (state === null || state === 2);
export const pollEvery = ({ full, foreground }) => (full && foreground ? 2000 : 5000);

export function linesLeft({ scrollHeight, clientHeight, scrollTop, lineHeight }) {
  const left = scrollHeight - clientHeight - scrollTop;
  return left < 4 ? 0 : Math.ceil(left / lineHeight);
}

// codeFromHash liest den Einmal-Code aus einem Link wie /#code=ABCD…; alles andere ergibt ''.
export const codeFromHash = (hash) => /^#code=([0-9A-Z]{20})$/.exec(hash)?.[1] || '';

// Herunterziehen: ab PULL_AT (schon gebremster Weg) wird neu geladen.
export const PULL_AT = 72;
// Gummiband wie bei iOS: anfangs gut die Hälfte des Fingerwegs, dann immer zäher, nie mehr als die Höhe.
export const pullOffset = (dy, height) => (dy <= 0 ? 0 : (1 - 1 / ((dy * 0.55) / height + 1)) * height);
// spokes: Deckkraft der Striche. Sie erscheinen nacheinander, bei PULL_AT sind alle da. Die ersten Punkte
// bleiben leer, weil der Kranz da noch unter der Kopfzeile steckt.
export const spokes = (px, n) => Array.from({ length: n }, (_, i) => Math.max(0, Math.min(1, ((px - 20) / (PULL_AT - 20)) * n - i)));
// Nur ganz oben, mit einem Finger, in normaler Größe und ohne markierten Text. Hineingezoomt verschiebt der Finger
// den Ausschnitt, beim Markieren zieht er die Auswahl.
export const mayPull = ({ touches, scrollY, scale, selecting, inner, allowed }) =>
  Boolean(allowed) && touches === 1 && scrollY <= 0 && scale < 1.01 && !selecting && !inner;

// Zeitleiste: Anteil der Zeit, der bis zum Ablauf bleibt, 1 am Anfang, 0 am Ende. Ohne gültige Zeiten 0.
export function share(start, end, now) {
  const s = Date.parse(start), e = Date.parse(end);
  if (!(e > s)) return 0;
  return Math.min(1, Math.max(0, (e - now) / (e - s)));
}

// timeline: Linie an der oberen Kante, die bis zum Ablauf kürzer wird. Dieselbe für wartende Anfragen und befristete
// Regeln; der Text mit der Restzeit bleibt daneben. Die Breite setzt update(now) jede Sekunde; sanft gleitet sie nur
// per CSS, bei prefers-reduced-motion springt sie.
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
