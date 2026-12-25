// Herunterziehen zum Neuladen (Requests, Log und Rules), dem Vorbild UIRefreshControl nachempfunden: Nur der Inhalt
// folgt dem Finger, Kopf und Tab-Leiste stehen. Beim Ziehen erscheinen die Striche nacheinander; sind alle da,
// lädt es sofort (auch wenn der Finger noch liegt) und der Kranz läuft.
// Die Regeln, wann gezogen werden darf, stehen in logic.js (mayPull, pullOffset, PULL_AT).
import { mayPull, PULL_AT, pullOffset, spokes } from '/logic.js';

const HOLD = 60;   // so weit bleibt der Inhalt unten, solange geladen wird
const GLIDE = 350; // Dauer des Zurückgleitens, wie in app.css

// spinner: der Kranz aus acht Strichen wie UIActivityIndicatorView.
export function spinner() {
  const NS = 'http://www.w3.org/2000/svg', svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '-12 -12 24 24');
  svg.append(...Array.from({ length: 8 }, (_, i) => {
    const line = document.createElementNS(NS, 'line');
    for (const [k, v] of Object.entries({ y1: -5.6, y2: -10.2, transform: `rotate(${i * 45})` })) line.setAttribute(k, v);
    // Verzögerung als Eigenschaft statt style-Attribut, das verbietet die CSP.
    line.style.setProperty('--i', i);
    return line;
  }));
  return svg;
}

// opts: main, hint (Anzeige), allowed() -> Ansicht erlaubt es gerade, refresh() -> Promise
export function pullToRefresh({ main, hint, allowed, refresh }) {
  const svg = spinner(), lines = [...svg.children];
  hint.replaceChildren(svg);

  let start = null, offset = 0, loading = false, hiding = 0;

  const set = (px, moving) => {
    offset = px;
    clearTimeout(hiding);
    main.classList.toggle('pulled', px > 0);
    main.classList.toggle('settling', !moving);
    hint.classList.toggle('settling', !moving);
    main.style.setProperty('--pull', `${px}px`);
    if (px > 0) {
      hint.hidden = false;
      hint.classList.remove('gone');
      hint.style.setProperty('--pull', `${px}px`);
      if (!loading) spokes(px, lines.length).forEach((o, i) => { lines[i].style.opacity = o; });
    } else {
      // Der Kranz schrumpft an seinem Platz weg, während der Inhalt zurückgleitet.
      hint.classList.add('gone');
      hiding = setTimeout(() => { hint.hidden = true; hint.classList.remove('loading'); }, GLIDE);
    }
  };
  const state = (e) => ({
    touches: e.touches.length, scrollY, scale: visualViewport?.scale ?? 1, selecting: !(getSelection()?.isCollapsed ?? true),
    // Ein innerer Kasten (lange Argumente) scrollt zuerst selbst.
    inner: Boolean(start?.inner?.scrollTop > 0), allowed: allowed(),
  });

  async function load() {
    loading = true;
    hint.classList.add('loading');
    for (const l of lines) l.style.opacity = '';
    // Eine Weile muss er zu sehen sein, sonst zuckt es nur.
    try { await Promise.all([refresh(), new Promise((r) => setTimeout(r, 700))]); } finally {
      loading = false;
      // Liegt der Finger noch, gleitet es erst beim Loslassen zurück.
      if (!start?.on) set(0);
    }
  }

  addEventListener('touchstart', (e) => {
    const t = e.touches[0];
    start = { x: t.clientX, y: t.clientY, inner: e.target.closest?.('.scroll'), on: false, fired: false };
    if (loading || !mayPull(state(e))) start = null;
  }, { passive: true });

  addEventListener('touchmove', (e) => {
    if (!start) return;
    const t = e.touches[0], dx = t.clientX - start.x, dy = t.clientY - start.y;
    if (!start.on) {
      if (Math.abs(dx) < 8 && Math.abs(dy) < 8) return;
      if (dy <= 0 || Math.abs(dx) > dy || !mayPull(state(e))) { start = null; return; }
      start.on = true;
      start.y += 8; // sonst springt der Inhalt um die Schwelle
    } else if (e.touches.length > 1 || !mayPull(state(e))) { start = null; set(loading ? HOLD : 0); return; }
    if (e.cancelable) e.preventDefault();
    set(pullOffset(t.clientY - start.y, innerHeight), true);
    if (!start.fired && offset >= PULL_AT) { start.fired = true; load(); }
  }, { passive: false });

  const end = () => {
    const on = start?.on;
    start = null;
    if (on) set(loading ? HOLD : 0);
  };
  addEventListener('touchend', end);
  addEventListener('touchcancel', end);
}
