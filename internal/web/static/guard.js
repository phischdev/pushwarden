// Protection against accidental taps, rules in logic.js. Every button with data-guard is measured on each change of
// the page and once more before a tap counts. So it does not matter what moved or covered it.
import { el } from './dom.js';
import { linesLeft, pressFor, probePoints, settled, tapCounts, track, trackRead, WAIT_HINT } from './logic.js';
import { say } from './messages.js';
import { checkScreen } from './presence.js';
import { app } from './state.js';

const spots = new Map();
let down = null, gestureAt = -Infinity, scrolledAt = -Infinity, frame = 0;

const onTop = (e, x, y) => { const hit = document.elementFromPoint(x, y); return hit !== null && e.contains(hit); };

// isFree: completely on screen and not covered at any probed point. In the background nobody sees anything.
function isFree(e, box) {
  if (document.hidden || !box.width || box.top < 0 || box.left < 0 || box.top + box.height > innerHeight || box.left + box.width > innerWidth) return false;
  return probePoints(box).every(([x, y]) => onTop(e, x, y));
}

export function measure() {
  const now = performance.now(), found = new Set();
  for (const b of document.querySelectorAll('[data-guard]')) {
    const { left, top, width, height } = b.getBoundingClientRect(), key = b.dataset.guard;
    if (!width) continue;
    found.add(key);
    const box = { left, top, width, height };
    spots.set(key, track(spots.get(key), box, { now, scrollY, userScroll: now - scrolledAt < 200, free: isFree(b, box) }));
  }
  for (const k of spots.keys()) if (!found.has(k)) spots.delete(k);
  for (const c of app.cards.values()) {
    if (!c.read?.done) c.read = trackRead(c.read, { now, free: c.names.every((e) => isFree(e, e.getBoundingClientRect())) });
  }
  return now;
}

export function nextFrame() {
  frame ||= requestAnimationFrame(() => {
    frame = 0;
    for (const box of document.querySelectorAll('.box')) updateBox(box);
    checkScreen();
    measure();
  });
}

// scrollBox limits the height of long content and says how much is still to come.
export function scrollBox(label, content) {
  return el('div', { class: 'box' }, el('div', { class: 'scroll', role: 'region', 'aria-label': label }, content), el('div', { class: 'fade', 'aria-hidden': 'true', hidden: '' }));
}

function updateBox(box) {
  const [scroll, fade] = box.children;
  const n = linesLeft({ scrollHeight: scroll.scrollHeight, clientHeight: scroll.clientHeight, scrollTop: scroll.scrollTop, lineHeight: 22 });
  const text = n === 1 ? 'scroll on, 1 more line' : `scroll on, ${n} more lines`;
  if (fade.hidden !== (n === 0)) fade.hidden = n === 0;
  if (n && fade.textContent !== text) fade.textContent = text;
  // Only what can scroll needs the focus.
  if (scroll.scrollHeight > scroll.clientHeight + 3 && !scroll.hasAttribute('tabindex')) scroll.tabIndex = 0;
}

export function startGuard() {
  addEventListener('pointerdown', (e) => {
    const now = measure(), b = e.target.closest?.('[data-guard]'), key = b?.dataset.guard || '', spot = spots.get(key);
    // With a second finger it is unclear which click belongs to which, so none counts.
    // Browsers give a near miss to the closest button; only what the finger really hits shall count.
    down = { key, rect: spot?.rect, counted: e.isPrimary && settled(spot, now) && onTop(b, e.clientX, e.clientY), id: e.pointerId, several: !e.isPrimary, up: null };
  }, true);
  addEventListener('pointerup', (e) => { if (down && (down.several || down.id === e.pointerId)) down.up = performance.now(); }, true);
  addEventListener('pointercancel', () => { down = null; }, true);
  addEventListener('click', (e) => {
    const now = measure(), b = e.target.closest?.('[data-guard]'), press = pressFor(down, now);
    if (!press?.several) down = null;
    if (!b) return;
    const card = app.cards.get(b.closest('.card')?.dataset.id);
    if (tapCounts({ spot: spots.get(b.dataset.guard), key: b.dataset.guard, now, down: press, read: !card || card.read.done, detail: e.detail })) return;
    e.stopImmediatePropagation();
    e.preventDefault();
    say(WAIT_HINT);
  }, true);
  for (const t of ['wheel', 'touchmove', 'keydown']) addEventListener(t, () => { gestureAt = performance.now(); }, { capture: true, passive: true });
  addEventListener('scroll', (e) => {
    const now = performance.now();
    // After letting go, the momentum is only a dense series of scroll events.
    if (e.target === document && now - Math.max(gestureAt, scrolledAt) < 200) scrolledAt = now;
    nextFrame();
  }, { capture: true, passive: true });
  addEventListener('resize', nextFrame);
  new MutationObserver(nextFrame).observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true });
  new ResizeObserver(nextFrame).observe(document.body);
}
