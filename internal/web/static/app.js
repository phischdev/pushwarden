import {
  authMessage, closeNotifications, codeFromHash, createOptions, credentialJSON, deviceName, foreground, fromB64, getOptions, isBrief,
  isInstalled, linesLeft, timeline, nothingPending, passkeyMessage, pollEvery, pressFor, probePoints, pushStep, remaining, sameBytes, seenNow, settled,
  shouldOpen, stableOrder, tapCounts, track, trackRead, WAIT_HINT,
} from '/logic.js';
import { addPasskey } from '/passkey.js';
import { createCatalog } from '/catalog.js';
import { createClients } from '/clients.js';
import { createLog } from '/log.js';
import * as pages from '/logpages.js';
import { searchField } from '/search.js';
import { pullToRefresh, spinner } from '/pull.js';
import { createRules } from '/rules.js';

const $ = (id) => document.getElementById(id);
const PRESENCE = 5000;

const installed = isInstalled({ iosStandalone: navigator.standalone, displayMode: matchMedia('(display-mode: standalone)').matches });
const tab = crypto.randomUUID();

let view = 'start';
let state = null;
let clockOffset = 0;
let cards = new Map();
let confirmed = new Set();
let busy = null; // { id, abort } während einer Entscheidung
let prompting = false;
let events = null;
let streamFull = false;
let registration = null;

class Failure extends Error {
  constructor(message, code) { super(message); this.code = code; }
}

// el setzt Text nur als Text. Inhalte vom Agenten kommen nie anders auf die Seite.
function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') e.className = v;
    else if (k === 'onclick') e.addEventListener('click', v);
    else if (v !== undefined) e.setAttribute(k, v);
  }
  e.append(...children.filter((c) => c !== null && c !== undefined));
  return e;
}

const button = (text, cls, onclick) => el('button', { type: 'button', class: cls, onclick }, text);

async function api(method, path, body, opts = {}) {
  let res;
  try {
    res = await fetch(path, {
      method, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin', cache: 'no-store',
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' }, ...opts,
    });
  } catch {
    throw new Failure('Warden is unreachable. Check your connection to Warden.', 'offline');
  }
  const data = res.status === 204 ? null : await res.json().catch(() => null);
  if (res.ok) return data;
  if (res.status === 401) throw new Failure('You are no longer signed in.', 'auth');
  // Nur Antworten mit code sind fertige Sätze.
  throw data?.code ? new Failure(data.error, data.code) : new Failure(authMessage(path, res.status), 'http');
}

// Meldungen

let messageTimer;
function say(text, error = false) {
  clearTimeout(messageTimer);
  const m = $('message'), b = $('brief');
  b.textContent = text && isBrief(text, error) ? text : '';
  b.classList.toggle('hint', text === WAIT_HINT);
  // Passt es wegen großer Schrift doch nicht, steht es unten statt abgeschnitten.
  if (b.scrollWidth > b.clientWidth || b.scrollHeight > b.clientHeight) b.textContent = '';
  $('title').classList.toggle('away', b.textContent !== '');
  m.hidden = !text || b.textContent !== '';
  m.textContent = m.hidden ? '' : text;
  m.classList.toggle('error', error);
  if (text && !error) messageTimer = setTimeout(() => say(''), 3000);
}

function showError(err) {
  if (err.code === 'auth') return showLogin('You are no longer signed in. Sign in again.');
  say(err instanceof Failure ? err.message : 'Something went wrong on the page. Reload it.', true);
  if (!(err instanceof Failure)) console.error(err);
}

function ask(title, text, yes) {
  const d = $('ask');
  if (d.open) return Promise.resolve(false);
  $('ask-title').textContent = title;
  $('ask-text').textContent = text;
  $('ask-yes').textContent = yes;
  $('ask-yes').dataset.guard = `ask ${title} ${text}`;
  return new Promise((resolve) => {
    let answer = false;
    $('ask-yes').onclick = () => { answer = true; d.close(); };
    $('ask-no').onclick = () => d.close();
    d.onclose = () => resolve(answer);
    d.showModal();
  });
}

const TITLES = { list: 'Warden', log: 'Log', rules: 'Rules', manage: 'Settings' };

function show(name) {
  view = name;
  for (const id of ['login', 'list', 'log', 'rules', 'manage']) $(id).hidden = id !== name;
  $('halt').hidden = name === 'login';
  $('tabs').hidden = name === 'login' || name === 'start';
  $('title').textContent = TITLES[name] || 'Warden';
  for (const b of $('tabs').querySelectorAll('button')) {
    if (b.dataset.tab === name) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
  }
}

// Zahl offener Anfragen am Reiter „Requests“.
function setBadge() {
  const n = state ? state.requests.length + state.more : 0, b = $('badge');
  b.hidden = n === 0;
  b.textContent = n > 99 ? '99+' : String(n);
  b.parentElement.setAttribute('aria-label', n ? `Requests, ${n} open` : 'Requests');
}

// Tippschutz, Regeln in logic.js. Jeder Knopf mit data-guard wird bei jeder Änderung der Seite vermessen
// und noch einmal, bevor ein Tipp zählt. So ist gleichgültig, was ihn verschoben oder verdeckt hat.

const spots = new Map();
let down = null, gestureAt = -Infinity, scrolledAt = -Infinity;

const onTop = (e, x, y) => { const hit = document.elementFromPoint(x, y); return hit !== null && e.contains(hit); };

// isFree: ganz im Bild und an keiner geprüften Stelle verdeckt. Im Hintergrund sieht niemand etwas.
function isFree(e, box) {
  if (document.hidden || !box.width || box.top < 0 || box.left < 0 || box.top + box.height > innerHeight || box.left + box.width > innerWidth) return false;
  return probePoints(box).every(([x, y]) => onTop(e, x, y));
}

function measure() {
  const now = performance.now(), found = new Set();
  for (const b of document.querySelectorAll('[data-guard]')) {
    const { left, top, width, height } = b.getBoundingClientRect(), key = b.dataset.guard;
    if (!width) continue;
    found.add(key);
    const box = { left, top, width, height };
    spots.set(key, track(spots.get(key), box, { now, scrollY, userScroll: now - scrolledAt < 200, free: isFree(b, box) }));
  }
  for (const k of spots.keys()) if (!found.has(k)) spots.delete(k);
  for (const c of cards.values()) {
    if (!c.read?.done) c.read = trackRead(c.read, { now, free: c.names.every((e) => isFree(e, e.getBoundingClientRect())) });
  }
  return now;
}

addEventListener('pointerdown', (e) => {
  const now = measure(), b = e.target.closest?.('[data-guard]'), key = b?.dataset.guard || '', spot = spots.get(key);
  // Mit einem zweiten Finger ist unklar, welcher Klick zu welchem gehört, dann zählt keiner.
  // Browser ordnen einen Tipp knapp daneben dem nächsten Knopf zu; gelten soll nur, was der Finger trifft.
  down = { key, rect: spot?.rect, counted: e.isPrimary && settled(spot, now) && onTop(b, e.clientX, e.clientY), id: e.pointerId, several: !e.isPrimary, up: null };
}, true);
addEventListener('pointerup', (e) => { if (down && (down.several || down.id === e.pointerId)) down.up = performance.now(); }, true);
addEventListener('pointercancel', () => { down = null; }, true);
addEventListener('click', (e) => {
  const now = measure(), b = e.target.closest?.('[data-guard]'), press = pressFor(down, now);
  if (!press?.several) down = null;
  if (!b) return;
  const card = cards.get(b.closest('.card')?.dataset.id);
  if (tapCounts({ spot: spots.get(b.dataset.guard), key: b.dataset.guard, now, down: press, read: !card || card.read.done, detail: e.detail })) return;
  e.stopImmediatePropagation();
  e.preventDefault();
  say(WAIT_HINT);
}, true);
for (const t of ['wheel', 'touchmove', 'keydown']) addEventListener(t, () => { gestureAt = performance.now(); }, { capture: true, passive: true });
addEventListener('scroll', (e) => {
  const now = performance.now();
  // Der Schwung nach dem Loslassen besteht nur noch aus Scroll-Ereignissen in dichter Folge.
  if (e.target === document && now - Math.max(gestureAt, scrolledAt) < 200) scrolledAt = now;
  nextFrame();
}, { capture: true, passive: true });

let frame = 0;
function nextFrame() {
  frame ||= requestAnimationFrame(() => {
    frame = 0;
    for (const box of document.querySelectorAll('.box')) updateBox(box);
    checkScreen();
    measure();
  });
}
new MutationObserver(nextFrame).observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true });
new ResizeObserver(nextFrame).observe(document.body);

// scrollBox begrenzt lange Inhalte in der Höhe und sagt, wie viel noch folgt.
function scrollBox(label, content) {
  return el('div', { class: 'box' }, el('div', { class: 'scroll', role: 'region', 'aria-label': label }, content), el('div', { class: 'fade', 'aria-hidden': 'true', hidden: '' }));
}

function updateBox(box) {
  const [scroll, fade] = box.children;
  const n = linesLeft({ scrollHeight: scroll.scrollHeight, clientHeight: scroll.clientHeight, scrollTop: scroll.scrollTop, lineHeight: 22 });
  const text = n === 1 ? 'scroll on, 1 more line' : `scroll on, ${n} more lines`;
  if (fade.hidden !== (n === 0)) fade.hidden = n === 0;
  if (n && fade.textContent !== text) fade.textContent = text;
  // Nur was sich scrollen lässt, braucht den Fokus.
  if (scroll.scrollHeight > scroll.clientHeight + 3 && !scroll.hasAttribute('tabindex')) scroll.tabIndex = 0;
}

// Passkeys

let promptDone;
async function prompt(fn) {
  clearTimeout(promptDone);
  prompting = true;
  try {
    return credentialJSON(await fn());
  } catch (err) {
    throw new Failure(passkeyMessage(err?.name), 'passkey');
  } finally {
    // Der Fokus kommt erst kurz nach dem Schließen des Systemfensters zurück.
    promptDone = setTimeout(() => { prompting = false; reportPresence(); }, 1500);
  }
}

const getPasskey = (options, signal) => prompt(() => navigator.credentials.get({ publicKey: getOptions(options), signal }));
const createPasskey = (options) => prompt(() => navigator.credentials.create({ publicKey: createOptions(options) }));

// once verhindert, dass zwei Passkey-Abfragen gleichzeitig laufen.
// what steht währenddessen fest auf der Seite, denn das Systemfenster nennt nur den Namen der Seite.
async function once(id, what, fn) {
  if (busy) return;
  const abort = new AbortController();
  busy = { id, abort };
  say('');
  if (what) {
    $('pending-title').textContent = what.title;
    $('pending-facts').replaceChildren(...what.facts.map(([k, v]) => el('div', {}, el('dt', {}, k), el('dd', {}, v))));
    $('pending').hidden = false;
  }
  lockButtons();
  try {
    await fn(abort.signal);
  } catch (err) {
    showError(abort.signal.aborted && !busy.cancelled ? new Failure('Already done. The request expired or was decided on another device.', 'done') : err);
  } finally {
    busy = null;
    $('pending').hidden = true;
    lockButtons();
  }
}

function lockButtons() {
  for (const b of document.querySelectorAll('main button')) b.disabled = busy !== null;
}

function login() {
  return once(null, null, async () => {
    const options = await api('POST', '/api/login/begin', { name: deviceName(navigator.userAgent, navigator.maxTouchPoints, installed) });
    await api('POST', '/api/login/finish', await getPasskey(options));
    confirmed = new Set();
    await enter();
  });
}

// preset: Code schon bekannt (eben in Settings ausgegeben), dann fragt das Formular nur den Namen.
function registerForm(done, preset = '') {
  const code = el('input', { name: 'code', required: '', autocomplete: 'off', autocapitalize: 'characters', spellcheck: 'false', maxlength: '40' });
  const name = el('input', { name: 'name', autocomplete: 'off', maxlength: '60', placeholder: 'e.g. iCloud or Backup' });
  code.value = preset;
  const form = el('form', {},
    preset ? null : el('p', {}, 'Get a code on a device that is already signed in: Settings, “Add another passkey”. For the very first passkey, “warden code” on the server prints one.'),
    preset ? null : el('label', {}, 'One-time code', code), el('label', {}, 'Passkey name', name),
    el('button', { type: 'submit', class: 'primary' }, 'Create passkey'));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    once(null, null, async () => {
      const options = await api('POST', '/api/register/begin', { code: code.value, name: name.value });
      await api('POST', '/api/register/finish', await createPasskey(options));
      form.reset();
      await done();
    });
  });
  return form;
}

function showLogin(reason = '') {
  events?.close();
  events = null;
  state = null;
  cards = new Map();
  confirmed = new Set();
  $('requests').replaceChildren();
  $('rest').hidden = true;
  $('more').hidden = true;
  setBadge();
  say('');
  $('login-reason').textContent = reason;
  show('login');
}

// Offene Anfragen

let loading = null, again = false;
// load läuft nie doppelt, damit keine ältere Antwort eine neuere überschreibt.
function load() {
  if (loading) { again = true; return loading; }
  loading = (async () => {
    do {
      again = false;
      try {
        const next = await api('GET', '/api/requests', undefined, { signal: AbortSignal.timeout(15000) });
        if (view === 'login') return;
        offline = false;
        loadWorked();
        apply(next);
      } catch (err) {
        if (err.code === 'auth') { if (view !== 'login') showLogin(state ? 'You are no longer signed in. Sign in again.' : ''); return; }
        offline = true;
        renderNotices();
        if (view === 'start') show('list');
      }
    } while (again);
  })().finally(() => { loading = null; });
  return loading;
}

let offline = false;
// Klappt das Laden wieder, verschwindet die Fehlermeldung dazu von selbst.
let loadFailed = false;
function loadWorked() { if (loadFailed) { loadFailed = false; say(''); } }

function apply(next) {
  const before = state;
  // Beim Aufheben des Notfall-Aus beginnt die Meldung neu, also auch die Bestätigung.
  if (before?.halted && !next.halted) confirmed = new Set();
  state = next;
  clockOffset = Date.parse(next.now) - Date.now();
  if (view === 'start') show('list');
  renderNotices();
  renderRequests(before !== null);
  setBadge();
  if (busy?.id && next.airlock && !next.requests.some((r) => r.id === busy.id) && !busy.sent) busy.abort.abort();
  tidyNotifications();
}

// Nur ein Passkey: kleine Karte oben auf der Startseite, je Gerät wegklickbar. In Settings bleibt der Hinweis stehen.
const reserveDismissed = () => { try { return localStorage.getItem('warden-reserve-dismissed') === '1'; } catch { return false; } };
function reserveCard() {
  return el('div', { class: 'float', role: 'note' },
    el('p', {}, el('b', {}, 'Only one passkey'), el('span', {}, 'Add a backup so you don’t get locked out.')),
    el('div', { class: 'float-buttons' },
      button('Dismiss', 'plain', () => { try { localStorage.setItem('warden-reserve-dismissed', '1'); } catch { /* dann eben beim nächsten Mal */ } $('later').replaceChildren(); }),
      button('Add backup', 'primary', async () => {
        await openManage();
        const d = document.querySelector('.add-passkey')?.closest('details');
        if (d) { d.open = true; d.scrollIntoView({ block: 'center' }); }
      })));
}

function renderNotices() {
  const list = [], later = [];
  for (const n of state?.notices || []) {
    const action = { halted: ['Lift emergency stop', resume], session_ends: ['Sign in again', login] }[n.code];
    if (n.code === 'reserve') { if (!reserveDismissed()) later.push(reserveCard()); continue; }
    const box = el('div', { class: 'notice warn' }, el('p', {}, n.text), action ? button(action[0], '', action[1]) : null);
    if (n.code === 'halted') box.lastChild.dataset.guard = 'resume';
    list.push(box);
  }
  if (offline) list.unshift(el('div', { class: 'notice warn' }, el('p', {}, 'Warden is unreachable. What you see may be out of date. Retrying.')));
  const key = JSON.stringify([state?.notices, offline]);
  if ($('notices').dataset.key === key) return;
  $('notices').dataset.key = key;
  $('notices').replaceChildren(...list);
  $('later').replaceChildren(...later);
  lockButtons();
}

function renderRequests(announce) {
  const byID = new Map(state.requests.map((r) => [r.id, r]));
  const next = new Map(), added = [], box = $('requests');
  for (const [id, c] of cards) if (!byID.has(id)) c.node.remove();
  // Neues kommt unten dazu und nur Geändertes wird ersetzt: Ein Knopf, den der Finger gerade drückt, bleibt.
  for (const id of stableOrder([...cards.keys()], [...byID.keys()])) {
    const r = byID.get(id), old = cards.get(id);
    const key = JSON.stringify({ ...r, levels: r.levels.map((l) => ({ ...l, covered: 0, covered_text: '' })) });
    if (old && (old.key === key || busy?.id === id)) {
      for (const l of r.levels) setCovered(old.covered.get(l.level), l);
      next.set(id, old);
      continue;
    }
    const same = old?.request.shown === r.shown;
    const card = { key, full: same ? old.full : null, read: same ? old.read : null };
    build(card, r);
    if (old) {
      const focus = old.node.contains(document.activeElement) && document.activeElement.dataset.guard;
      const at = [...old.node.querySelectorAll('.scroll')].map((b) => b.scrollTop);
      old.node.replaceWith(card.node);
      if (same) card.node.querySelectorAll('.scroll').forEach((b, i) => { b.scrollTop = at[i] || 0; });
      if (focus) [...card.node.querySelectorAll('[data-guard]')].find((b) => b.dataset.guard === focus)?.focus({ preventScroll: true });
    } else {
      added.push(r);
      if (announce) card.node.classList.add('new');
      box.append(card.node);
    }
    next.set(id, card);
  }
  cards = next;
  $('rest').hidden = !state.more;
  $('rest').textContent = state.more === 1 ? '1 more request is waiting. It moves up once you decide here.' : `${state.more} more requests are waiting. They move up once you decide here.`;
  $('empty').hidden = !state.airlock || offline || cards.size > 0;
  // Offene Anfragen gehen vor: Dann schwebt nichts darüber.
  $('later').hidden = cards.size > 0;
  if (announce && added.length) $('announce').textContent = added.length === 1 ? `New request: ${added[0].tool}` : `${added.length} new requests`;
  tickClock();
  lockButtons();
  nextFrame();
}

function setCovered(small, l) {
  if (!small || small.textContent === l.covered_text) return;
  small.textContent = l.covered_text;
  small.className = l.covered ? 'covers' : '';
}

function build(card, r) {
  const facts = (g) => el('dl', {}, ...g.facts.map((f) => el('div', {}, el('dt', {}, f.label), el('dd', {}, f.value))));
  const act = (name, cls, fn, ...children) => el('button', { type: 'button', class: cls, 'data-guard': `${r.id} ${r.shown} ${name}`, onclick: fn }, ...children);
  card.covered = new Map(r.levels.map((l) => [l.level, el('small')]));
  for (const l of r.levels) setCovered(card.covered.get(l.level), l);
  const main = r.levels.find((l) => l.primary), wide = r.levels.filter((l) => !l.primary && !l.rule);
  const title = `t-${r.id}`;
  const login = r.login && [el('h2', { id: title, class: 'login-title' }, r.login.title),
    el('div', { class: 'login-site' }, el('p', {}, r.login.website), el('small', {}, r.login.check))];
  card.request = r;
  card.time = el('time', { datetime: r.expires });
  card.line = timeline(el, r.created, r.expires);
  card.line.update(Date.now() + clockOffset);
  card.args = el('div', { class: 'args' });
  const claimed = r.groups.filter((g) => g.title !== 'verified').map((g) => el('div', { class: 'group claimed' }, el('h3', {}, g.title), scrollBox(g.title, facts(g))));
  const notices = [r.escalation ? el('p', { class: 'notice warn' }, r.escalation) : null, ...r.notices.map((n) => el('p', { class: 'notice warn' }, n))];
  if (r.rules && main) {
    // Mit Regeln sind Who und What selbst die Überschrift: Pfad als Brotkrumen, nichts doppelt.
    const panel = rulePanel(r, act, main, login ? null : title);
    card.names = panel.names;
    // Der Agent steht schon bei Who; was Airlock sonst geprüft hat (Name beim Server, wer es ausgelöst hat), hier.
    const checked = { ...r.groups[0], facts: r.groups[0].facts.filter((f) => f.label !== 'Agent') };
    card.node = el('article', { class: 'card', 'data-id': r.id, 'aria-labelledby': title }, card.line.node,
      el('div', { class: 'top' }, el('span', {}), card.time),
      ...(login || []), panel.head,
      checked.facts.length ? el('div', { class: 'group verified' }, el('h3', {}, checked.title), facts(checked)) : null,
      card.args, ...claimed, ...notices, panel.node);
  } else {
    const name = login ? el('div', {}, ...login) : el('h2', { id: title }, r.tool), who = facts(r.groups[0]);
    card.names = [name, who.querySelector('dd')];
    card.node = el('article', { class: 'card', 'data-id': r.id, 'aria-labelledby': title }, card.line.node,
      el('div', { class: 'top' }, el('span', {}, r.chain || r.kind), card.time),
      name,
      el('div', { class: 'group verified' }, el('h3', {}, r.groups[0].title), who),
      card.args, ...claimed, ...notices,
      el('div', { class: 'row' },
        act('deny', 'deny', () => deny(r), r.deny),
        main ? act(main.level, 'primary', () => approve(r, main), main.label) : null),
      wide.length ? el('div', { class: 'wide' }, el('h3', {}, 'Approve for longer'),
        ...wide.map((l) => act(l.level, '', () => approve(r, l), l.label, el('small', { class: 'scope' }, l.scope), card.covered.get(l.level)))) : null);
  }
  buildArgs(card);
}

// Ein Bedienfeld aus drei Achsen (Who, What, Time): Who und What als Brotkrumen von
// breit nach eng („agent-a › project-x“, „firetv › elevated › install-apk“), Time „once · 15 min · always“.
// Vorgewählt ist bei What die engste Stufe, bei Who der Client (nicht die Sitzung); ein Tipp auf „Approve once“ ist wie
// bisher „Einmal“. Schicken lassen
// sich nur Stufen, die der Server für die Anfrage nennt (er prüft sie erneut). Die Sitzung ist vom Agenten nur
// behauptet und deshalb gestrichelt.
function rulePanel(r, act, once, title) {
  const pick = { who: (r.rules.who.find((o) => o.key === 'agent') || r.rules.who.at(-1)).key, what: r.rules.what.at(-1).key, dur: 'once' };
  const levelOf = (dir) => pick.dur === 'once' ? null : r.levels.find((l) => l.level === ['r', dir, pick.who, pick.what, pick.dur].join('|'));
  const allow = act('rule-allow', 'primary', () => pick.dur === 'once' ? approve(r, once) : levelOf('allow') && approve(r, levelOf('allow')), '');
  const block = act('rule-deny', 'deny', () => pick.dur === 'once' ? deny(r) : levelOf('deny') && approve(r, levelOf('deny')), '');
  const summary = el('p', { class: 'rule-summary', 'aria-live': 'polite' });
  const rows = {};
  const update = () => {
    const a = levelOf('allow'), d = levelOf('deny'), single = pick.dur === 'once';
    allow.hidden = !single && !a; block.hidden = !single && !d;
    allow.textContent = single ? 'Approve once' : 'Approve';
    block.textContent = single ? 'Deny' : pick.dur === 'immer' ? 'Never' : 'Block';
    summary.textContent = single ? 'Only this one call.' : !a && !d ? r.rules.neither || '' : [`${(a || d).label}`, a ? '' : r.rules.only_block].filter(Boolean).join('. ');
    for (const k of ['who', 'what']) rows[k].classList.toggle('off', single);
  };
  const row = (label, name, options, crumbs, id) => {
    const group = el('div', { class: crumbs ? 'chips crumbs' : 'chips', role: 'radiogroup', 'aria-label': label, ...(id ? { id } : {}) });
    const draw = () => group.replaceChildren(...options.flatMap((o, i) => [
      crumbs && i ? el('span', { class: 'sep', 'aria-hidden': 'true' }, '›') : null,
      el('button', {
        type: 'button', class: ['chip', pick[name] === o.key ? 'on' : '', o.claimed ? 'claimed' : ''].filter(Boolean).join(' '),
        role: 'radio', 'aria-checked': String(pick[name] === o.key), ...(o.claimed ? { title: 'claimed by the agent' } : {}),
        onclick: () => { pick[name] = o.key; draw(); update(); },
      }, o.label)].filter(Boolean)));
    draw();
    rows[name] = el('div', { class: 'axis' }, el('span', {}, label), group);
    return rows[name];
  };
  const who = row('Who', 'who', r.rules.who, true), what = row('What', 'what', r.rules.what, true, title);
  const node = el('div', { class: 'rules' },
    row('Time', 'dur', [{ key: 'once', label: 'once' }, { key: '15m', label: '15 min' }, { key: 'immer', label: 'always' }], false),
    summary, el('div', { class: 'row rule-buttons' }, block, allow));
  update();
  return { head: el('div', { class: 'rules head' }, who, what), node, names: [who, what] };
}

function buildArgs(card) {
  const r = card.request, a = card.full?.args || r.args;
  // Keine Argumente: kein Platz dafür.
  card.args.hidden = Boolean(r.login) || !a.fields.length && !a.truncated;
  const head = el('div', { class: r.args.truncated ? 'head cut' : 'head' }, el('h3', {}, 'Arguments'));
  if (a.truncated) head.append(el('p', {}, a.hint), button('Load all', '', () => loadArgs(card)));
  else if (card.full) head.append(el('p', {}, 'fully loaded'));
  card.args.replaceChildren(head, scrollBox('Arguments', a.fields.length
    ? el('dl', {}, ...a.fields.map((f) => el('div', {},
      el('dt', {}, el('span', {}, f.key), el('span', {}, f.type + (f.cut ? ', truncated' : ''))),
      f.value === '' ? el('dd', { class: 'none' }, 'empty text') : el('dd', {}, f.value + (f.cut ? ' …' : '')))))
    : el('p', { class: 'none' }, 'none')));
}

async function loadArgs(card) {
  try {
    const full = await api('GET', `/api/requests/${encodeURIComponent(card.request.id)}/args`);
    if (full.shown !== card.request.shown) { await load(); throw new Failure('The request has changed. Take another look.', 'changed'); }
    card.full = full;
    buildArgs(card);
  } catch (err) { showError(err); }
}

const path = (r, what) => `/api/requests/${encodeURIComponent(r.id)}/${what}`;

async function approve(r, level) {
  const what = { title: level.deny ? 'You deny and block this' : 'You approve this', facts: [...(r.login ? [['Website', r.login.website]] : [['Tool', r.tool]]), ...r.groups[0].facts.map((f) => [f.label, f.value]), ['Rule', level.label], ...(level.scope ? [['Scope', level.scope]] : [])] };
  await once(r.id, what, async (signal) => {
    const options = await api('POST', path(r, 'begin'), { level: level.level, shown: r.shown });
    const answer = await getPasskey(options, signal);
    if (signal.aborted) throw new Failure('', 'done');
    // Ab hier kann die Freigabe unterwegs sein, also nicht mehr „schon erledigt“ behaupten.
    busy.sent = true;
    $('pending-title').textContent = 'Approving …';
    await decided(r, 'finish', answer);
  });
  load();
}

async function deny(r) {
  await once(r.id, null, async () => {
    busy.sent = true;
    await decided(r, 'deny');
  });
  load();
}

async function decided(r, what, body) {
  try {
    say((await api('POST', path(r, what), body)).message);
  } catch (err) {
    if (err.code !== 'offline') throw err;
    throw new Failure('No answer from Warden. It’s unclear whether your decision arrived. If the request is still listed, it did not.', 'offline');
  }
}

async function halt() {
  if (!await ask('Trigger emergency stop?', 'All open requests are denied and all timed approvals revoked. After that nothing gets approved until you lift it with your passkey. It does not stop calls already running or tools that are always allowed.', 'Trigger emergency stop')) return;
  if (busy) { busy.cancelled = true; busy.abort.abort(); }
  say('Triggering emergency stop …');
  try {
    say((await api('POST', '/api/halt')).message);
  } catch (err) {
    if (err.code === 'offline') err = new Failure('No answer from Warden. The emergency stop may not be on. Try again.', 'offline');
    showError(err);
  }
  load();
}

async function resume() {
  await once(null, { title: 'You approve this', facts: [['Action', 'Lift emergency stop'], ['Effect', 'Requests can be approved again.']] }, async (signal) => {
    const options = await api('POST', '/api/resume/begin');
    say((await api('POST', '/api/resume/finish', await getPasskey(options, signal))).message);
  });
  load();
}

// Vordergrund und Anzeige

const foregroundNow = () => foreground({ visible: document.visibilityState === 'visible', focused: document.hasFocus(), prompting });

function reportPresence() {
  const fg = foregroundNow();
  if (view === 'login' || view === 'start' || fg === null) return;
  // keepalive, weil iOS die Seite beim Verlassen sofort einfriert.
  api('POST', '/api/presence', { tab, foreground: fg }, { keepalive: true }).catch(() => {});
  if (fg) checkScreen();
}

// checkScreen bestätigt, was wirklich zu sehen ist. Für alles außerhalb des Bildes nennt ein Knopf am
// unteren Rand die Anfragen; erst wenn er steht, gelten auch sie als angezeigt.
// Oberkante der Tab-Leiste: Was darunter liegt, ist verdeckt.
const tabsTop = () => ($('tabs').hidden ? innerHeight : $('tabs').getBoundingClientRect().top);

function checkScreen() {
  const onScreen = [], off = [];
  if (view === 'list' && !document.hidden) {
    for (const [id, c] of cards) {
      const box = c.node.getBoundingClientRect();
      (box.bottom > 110 && box.top < tabsTop() - 20 ? onScreen : off).push(id);
    }
  }
  const more = $('more');
  const text = off.length === 1 ? '1 more open request' : `${off.length} more open requests`;
  // Nur bei Änderung schreiben, sonst weckt jede Messung die nächste.
  if (more.hidden !== (off.length === 0)) more.hidden = off.length === 0;
  if (off.length && more.textContent !== text) more.textContent = text;
  more.onclick = () => cards.get(off[0])?.node.scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  if (!more.hidden) onScreen.push(...off);
  for (const id of seenNow({ foreground: foregroundNow(), listOpen: view === 'list', onScreen, confirmed })) {
    confirmed.add(id);
    const set = confirmed;
    api('POST', `/api/requests/${encodeURIComponent(id)}/seen`).catch(() => set.delete(id));
  }
}

function tickClock() {
  for (const c of cards.values()) {
    const now = Date.now() + clockOffset, text = remaining(c.request.expires, now);
    c.line?.update(now);
    if (text === 'expired' && c.time.textContent && c.time.textContent !== text) load();
    if (c.time.textContent !== text) c.time.textContent = text;
  }
}

// Aktualisierung

function openEvents() {
  if (!shouldOpen({ state: events ? events.readyState : null, full: streamFull })) return;
  const own = events = new EventSource('/api/events');
  own.onmessage = () => load();
  // Zu viele offene Tabs: Dieser fragt stattdessen öfter nach, bis er wieder nach vorn kommt.
  own.addEventListener('voll', () => { streamFull = true; own.close(); });
}

function wake() {
  if (view === 'login' || view === 'start') return;
  streamFull = false;
  openEvents();
  load();
  reportPresence();
}

// Mitteilungen

let tidying = false;
async function tidyNotifications() {
  const n = state.requests.length + state.more;
  if (state.airlock) (n ? navigator.setAppBadge?.(n) : navigator.clearAppBadge?.())?.catch(() => {});
  if (tidying || !registration || !nothingPending(state)) return;
  tidying = true;
  try {
    while (nothingPending(state) && await closeNotifications(registration)) await new Promise((r) => setTimeout(r, 1000));
  } catch { /* nur Komfort */ } finally { tidying = false; }
}

const pushStatus = () => pushStep({ installed, supported: Boolean(registration && 'PushManager' in window && 'Notification' in window), permission: window.Notification?.permission });

async function subscribe() {
  const key = fromB64(state.push_key);
  let sub = await registration.pushManager.getSubscription();
  if (sub && !sameBytes(sub.options.applicationServerKey, key)) { await sub.unsubscribe(); sub = null; }
  sub ||= await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
  await api('POST', '/api/push', sub.toJSON());
}

async function setupPush() {
  const step = pushStatus(), box = $('push');
  const note = (...c) => box.replaceChildren(el('div', { class: 'notice' }, ...c));
  box.replaceChildren();
  if (step === 'subscribe') {
    try { await subscribe(); } catch (err) {
      if (err.code === 'auth') return showError(err);
      note(el('p', {}, err instanceof Failure ? err.message : 'Notifications could not be turned on for this device.'), button('Try again', '', setupPush));
    }
  } else if (step === 'offer') {
    note(el('p', {}, 'Get notified when an agent asks for something.'), button('Turn on notifications', '', async () => {
      await Notification.requestPermission();
      setupPush();
    }));
  } else if (step === 'blocked') {
    note(el('p', {}, 'Notifications are off for Warden. You can allow them in System Settings under “Notifications”.'));
  } else if (step === 'unsupported') {
    note(el('p', {}, 'This browser can’t show notifications. Install Warden with Safari.'));
  } else {
    box.replaceChildren(el('details', { class: 'notice' }, el('summary', {}, 'Install as an app to get notifications'),
      el('p', {}, 'On iPhone in Safari:'), el('ol', {}, el('li', {}, 'Tap “Share”.'), el('li', {}, 'Choose “Add to Home Screen”.'), el('li', {}, 'Open Warden from there, sign in and turn on notifications.')),
      el('p', {}, 'On Mac in Safari:'), el('ol', {}, el('li', {}, 'In the “File” menu, click “Add to Dock”.'), el('li', {}, 'Open Warden from the Dock, sign in and turn on notifications.'))));
  }
}

// Log, siehe log.js

// Ist schon etwas da, bleibt es stehen; die Meldung sagt, dass es alt sein kann.
const listError = (err, stale) => { if (err.code === 'auth') return showError(err); if (stale) { loadFailed = true; showError(err); } };
const log = createLog({
  root: $('log'), el, button, api, searchField: (o) => searchField({ el, ...o }), spinner, pages, isOpen: () => view === 'log', onWorked: loadWorked,
  onError: listError,
});

async function openLog() {
  show('log');
  checkScreen();
  scrollTo(0, 0);
  await log.open();
}

// Rules, siehe rules.js

const rules = createRules({
  root: $('rules'), el, button, api, ask, once, getPasskey, say, isOpen: () => view === 'rules', isBusy: () => busy !== null, onWorked: loadWorked, onError: listError,
  left: (expires) => remaining(expires, Date.now() + clockOffset),
  line: (start, end) => timeline(el, start, end), now: () => Date.now() + clockOffset,
  openLog: (q) => { log.search(q); openLog(); },
  clientsIn: (root, more) => createClients({ root, el, button, api, isBusy: () => busy !== null, onWorked: loadWorked, onError: listError,
    openLog: (q) => { log.search(q); openLog(); }, now: () => Date.now() + clockOffset, ask, say, ...more }),
  catalogIn: (root, more) => createCatalog({ root, el, button, api, searchField: (o) => searchField({ el, ...o }), isBusy: () => busy !== null, onWorked: loadWorked, onError: listError, ...more }),
});

async function openRules() {
  show('rules');
  checkScreen();
  scrollTo(0, 0);
  await rules.open();
}

// Verwaltung

const when = (s) => new Date(s).toLocaleString('en-GB', { dateStyle: 'short', timeStyle: 'short' });

async function openManage() {
  show('manage');
  checkScreen();
  scrollTo(0, 0);
  await renderManage();
}

async function renderManage() {
  try {
    const [keys, sessions] = await Promise.all([api('GET', '/api/passkeys'), api('GET', '/api/sessions')]);
    const remove = (title, text, yes, url, after = renderManage) => async () => {
      if (!await ask(title, text, yes)) return;
      try { await api('DELETE', url); await after(); } catch (err) { showError(err); }
    };
    const entry = (name, info, label, action) => el('div', { class: 'entry' }, el('div', {}, el('span', { class: 'name' }, name), el('small', {}, info)),
      action ? el('button', { type: 'button', class: 'plain danger', 'aria-label': `${name}: ${label}`, onclick: action }, label) : null);
    $('manage').replaceChildren(
      el('div', { class: 'card' }, el('h2', {}, 'Passkeys'),
        keys.needs_reserve ? el('p', { class: 'notice warn' }, 'Add a second passkey as a backup, ideally on a separate security key. An iCloud passkey on iPhone and Mac counts only once.') : null,
        ...keys.passkeys.map((k) => entry(k.name, `created ${when(k.created)}${k.used ? `, used ${when(k.used)}` : ''}`, 'Remove', keys.passkeys.length < 2 ? null
          : remove('Remove passkey?', `“${k.name}” can no longer approve anything. Sessions opened with it end, except this one.`, 'Remove', `/api/passkeys/${encodeURIComponent(k.id)}`))),
        el('details', {}, el('summary', {}, 'Add another passkey'), addPasskey({ el, button, api, once, say, getPasskey, registerForm, when, done: async () => { await renderManage(); say('Passkey created.'); } }))),
      el('div', { class: 'card' }, el('h2', {}, 'Devices'),
        ...sessions.map((s) => entry(s.current ? `${s.name} (this device)` : s.name, `last used ${when(s.used)}, until ${when(s.expires)}, ${s.push ? 'with notifications' : 'without notifications'}`, 'Sign out',
          s.current ? null : remove('Sign out device?', `“${s.name}” gets no more notifications and has to sign in again.`, 'Sign out', `/api/sessions/${encodeURIComponent(s.id)}`)))),
      el('footer', {}, button('Sign out', 'plain danger', logout)));
    lockButtons();
  } catch (err) { showError(err); }
}

async function logout() {
  if (!await ask('Sign out?', 'This device will get no more notifications.', 'Sign out')) return;
  try { await api('POST', '/api/logout'); } catch (err) { if (err.code !== 'auth') return showError(err); }
  showLogin();
}

async function openList() {
  show('list');
  await load();
  nextFrame();
}

// enter läuft nach jedem Start und jeder Anmeldung.
async function enter() {
  view = 'start';
  await load();
  if (view === 'login' || view === 'start') return;
  openEvents();
  reportPresence();
  await ready;
  if (state) await setupPush();
}

$('login-button').addEventListener('click', login);
const registered = async () => { say('Passkey created. Sign in with it now.'); };
$('login-register').append(registerForm(registered));

// Link von einem angemeldeten Gerät (#code=…). Der Code verschwindet sofort aus Adresse und Verlauf.
async function openCodeLink() {
  const code = codeFromHash(location.hash);
  if (!code) return;
  history.replaceState(null, '', '/');
  if (view === 'login') {
    $('login-register').replaceChildren(registerForm(registered, code));
    $('login-register').closest('details').open = true;
  } else if (view !== 'start') {
    await openManage();
    $('manage').prepend(el('div', { class: 'card' }, el('h2', {}, 'Create a passkey on this device'),
      registerForm(async () => { await renderManage(); say('Passkey created.'); }, code)));
  }
}
addEventListener('hashchange', openCodeLink);
const OPEN = { list: openList, log: openLog, rules: openRules, manage: openManage };
for (const b of $('tabs').querySelectorAll('button')) {
  b.addEventListener('click', () => {
    // Wie in iOS: Ein Tipp auf den offenen Reiter führt nach oben.
    if (view === b.dataset.tab) return scrollTo({ top: 0, behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
    OPEN[b.dataset.tab]();
  });
}
setInterval(() => { if (view === 'log' && foregroundNow() === true) log.tick(); }, 5000);
setInterval(() => { if (view === 'rules' && foregroundNow() === true) rules.tick(); }, 5000);
setInterval(() => { if (view === 'rules') rules.clock(); }, 1000);
pullToRefresh({
  main: document.querySelector('main'), hint: $('pull'),
  // Während einer Entscheidung wird nichts angefasst.
  allowed: () => ['list', 'log', 'rules'].includes(view) && !busy && !$('ask').open,
  refresh: () => ({ log: log.refresh, rules: rules.refresh }[view] || load)(),
});
$('halt').addEventListener('click', halt);
document.addEventListener('visibilitychange', () => {
  measure(); // sofort, denn im Hintergrund läuft kein nextFrame
  if (document.hidden) reportPresence(); else wake();
});
addEventListener('focus', wake);
addEventListener('blur', reportPresence);
addEventListener('pagehide', reportPresence);
addEventListener('online', wake);
addEventListener('resize', nextFrame);
$('message').addEventListener('click', () => say(''));
$('pending-cancel').addEventListener('click', () => { if (busy && !busy.sent) { busy.cancelled = true; busy.abort.abort(); } });
setInterval(tickClock, 1000);
setInterval(reportPresence, PRESENCE);
let polledAt = Date.now();
setInterval(() => {
  if (view === 'login' || (view === 'start' && !offline)) return;
  if (Date.now() - polledAt < pollEvery({ full: streamFull, foreground: foregroundNow() === true })) return;
  polledAt = Date.now();
  openEvents();
  load();
}, 500);

const ready = (async () => {
  if (!('serviceWorker' in navigator)) return;
  try {
    await navigator.serviceWorker.register('/sw.js');
    registration = await navigator.serviceWorker.ready;
  } catch { /* ohne Mitteilungen geht die Seite trotzdem */ }
})();
navigator.serviceWorker?.addEventListener('message', () => {
  if (!OPEN[view]) return;
  say('');
  openList();
  scrollTo(0, 0);
});

enter().then(openCodeLink);
