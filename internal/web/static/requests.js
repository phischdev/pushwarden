// The start page: open requests and notices.
import { api, Failure } from './api.js';
import { $, button, el } from './dom.js';
import { nextFrame } from './guard.js';
import { latest, remaining, stableOrder } from './logic.js';
import { loadWorked, showError } from './messages.js';
import { lockButtons, setBadge, show } from './nav.js';
import { buildArgs, buildCard, setCovered } from './requestcard.js';
import { app, serverNow } from './state.js';

// on: { approve(r, level), deny(r), resume(), login(), addBackup(), signedOut(reason), goneElsewhere(), loaded() }
export function createRequests(on) {
  const load = latest(async () => {
    try {
      const next = await api('GET', '/api/requests', undefined, { limit: 15000 });
      if (app.view === 'login') return;
      app.offline = false;
      loadWorked();
      apply(next);
    } catch (err) {
      if (err.code === 'auth') { if (app.view !== 'login') on.signedOut(app.state ? 'You are no longer signed in. Sign in again.' : ''); return; }
      app.offline = true;
      renderNotices();
      if (app.view === 'start') show('list');
    }
  });

  function apply(next) {
    const before = app.state;
    // Lifting the emergency stop starts the reporting anew, and so the confirmations.
    if (before?.halted && !next.halted) app.confirmed = new Set();
    app.state = next;
    app.clockOffset = Date.parse(next.now) - Date.now();
    if (app.view === 'start') show('list');
    renderNotices();
    renderRequests(before !== null);
    setBadge();
    if (app.busy?.id && next.airlock && !next.requests.some((r) => r.id === app.busy.id)) on.goneElsewhere();
    on.loaded();
  }

  // Only one passkey: a small card on top of the start page, dismissed per device. In Settings the notice stays.
  const reserveDismissed = () => { try { return localStorage.getItem('warden-reserve-dismissed') === '1'; } catch { return false; } };
  function reserveCard() {
    return el('div', { class: 'float', role: 'note' },
      el('p', {}, el('b', {}, 'Only one passkey'), el('span', {}, 'Add a backup so you don’t get locked out.')),
      el('div', { class: 'float-buttons' },
        button('Dismiss', 'plain', () => { try { localStorage.setItem('warden-reserve-dismissed', '1'); } catch { /* then again next time */ } $('later').replaceChildren(); }),
        button('Add backup', 'primary', on.addBackup)));
  }

  function renderNotices() {
    const list = [], later = [];
    for (const n of app.state?.notices || []) {
      const action = { halted: ['Lift emergency stop', on.resume], session_ends: ['Sign in again', on.login] }[n.code];
      if (n.code === 'reserve') { if (!reserveDismissed()) later.push(reserveCard()); continue; }
      const box = el('div', { class: 'notice warn' }, el('p', {}, n.text), action ? button(action[0], '', action[1]) : null);
      if (n.code === 'halted') box.lastChild.dataset.guard = 'resume';
      list.push(box);
    }
    if (app.offline) list.unshift(el('div', { class: 'notice warn' }, el('p', {}, 'Warden is unreachable. What you see may be out of date. Retrying.')));
    const key = JSON.stringify([app.state?.notices, app.offline]);
    if ($('notices').dataset.key === key) return;
    $('notices').dataset.key = key;
    $('notices').replaceChildren(...list);
    $('later').replaceChildren(...later);
    lockButtons();
  }

  // replaceCard keeps focus and inner scroll positions.
  function replaceCard(old, card, same) {
    const focus = old.node.contains(document.activeElement) && document.activeElement.dataset.guard;
    const at = [...old.node.querySelectorAll('.scroll')].map((b) => b.scrollTop);
    old.node.replaceWith(card.node);
    if (same) card.node.querySelectorAll('.scroll').forEach((b, i) => { b.scrollTop = at[i] || 0; });
    if (focus) [...card.node.querySelectorAll('[data-guard]')].find((b) => b.dataset.guard === focus)?.focus({ preventScroll: true });
  }

  function renderRequests(announce) {
    const { state, cards } = app;
    const byID = new Map(state.requests.map((r) => [r.id, r]));
    const next = new Map(), added = [];
    for (const [id, c] of cards) if (!byID.has(id)) c.node.remove();
    // New cards come in at the bottom and only changed ones are replaced: a button under a pressing finger stays.
    for (const id of stableOrder([...cards.keys()], [...byID.keys()])) {
      const r = byID.get(id), old = cards.get(id);
      const key = JSON.stringify({ ...r, levels: r.levels.map((l) => ({ ...l, covered: 0, covered_text: '' })) });
      if (old && (old.key === key || app.busy?.id === id)) {
        for (const l of r.levels) setCovered(old.covered.get(l.level), l);
        next.set(id, old);
        continue;
      }
      const same = old?.request.shown === r.shown;
      const card = { key, full: same ? old.full : null, read: same ? old.read : null };
      buildCard(card, r, { approve: on.approve, deny: on.deny, loadArgs });
      if (old) replaceCard(old, card, same);
      else {
        added.push(r);
        if (announce) card.node.classList.add('new');
        $('requests').append(card.node);
      }
      next.set(id, card);
    }
    app.cards = next;
    $('rest').hidden = !state.more;
    $('rest').textContent = state.more === 1 ? '1 more request is waiting. It moves up once you decide here.' : `${state.more} more requests are waiting. They move up once you decide here.`;
    $('empty').hidden = !state.airlock || app.offline || next.size > 0;
    // Open requests come first: then nothing floats above them.
    $('later').hidden = next.size > 0;
    if (announce && added.length) $('announce').textContent = added.length === 1 ? `New request: ${added[0].tool}` : `${added.length} new requests`;
    tickClock();
    lockButtons();
    nextFrame();
  }

  async function loadArgs(card) {
    try {
      const full = await api('GET', `/api/requests/${encodeURIComponent(card.request.id)}/args`);
      if (full.shown !== card.request.shown) { await load(); throw new Failure('The request has changed. Take another look.', 'changed'); }
      card.full = full;
      buildArgs(card, loadArgs);
    } catch (err) { showError(err); }
  }

  function tickClock() {
    for (const c of app.cards.values()) {
      const now = serverNow(), text = remaining(c.request.expires, now);
      c.line?.update(now);
      if (text === 'expired' && c.time.textContent && c.time.textContent !== text) load();
      if (c.time.textContent !== text) c.time.textContent = text;
    }
  }

  return { load, tickClock };
}
