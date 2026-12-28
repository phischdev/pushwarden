// The “Rules” tab: everything that applies. The only source is Airlock (rules.go, config_rules.go), this only draws.
import { configArea, toolNames } from './configrules.js';
import { icon } from './icons.js';
import { latest } from './logic.js';

// Order of the user's own rules: first what expires, then what depends on a session, then what lasts.
export const SECTIONS = [['time', 'Time-limited'], ['session', 'This session only'], ['always', 'Always']];

export const sections = (rules) => SECTIONS.map(([key, title]) => ({ title, rules: rules.filter((r) => r.group === key) })).filter((s) => s.rules.length);

// logQuery: a search in the log for what the rule is about. “everything” is not part of the path, and not every call in
// the log has a session.
export const logQuery = (r) => [r.who[0], ...r.what].map((c) => c.label).filter((l) => l !== 'everything' && l !== 'everyone').join(' ');

export const origin = (r, when) => [r.by ? `Set on ${r.by}` : r.created ? 'Set' : '', r.created ? when(r.created) : ''].filter(Boolean).join(', ');

// chosenTime: the time picked when the rule was made, in the words of the request card. The time left is shown separately.
export function chosenTime(r) {
  if (r.group !== 'time') return 'always';
  const min = Math.round((new Date(r.expires) - new Date(r.created)) / 60000);
  if (!(min > 0)) return '';
  return min < 120 ? `${min} min` : min < 48 * 60 ? `${Math.round(min / 60)} h` : `${Math.round(min / 1440)} days`;
}

// left(expires) -> the time left as text, 'expired' at the end. onError is for loading, onFail for actions.
export function createRules({ root, el, button, api, ask, once, withPasskey, say, left, line, now, isOpen, isBusy, onWorked, onError, onFail, openLog, catalogIn, clientsIn }) {
  const active = el('div', {}), shelf = el('div', { hidden: '' }), people = el('div', { class: 'clients', hidden: '' });
  let tab = 'active';
  const catalog = catalogIn(shelf, { isOpen: () => isOpen() && tab === 'catalog' });
  const clients = clientsIn(people, { isOpen: () => isOpen() && tab === 'clients', lift: (r) => unblock(r) });
  const tabs = [['active', 'Active'], ['clients', 'Clients'], ['catalog', 'Tools']].map(([name, label]) => [name, el('button', { type: 'button', onclick: () => { tab = name; show(); scrollTo(0, 0); current().open(); } }, label)]);
  const show = () => {
    for (const [name, b] of tabs) b.setAttribute('aria-pressed', String(name === tab));
    active.hidden = tab !== 'active';
    shelf.hidden = tab !== 'catalog';
    people.hidden = tab !== 'clients';
  };
  root.replaceChildren(el('div', { class: 'seg', role: 'group', 'aria-label': 'Rules view' }, ...tabs.map(([, b]) => b)), active, people, shelf);
  const unfolded = new Set();
  let rules = null, config = null, key = '', clocks = [];
  const when = (s) => new Date(s).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });

  const refresh = latest(async () => {
    try {
      rules = await api('GET', '/api/rules');
      onWorked();
      draw();
    } catch (err) {
      onError(err, Boolean(rules));
      if (!rules && err.code !== 'auth') active.replaceChildren(el('div', { class: 'notice warn' }, el('p', {}, err.message)));
    }
  });

  // The config changes only with a restart and costs Airlock noticeable computing time: load it only on opening and
  // pulling. Without it (false) the rest stays usable, but the page does not claim that this is everything.
  async function refreshConfig() {
    try { config = await api('GET', '/api/rules/config'); draw(); } catch (err) { if (err.code === 'auth') onError(err, false); else { config ??= false; draw(); } }
  }

  async function revoke(r) {
    if (!await ask('Revoke this approval?', `${r.text}. After that, matching calls ask you again.`, 'Revoke')) return;
    try { say((await api('DELETE', `/api/rules/${encodeURIComponent(r.id)}`)).message); } catch (err) { onFail(err); }
    refresh();
  }

  // Lifting a block weakens the protection: only with a passkey, the server demands it.
  async function unblock(r) {
    await once(null, { title: r.title || 'You lift a block', facts: [['Rule', r.text], ['Effect', 'Other rules apply again. Without one, matching calls ask you.']] }, async (signal) => {
      say((await withPasskey(`/api/rules/${encodeURIComponent(r.id)}/unblock`, signal)).message);
    });
    refresh();
  }

  const axis = (label, crumbs, note) => el('div', { class: 'axis' }, el('span', {}, label), el('div', { class: 'chips crumbs' },
    ...crumbs.flatMap((o, i) => [i ? el('span', { class: 'sep', 'aria-hidden': 'true' }, '›') : null,
      el('span', { class: ['chip', o.on ? 'on' : '', o.claimed ? 'claimed' : ''].filter(Boolean).join(' ') }, o.kind ? icon(o.kind) : null, o.label)]),
    note ? el('small', {}, note) : null));

  // The same order as on the request card, so that a rule reads like the choice it came from.
  function may(r) {
    const time = chosenTime(r);
    return time ? axis(r.deny ? 'May not' : 'May', [{ label: time, kind: time === 'always' ? 'always' : 'time', on: true }]) : null;
  }

  const area = (id, heading, ...content) => el('section', { class: 'rule-area', 'aria-labelledby': id }, el('h2', { id }, ...heading), ...content);

  // The note on an approval leads to the block behind it.
  function clash(c) {
    if (!c) return null;
    const to = c.rule && (() => {
      const block = active.querySelector(`[data-rule="${CSS.escape(c.rule)}"]`);
      if (!block) return;
      block.scrollIntoView({ block: 'center', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
      block.classList.add('shown');
      setTimeout(() => block.classList.remove('shown'), 1600);
    });
    return to ? el('button', { type: 'button', class: 'notice warn clash', onclick: to }, el('span', {}, c.text), el('span', { 'aria-hidden': 'true' }, '›')) : el('p', { class: 'notice warn clash' }, c.text);
  }

  const configCard = (r) => el('article', { class: `call rule tone ${r.deny ? 'no' : 'ok'}`, 'aria-label': r.text },
    el('div', { class: 'call-top' }, el('span', { class: 'dot', 'aria-hidden': 'true' }), el('span', { class: 'outcome' }, r.deny ? 'Block' : 'Allow')),
    axis('Who', r.who), may(r), axis('What', r.what, r.note), toolNames(el, r, unfolded), clash(r.clash));

  function card(r) {
    const time = r.expires ? el('time', { datetime: r.expires }, left(r.expires)) : null;
    // The line is for time-limited rules only: “always” expires as well, but only in years.
    const bar = time && r.created && r.group === 'time' ? line(r.created, r.expires) : null;
    bar?.update(now());
    if (time) clocks.push([time, r.expires, bar]);
    return el('article', { class: `call rule tone ${r.deny ? 'no' : 'ok'}`, 'aria-label': r.text, 'data-rule': r.id }, bar?.node,
      el('div', { class: 'call-top' }, el('span', { class: 'dot', 'aria-hidden': 'true' }), el('span', { class: 'outcome' }, r.deny ? 'Block' : 'Allow'), time),
      axis('Who', r.who), may(r), axis('What', r.what, r.website || (r.exact ? 'only with the same arguments' : '') || (r.includes ? `also ${r.includes}, through includes` : '')), clash(r.clash),
      el('div', { class: 'rule-foot' }, el('small', {}, origin(r, when)),
        r.who.length === 1 && /[ ,]/.test(r.who[0].label) ? null : button('Log', 'plain', () => openLog(logQuery(r))),
        r.deny ? button('Unblock …', 'plain', () => unblock(r)) : button('Revoke', 'plain danger', () => revoke(r))));
  }

  function draw() {
    if (!isOpen() || !rules || isBusy()) return;
    const next = JSON.stringify([rules, config]);
    if (next === key) return;
    key = next;
    clocks = [];
    const own = sections(rules).flatMap((s) => [el('h3', { class: 'day' }, s.title), el('div', { class: 'calls' }, ...s.rules.map(card))]);
    active.replaceChildren(area('own-rules', ['Your rules'], ...(own.length ? own : [el('p', { class: 'about' }, 'None yet.')])),
      area('config-rules', [icon('lock'), 'Pre-configured'], ...configArea(el, config, configCard)),
      el('p', { class: 'source' }, 'Without a rule, nothing runs until you approve it.'));
  }

  const list = {
    open() {
      key = '';
      if (rules) draw(); else active.replaceChildren(el('p', { class: 'none' }, 'Loading …'));
      return Promise.all([refresh(), refreshConfig()]);
    },
    refresh: () => Promise.all([refresh(), refreshConfig()]),
  };
  const current = () => ({ catalog, clients }[tab] || list);
  show();
  return {
    open: () => current().open(),
    refresh: () => current().refresh(),
    tick() { if (!isBusy() && tab === 'active') refresh.unlessRunning(); },
    // Every second: the time left. An expired rule disappears with the next state from Airlock.
    clock() {
      let over = false;
      for (const [node, expires, bar] of clocks) {
        bar?.update(now());
        const text = left(expires);
        if (node.textContent !== text) { node.textContent = text; over ||= text === 'expired'; }
      }
      if (over) refresh();
    },
  };
}
