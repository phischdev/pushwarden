// Clients in the “Rules” tab: who works through Warden, what they have, which rules concern them and when they were last
// active. Everything comes from Airlock (clients.go). Only one thing can be changed: pausing a client (pause.go).
import { toolNames } from './configrules.js';
import { latest } from './logic.js';

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

export function ago(at, now) {
  const min = Math.floor((now - at) / 60000);
  if (min < 1) return 'just now';
  if (min < 60) return `${min} min ago`;
  if (min < 24 * 60) return `${Math.floor(min / 60)} h ago`;
  return new Date(at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
}

export const summary = (d) => [d.services.length ? plural(d.services.length, 'service') : 'no services', d.rules.length + d.fixed.length ? plural(d.rules.length + d.fixed.length, 'rule') : 'no rules'].join(' · ');
// The time of day instead of the time left, because this view does not count down.
export const until = (at) => `until ${new Date(at).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}`;
export const share = (s) => (s.has === s.of ? `all ${s.of}` : `${s.has} of ${s.of}`);

// A group with a single client of the same name would be one line too many (“agent-a › agent-a”).
export const flat = (nodes) => nodes.map((n) => (n.children?.length === 1 && n.children[0].label === n.label ? n.children[0] : n));

export function createClients({ root, el, button, api, isOpen, isBusy, onWorked, onError, onFail, openLog, now, ask, say, lift }) {
  let data = null, key = '';
  const open = new Set(), unfolded = new Set();

  const refresh = latest(async () => {
    try {
      data = await api('GET', '/api/clients');
      onWorked();
      draw();
    } catch (err) {
      onError(err, Boolean(data));
      if (!data && err.code !== 'auth') root.replaceChildren(el('div', { class: 'notice warn' }, el('p', {}, err.message)));
    }
  });

  const part = (title, ...content) => el('section', { class: 'client-part' }, el('h3', {}, title), ...content);
  const service = (s) => el('li', {}, el('span', {}, s.label), el('small', {}, share(s)),
    s.has === s.of ? null : el('small', { class: 'groups' }, s.groups.map((g) => `${g.label} ${share(g)}`).join(', ')));
  const rule = (r) => el('li', { class: `tone ${r.deny ? 'no' : 'ok'}` }, el('span', { class: 'dot', 'aria-hidden': 'true' }),
    el('span', {}, r.text), r.expires ? el('small', {}, until(r.expires)) : r.fixed ? el('small', {}, 'Pre-configured') : null, r.note ? el('small', { class: 'groups' }, r.note) : null, toolNames(el, r, unfolded));
  const outside = (t) => el('li', {}, el('span', {}, t.text), toolNames(el, t, unfolded));

  async function pause(n) {
    if (!await ask(`Pause ${n.name}?`, 'All of its calls through Warden are blocked and its open requests are denied. To resume it, you need your passkey.', 'Pause')) return;
    try { say((await api('POST', `/api/clients/${encodeURIComponent(n.key.slice(2))}/pause`)).message); } catch (err) { onFail(err); }
    refresh();
  }

  async function resume(n) {
    await lift({ id: n.detail.paused.rule, text: n.detail.paused.text, title: `You resume ${n.name}` });
    refresh();
  }

  function pausing(n) {
    const p = n.detail.paused;
    if (!p) return button('Pause', 'plain danger', () => pause(n));
    return p.rule ? button('Resume …', 'plain', () => resume(n)) : null;
  }

  function detail(n) {
    const d = n.detail, rules = [...d.rules, ...d.fixed.map((r) => ({ ...r, fixed: true }))];
    return el('div', { class: 'node-body client' },
      d.paused && !d.paused.rule ? el('p', { class: 'notice warn' }, `${d.paused.text}. Lift that rule under “Active” to resume.`) : null,
      d.services.length ? part('Services', el('ul', {}, ...d.services.map(service))) : null,
      d.outside.length ? part('Tools without a service', el('ul', {}, ...d.outside.map(outside))) : null,
      part('Rules', rules.length ? el('ul', {}, ...rules.map(rule)) : el('p', { class: 'about' }, 'None for the tools offered right now. Without a rule, nothing runs until you approve it.')),
      el('div', { class: 'client-foot' }, button('Show log', 'plain', () => openLog(n.name)), pausing(n)));
  }

  function row(n) {
    const isOpen = open.has(n.key), d = n.detail;
    const node = el('li', { class: isOpen ? 'node open' : 'node' });
    const active = d && (d.paused ? el('small', { class: 'paused' }, 'Paused') : d.active ? el('time', { datetime: d.active }, ago(Date.parse(d.active), now())) : el('small', {}, 'no calls in the log'));
    node.append(el('button', { type: 'button', class: 'node-head', 'aria-expanded': String(isOpen), onclick: () => {
      if (isOpen) open.delete(n.key); else open.add(n.key);
      const next = row(n);
      node.replaceWith(next);
      next.firstChild.focus({ preventScroll: true });
    } }, el('span', { class: 'turn', 'aria-hidden': 'true' }, '›'),
    el('span', { class: 'node-name' }, n.label, d ? el('small', {}, summary(d)) : null), active || el('small', {}, plural(n.children.length, 'client'))));
    if (isOpen) node.append(d ? detail(n) : el('div', { class: 'node-body' }, el('ul', { class: 'nodes' }, ...n.children.map(row))));
    return node;
  }

  function draw() {
    if (!isOpen() || !data || isBusy()) return;
    const next = JSON.stringify(data);
    if (next === key) return;
    key = next;
    root.replaceChildren(data.length ? el('ul', { class: 'nodes tree calls' }, ...flat(data).map(row))
      : el('div', { class: 'empty' }, el('p', { class: 'empty-title' }, 'No clients'), el('p', {}, 'No client has a tool right now.')),
    el('p', { class: 'source' }, 'Which services a client has is set in the server’s config. Shown is access through Warden. A client is missing here while the servers offer none of its tools.'));
  }

  return {
    open() {
      key = '';
      if (data) draw(); else root.replaceChildren(el('p', { class: 'none' }, 'Loading …'));
      return refresh();
    },
    refresh,
  };
}
