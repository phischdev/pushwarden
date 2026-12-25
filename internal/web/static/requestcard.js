// The card of one open request.
import { button, el } from './dom.js';
import { scrollBox } from './guard.js';
import { timeline } from './logic.js';
import { serverNow } from './state.js';

export function setCovered(small, l) {
  if (!small || small.textContent === l.covered_text) return;
  small.textContent = l.covered_text;
  small.className = l.covered ? 'covers' : '';
}

const facts = (g) => el('dl', {}, ...g.facts.map((f) => el('div', {}, el('dt', {}, f.label), el('dd', {}, f.value))));

// buildCard fills card: node and the parts that change later. on: { approve(r, level), deny(r), loadArgs(card) }.
export function buildCard(card, r, on) {
  const act = (name, cls, fn, ...children) => el('button', { type: 'button', class: cls, 'data-guard': `${r.id} ${r.shown} ${name}`, onclick: fn }, ...children);
  card.request = r;
  card.covered = new Map(r.levels.map((l) => [l.level, el('small')]));
  for (const l of r.levels) setCovered(card.covered.get(l.level), l);
  card.time = el('time', { datetime: r.expires });
  card.line = timeline(el, r.created, r.expires);
  card.line.update(serverNow());
  card.args = el('div', { class: 'args' });
  const main = r.levels.find((l) => l.primary);
  const body = r.rules && main ? withRules(card, act, main, on) : withLevels(card, act, main, on);
  card.node = el('article', { class: 'card', 'data-id': r.id, 'aria-labelledby': titleID(r) }, card.line.node, ...body);
  buildArgs(card, on.loadArgs);
}

const titleID = (r) => `t-${r.id}`;

const loginHead = (r) => r.login && [el('h2', { id: titleID(r), class: 'login-title' }, r.login.title),
  el('div', { class: 'login-site' }, el('p', {}, r.login.website), el('small', {}, r.login.check))];

const claimsAndNotices = (r) => [
  ...r.groups.filter((g) => g.title !== 'verified').map((g) => el('div', { class: 'group claimed' }, el('h3', {}, g.title), scrollBox(g.title, facts(g)))),
  r.escalation ? el('p', { class: 'notice warn' }, r.escalation) : null,
  ...r.notices.map((n) => el('p', { class: 'notice warn' }, n)),
];

// With rules, Who and What are the heading themselves: the path as breadcrumbs, nothing twice.
function withRules(card, act, main, on) {
  const r = card.request, login = loginHead(r);
  const panel = rulePanel(r, act, main, login ? null : titleID(r), on);
  card.names = panel.names;
  // Who already shows the agent. What else Airlock has verified (name at the server, who triggered it) goes here.
  const checked = { ...r.groups[0], facts: r.groups[0].facts.filter((f) => f.label !== 'Agent') };
  return [el('div', { class: 'top' }, el('span', {}), card.time),
    ...(login || []), panel.head,
    checked.facts.length ? el('div', { class: 'group verified' }, el('h3', {}, checked.title), facts(checked)) : null,
    card.args, ...claimsAndNotices(r), panel.node];
}

function withLevels(card, act, main, on) {
  const r = card.request, login = loginHead(r), wide = r.levels.filter((l) => !l.primary && !l.rule);
  const name = login ? el('div', {}, ...login) : el('h2', { id: titleID(r) }, r.tool), who = facts(r.groups[0]);
  card.names = [name, who.querySelector('dd')];
  return [el('div', { class: 'top' }, el('span', {}, r.chain || r.kind), card.time),
    name,
    el('div', { class: 'group verified' }, el('h3', {}, r.groups[0].title), who),
    card.args, ...claimsAndNotices(r),
    el('div', { class: 'row' },
      act('deny', 'deny', () => on.deny(r), r.deny),
      main ? act(main.level, 'primary', () => on.approve(r, main), main.label) : null),
    wide.length ? el('div', { class: 'wide' }, el('h3', {}, 'Approve for longer'),
      ...wide.map((l) => act(l.level, '', () => on.approve(r, l), l.label, el('small', { class: 'scope' }, l.scope), card.covered.get(l.level)))) : null];
}

// A panel with three axes (Who, What, Time): Who and What as breadcrumbs from wide to narrow (“agent-a › project-x”,
// “firetv › elevated › install-apk”), Time “once · 15 min · always”.
// Preselected are the narrowest step for What and the client (not the session) for Who; one tap on “Approve once” is
// a plain single approval. Only levels the server names for this request can be sent, and it checks them again. The
// session is only claimed by the agent and therefore dashed.
function rulePanel(r, act, once, title, on) {
  const pick = { who: (r.rules.who.find((o) => o.key === 'agent') || r.rules.who.at(-1)).key, what: r.rules.what.at(-1).key, dur: 'once' };
  const levelOf = (dir) => pick.dur === 'once' ? null : r.levels.find((l) => l.level === ['r', dir, pick.who, pick.what, pick.dur].join('|'));
  const allow = act('rule-allow', 'primary', () => pick.dur === 'once' ? on.approve(r, once) : levelOf('allow') && on.approve(r, levelOf('allow')), '');
  const block = act('rule-deny', 'deny', () => pick.dur === 'once' ? on.deny(r) : levelOf('deny') && on.approve(r, levelOf('deny')), '');
  const summary = el('p', { class: 'rule-summary', 'aria-live': 'polite' });
  const rows = {};
  const update = () => {
    const a = levelOf('allow'), d = levelOf('deny'), single = pick.dur === 'once';
    allow.hidden = !single && !a; block.hidden = !single && !d;
    allow.textContent = single ? 'Approve once' : 'Approve';
    block.textContent = single ? 'Deny' : pick.dur === 'always' ? 'Never' : 'Block';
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
    row('Time', 'dur', [{ key: 'once', label: 'once' }, { key: '15m', label: '15 min' }, { key: 'always', label: 'always' }], false),
    summary, el('div', { class: 'row rule-buttons' }, block, allow));
  update();
  return { head: el('div', { class: 'rules head' }, who, what), node, names: [who, what] };
}

export function buildArgs(card, loadArgs) {
  const r = card.request, a = card.full?.args || r.args;
  // No arguments: no space for them.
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
