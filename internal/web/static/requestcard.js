// The card of one open request.
import { button, el } from './dom.js';
import { scrollBox } from './guard.js';
import { icon } from './icons.js';
import { middle, timeline } from './logic.js';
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
  card.open = false;
  card.loadArgs = on.loadArgs;
  const main = r.levels.find((l) => l.primary);
  const body = r.rules && main ? withRules(card, act, main, on) : withLevels(card, act, main, on);
  card.node = el('article', { class: 'card', 'data-id': r.id, 'aria-labelledby': titleID(r) }, card.line.node, ...body);
  buildArgs(card);
}

const titleID = (r) => `t-${r.id}`;

const loginHead = (r) => r.login && [el('h2', { id: titleID(r), class: 'login-title' }, r.login.title),
  el('div', { class: 'login-site' }, el('p', {}, r.login.website), el('small', {}, r.login.check))];

const axis = (label, ...content) => el('div', { class: 'axis' }, el('span', {}, label), ...content);

const notices = (r) => [r.escalation, ...r.notices].filter(Boolean).map((n) => el('p', { class: 'notice warn' }, n));

// why: what the agent claims, in the same form as the rows above it, and marked as only claimed.
function why(r) {
  const claimed = r.groups.find((g) => g.title !== 'verified');
  if (!claimed) return null;
  const only = claimed.facts.length === 1 && claimed.facts[0].label === 'Reason';
  return axis('Why', el('div', { class: 'why' },
    scrollBox('Why', only ? el('p', {}, claimed.facts[0].value) : facts(claimed)),
    el('small', {}, icon('claimed'), claimed.title)));
}

// With rules, Who and What are the heading themselves: the path as breadcrumbs, nothing twice.
function withRules(card, act, main, on) {
  const r = card.request, login = loginHead(r);
  const panel = rulePanel(card, act, main, login ? null : titleID(r), on);
  card.names = panel.names;
  // Who already shows the agent. Who triggered it is verified too. The name at the server is in the catalog.
  const by = r.groups[0].facts.find((f) => f.label === 'Started by');
  return [el('div', { class: 'top' }, el('span', {}, ...(by ? [icon('verified'), `Started by ${by.value}`] : [])), card.time),
    ...(login || []), panel.head, why(r), ...notices(r), panel.node];
}

function withLevels(card, act, main, on) {
  const r = card.request, login = loginHead(r), wide = r.levels.filter((l) => !l.primary && !l.rule);
  const name = login ? el('div', {}, ...login) : el('h2', { id: titleID(r) }, r.tool), who = facts(r.groups[0]);
  card.names = [name, who.querySelector('dd')];
  card.pick = () => { card.open = !card.open; buildArgs(card); };
  return [el('div', { class: 'top' }, el('span', {}, r.chain || r.kind), card.time),
    name,
    el('div', { class: 'group verified' }, el('h3', {}, r.groups[0].title), who),
    el('div', { class: 'panel' }, card.args, why(r)), ...notices(r),
    el('div', { class: 'row' },
      act('deny', 'deny', () => on.deny(r), r.deny),
      main ? act(main.level, 'primary', () => on.approve(r, main), main.label) : null),
    wide.length ? el('div', { class: 'wide' }, el('h3', {}, 'Approve for longer'),
      ...wide.map((l) => act(l.level, '', () => on.approve(r, l), l.label, el('small', { class: 'scope' }, l.scope), card.covered.get(l.level)))) : null];
}

const kindOf = (key) => (key.startsWith('group:') ? 'everyone' : key.startsWith('node:') ? 'node' : key);
const DURATIONS = [{ key: 'once', label: 'ask', icon: 'ask' }, { key: '15m', label: '15 min', icon: 'time' }, { key: 'always', label: 'always', icon: 'always' }];

// A panel that reads as a sentence: “Who agent-a May ask What firetv › elevated › install-apk › args”. Who and What are
// breadcrumbs from wide to narrow. “ask” approves only this one call, so there the narrowest step is selected; picking
// a wider one switches to 15 min, because it would change nothing for a single call. Going from “ask” to a duration
// keeps the narrowest step: a rule never covers more than the user tapped. Only levels the server names for this
// request can be sent, and it checks them again. The session is only claimed by the agent and therefore dashed.
function rulePanel(card, act, once, title, on) {
  const r = card.request;
  const first = { who: (r.rules.who.find((o) => o.key === 'agent') || r.rules.who.at(-1)).key, what: r.rules.what.at(-1).key };
  const pick = { ...first, dur: 'once' };
  const levelOf = (dir) => pick.dur === 'once' ? null : r.levels.find((l) => l.level === ['r', dir, pick.who, pick.what, pick.dur].join('|'));
  const allow = act('rule-allow', 'primary', () => pick.dur === 'once' ? on.approve(r, once) : levelOf('allow') && on.approve(r, levelOf('allow')), '');
  const block = act('rule-deny', 'deny', () => pick.dur === 'once' ? on.deny(r) : levelOf('deny') && on.approve(r, levelOf('deny')), '');
  const summary = el('p', { class: 'rule-summary', 'aria-live': 'polite' });
  const head = el('div', { class: 'panel' }), drawn = [];
  // Without its own step for the arguments (none, or a login), unfolding selects nothing.
  const hasArgs = r.rules.what.some((o) => o.key === 'call') && !r.login;
  const update = () => {
    for (const draw of drawn) draw();
    const a = levelOf('allow'), d = levelOf('deny'), single = pick.dur === 'once';
    allow.hidden = !single && !a; block.hidden = !single && !d;
    allow.textContent = single ? 'Approve once' : 'Approve';
    block.textContent = single ? 'Deny' : pick.dur === 'always' ? 'Never' : 'Block';
    summary.textContent = single ? 'Only this one call. Asks again next time.' : !a && !d ? r.rules.neither || '' : [`${(a || d).label}`, a ? '' : r.rules.only_block].filter(Boolean).join('. ');
    head.classList.toggle('single', single);
  };
  const choose = (name, key) => {
    if (name === 'dur') { if (key === 'once') Object.assign(pick, first); }
    else if (name === 'what' && key === 'call' && hasArgs) return card.pick();
    else {
      if (pick.dur === 'once' && pick[name] !== key) pick.dur = '15m';
      if (name === 'what') { card.open = false; buildArgs(card); }
    }
    pick[name] = key;
    update();
  };
  card.pick = () => {
    card.open = !hasArgs || pick.what === 'call' ? !card.open : true;
    if (hasArgs) pick.what = 'call';
    buildArgs(card);
    update();
  };
  const row = (label, name, options, cls, id) => {
    const group = el('div', { class: cls, role: 'radiogroup', 'aria-label': label, ...(id ? { id } : {}) }), crumbs = name !== 'dur';
    const chips = options.map((o) => {
      const args = hasArgs && name === 'what' && o.key === 'call';
      return el('button', { type: 'button', role: 'radio', ...(o.claimed ? { title: 'claimed by the agent' } : {}), onclick: () => choose(name, o.key) },
        icon(o.icon || kindOf(o.key)), args ? `${o.label} · ${r.args.total}` : o.label);
    });
    group.append(...chips.flatMap((c, i) => (crumbs && i ? [el('span', { class: 'sep', 'aria-hidden': 'true' }, '›'), c] : [c])));
    drawn.push(() => options.forEach((o, i) => {
      const chosen = pick[name] === o.key;
      chips[i].className = ['chip', chosen ? 'on' : '', o.claimed ? 'claimed' : ''].filter(Boolean).join(' ');
      chips[i].setAttribute('aria-checked', String(chosen));
      if (hasArgs && name === 'what' && o.key === 'call') chips[i].setAttribute('aria-expanded', String(card.open));
    }));
    return axis(label, group);
  };
  const who = row('Who', 'who', r.rules.who, 'chips crumbs'), may = row('May', 'dur', DURATIONS, 'chips durations');
  const what = row('What', 'what', r.rules.what, 'chips crumbs', title);
  head.append(who, may, what, card.args);
  update();
  return { head, node: el('div', { class: 'decide' }, summary, el('div', { class: 'row rule-buttons' }, block, allow)), names: [who, what] };
}

// buildArgs: one line to swipe through, or with card.open every value in full below each other. Long values scroll on
// their own, so that a long text cannot push the field after it (say, one more recipient) out of sight.
export function buildArgs(card) {
  const r = card.request, a = card.full?.args || r.args;
  // No arguments: no space for them.
  card.args.hidden = Boolean(r.login) || !a.fields.length && !a.truncated;
  card.args.classList.toggle('open', card.open);
  const tap = () => { if (!String(getSelection())) card.pick(); };
  const pill = (f) => {
    const empty = f.value === '', text = empty ? 'empty text' : f.value + (f.cut ? ' …' : '');
    const key = f.key ? el('span', { class: 'key' }, f.key) : null;
    return card.open
      ? el('div', { class: 'arg', title: f.type, onclick: tap }, key, scrollBox(f.key || 'Arguments', el('span', { class: empty ? 'none' : 'value' }, text)))
      : el('button', { type: 'button', class: 'arg', 'aria-label': `${f.key} ${text}`, onclick: tap }, key, el('span', { class: empty ? 'none' : 'value' }, middle(text)));
  };
  const line = el('div', { class: 'args-line' }, ...a.fields.map(pill));
  card.args.replaceChildren(line,
    a.truncated ? el('div', { class: 'args-cut' }, el('p', {}, a.hint), button('Load all', '', () => card.loadArgs(card))) : '');
}
