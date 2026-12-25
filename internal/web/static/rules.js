// Reiter „Rules“: alles, was gilt. Einzige Quelle ist Airlock (rules.go, config_rules.go), hier wird nur gezeichnet.

// Reihenfolge der Abschnitte: erst was abläuft, dann was an einer Sitzung hängt, dann Dauerhaftes.
export const SECTIONS = [['time', 'Time-limited'], ['session', 'This session only'], ['always', 'Always']];

// Was die Konfiguration fest erlaubt oder verbietet, steht bei den dauerhaften Regeln, nach den eigenen.
export const sections = (rules, config = []) => SECTIONS.map(([key, title]) => ({ title,
  rules: [...rules.filter((r) => r.group === key), ...(key === 'always' ? config.map((r) => ({ ...r, fixed: true })) : [])] })).filter((s) => s.rules.length);

// logQuery: Suche im Log nach dem, was die Regel betrifft. „everything“ ist kein Teil des Pfads, die Sitzung steht
// nicht bei jedem Aufruf im Log.
export const logQuery = (r) => [r.who[0], ...r.what].map((c) => c.label).filter((l) => l !== 'everything' && l !== 'everyone').join(' ');

export const origin = (r, when) => [r.by ? `Set on ${r.by}` : r.created ? 'Set' : '', r.created ? when(r.created) : ''].filter(Boolean).join(', ');

// createRules baut den Reiter. left(expires) -> Restzeit als Text, 'expired' am Ende.
export function createRules({ root, el, button, api, ask, once, getPasskey, say, left, line, now, isOpen, isBusy, onWorked, onError, openLog, catalogIn, clientsIn }) {
  // Umschalter Active | Clients | Catalog: was gilt, für wen, worauf.
  const active = el('div', {}), shelf = el('div', { hidden: '' }), people = el('div', { class: 'clients', hidden: '' });
  let tab = 'active';
  const catalog = catalogIn(shelf, { isOpen: () => isOpen() && tab === 'catalog' });
  const clients = clientsIn(people, { isOpen: () => isOpen() && tab === 'clients', lift: (r) => unblock(r) });
  const tabs = [['active', 'Active'], ['clients', 'Clients'], ['catalog', 'Catalog']].map(([name, label]) => [name, el('button', { type: 'button', onclick: () => { tab = name; show(); scrollTo(0, 0); current().open(); } }, label)]);
  const show = () => {
    for (const [name, b] of tabs) b.setAttribute('aria-pressed', String(name === tab));
    active.hidden = tab !== 'active';
    shelf.hidden = tab !== 'catalog';
    people.hidden = tab !== 'clients';
  };
  root.replaceChildren(el('div', { class: 'seg', role: 'group', 'aria-label': 'Rules view' }, ...tabs.map(([, b]) => b)), active, people, shelf);
  let rules = null, config = null, key = '', loading = false, clocks = [];
  const when = (s) => new Date(s).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });

  async function refresh() {
    if (loading) return;
    loading = true;
    try {
      rules = await api('GET', '/api/rules');
      onWorked();
      draw();
    } catch (err) {
      onError(err, Boolean(rules));
      if (!rules && err.code !== 'auth') active.replaceChildren(el('div', { class: 'notice warn' }, el('p', {}, err.message)));
    } finally { loading = false; }
  }

  // Die Konfiguration ändert sich nur mit einem Neustart und kostet Airlock spürbar Rechenzeit: nur beim Öffnen und
  // Herunterziehen. Fehlt sie (null), bleibt der Rest brauchbar, aber die Seite behauptet nicht, das sei alles.
  async function refreshConfig() {
    try { config = await api('GET', '/api/rules/config'); draw(); } catch (err) { if (err.code === 'auth') onError(err, false); else { config ??= false; draw(); } }
  }

  async function revoke(r) {
    if (!await ask('Revoke this approval?', `${r.text}. After that, matching calls ask you again.`, 'Revoke')) return;
    try { say((await api('DELETE', `/api/rules/${encodeURIComponent(r.id)}`)).message); } catch (err) { onError(err, true); }
    refresh();
  }

  // Eine Sperre aufheben lockert den Schutz: nur mit Passkey, der Server verlangt ihn.
  async function unblock(r) {
    const path = `/api/rules/${encodeURIComponent(r.id)}/unblock`;
    await once(null, { title: r.title || 'You lift a block', facts: [['Rule', r.text], ['Effect', 'Other rules apply again. Without one, matching calls ask you.']] }, async (signal) => {
      const options = await api('POST', `${path}/begin`);
      say((await api('POST', `${path}/finish`, await getPasskey(options, signal))).message);
    });
    refresh();
  }

  function lock() {
    const NS = 'http://www.w3.org/2000/svg', svg = document.createElementNS(NS, 'svg'), path = document.createElementNS(NS, 'path');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    path.setAttribute('d', 'M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3');
    svg.append(path);
    return svg;
  }

  const axis = (label, crumbs, note) => el('div', { class: 'axis' }, el('span', {}, label), el('div', { class: 'chips crumbs' },
    ...crumbs.flatMap((o, i) => [i ? el('span', { class: 'sep', 'aria-hidden': 'true' }, '›') : null,
      el('span', { class: ['chip', o.on ? 'on' : '', o.claimed ? 'claimed' : ''].filter(Boolean).join(' ') }, o.label)]),
    note ? el('small', {}, note) : null));

  // Der Hinweis an einer Freigabe führt zur Sperre, die dahintersteckt.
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

  function card(r) {
    if (r.fixed) {
      return el('article', { class: `call rule tone ${r.deny ? 'no' : 'ok'}`, 'aria-label': r.text },
        el('div', { class: 'call-top' }, el('span', { class: 'dot', 'aria-hidden': 'true' }), el('span', { class: 'outcome' }, r.deny ? 'Block' : 'Allow')),
        axis('Who', r.who), axis('What', r.what), clash(r.clash), el('div', { class: 'rule-foot fixed' }, lock(), el('small', {}, 'Set in config')));
    }
    const time = r.expires ? el('time', { datetime: r.expires }, left(r.expires)) : null;
    // Die Linie nur bei befristeten Regeln: „always“ läuft zwar auch ab, aber erst in Jahren.
    const bar = time && r.created && r.group === 'time' ? line(r.created, r.expires) : null;
    bar?.update(now());
    if (time) clocks.push([time, r.expires, bar]);
    return el('article', { class: `call rule tone ${r.deny ? 'no' : 'ok'}`, 'aria-label': r.text, 'data-rule': r.id }, bar?.node,
      el('div', { class: 'call-top' }, el('span', { class: 'dot', 'aria-hidden': 'true' }), el('span', { class: 'outcome' }, r.deny ? 'Block' : 'Allow'), time),
      axis('Who', r.who), axis('What', r.what, r.website || (r.exact ? 'only with the same arguments' : '') || (r.includes ? `also ${r.includes}, through includes` : '')), clash(r.clash),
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
    const parts = sections(rules, config || []).flatMap((s) => [el('h2', { class: 'day' }, s.title), el('div', { class: 'calls' }, ...s.rules.map(card))]);
    parts.push(el('p', { class: parts.length ? 'source' : 'rest' }, config === null ? '' : config ? (parts.length ? 'Everything else asks you first.' : 'Everything asks you first.')
      : 'Couldn’t check the server’s config. There may be more rules than these.'));
    active.replaceChildren(...parts);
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
    tick() { if (!isBusy() && tab === 'active') refresh(); },
    // Jede Sekunde: Restzeiten. Läuft eine ab, verschwindet sie mit dem nächsten Stand aus Airlock.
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
