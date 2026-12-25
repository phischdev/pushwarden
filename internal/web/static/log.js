// Reiter „Log“: jeder Aufruf durch Airlock, auch die ohne Frage durchgelassenen (Airlocks Audit-Log).
// Filter, Suche und Zusammenfassen rechnet der Server (activity_select.go); hier wird gefragt und gezeichnet.

// „Auto“ heißt: eine Regel hat entschieden, nicht der Nutzer. Die Schlüssel kommen vom Server (kinds).
export const KINDS = [['', 'All'], ['approved', 'Approved'], ['auto-approved', 'Auto-approved'], ['denied', 'Denied'],
  ['auto-blocked', 'Auto-blocked'], ['failed', 'Failed'], ['open', 'Open'], ['event', 'Events']];

// Ergebnis -> Wort und Farbe. Die Farben heißen wie die Pills, damit beides immer zusammenpasst; nur Ereignisse haben eigene.
const OUTCOMES = {
  allowed: ['auto-approved', 'auto-approved'], approved: ['approved', 'approved'], denied: ['denied', 'denied'], blocked: ['auto-blocked', 'auto-blocked'],
  error: ['error', 'failed'], timeout: ['timed out', 'failed'], aborted: ['aborted', 'failed'], running: ['running', 'open live'], waiting: ['waiting', 'open live'],
  'emergency stop': ['emergency stop', 'denied'], 'emergency stop, not everything denied or revoked': ['emergency stop, incomplete', 'denied'],
  'late timed approval revoked during emergency stop': ['late approval revoked', 'event'],
  'client paused': ['client paused', 'denied'],
  'passkey check invalid': ['passkey check failed', 'denied'], 'code for a new passkey issued': ['code for a new passkey', 'warn'],
};
export const outcomeWord = (o) => OUTCOMES[o] || [o, 'event'];

// So oft lädt eine Suche ohne Treffer von selbst weiter, dann fragt sie.
const PATIENCE = 10;

export const seconds = (ms) => (ms < 1000 ? `${ms} ms` : ms < 60000 ? `${Math.round(ms / 100) / 10} s` : `${Math.round(ms / 60000)} min`);

export function activityPath({ kind, you, q }, before, burst) {
  const p = new URLSearchParams();
  if (kind) p.set('kind', kind);
  if (you) p.set('you', '1');
  if (q.trim()) p.set('q', q.trim());
  if (before) p.set('before', before);
  if (burst) p.set('burst', burst);
  const s = p.toString();
  return `/api/activity${s ? `?${s}` : ''}`;
}

// addTerm: Tipp auf ein Glied von Who oder What. Es kommt zur Suche dazu, steht es schon da, bleibt sie gleich.
export function addTerm(q, term) {
  const words = q.trim().split(/\s+/).filter(Boolean), have = new Set(words.map((w) => w.toLowerCase()));
  return [...words, ...term.split(/\s+/).filter((w) => w && !have.has(w.toLowerCase()))].join(' ');
}

export function burstText({ count, open, span_ms: span }, word) {
  return { what: `${count}${open ? '+' : ''} ${word}`, span: seconds(span) };
}

// coverage sagt, wie weit zurück gelesen wurde. Sonst hielte man „nichts gefunden“ für „gibt es nicht“.
export const coverage = (next, since, searching, when) => (next ? `${searching ? 'Searched' : 'Read'} back to ${when(since)}.`
  : searching ? 'Searched the whole log.' : 'This is where the log begins.');

const day0 = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
export function dayLabel(d, now = new Date()) {
  const diff = Math.round((day0(now) - day0(d)) / 864e5);
  return diff === 0 ? 'Today' : diff === 1 ? 'Yesterday' : d.toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long' });
}
const clock = (d) => d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });

// arrange bringt die Kinder von parent in die Reihenfolge nodes und fasst an, was sich ändert, sonst nichts. So
// behalten alle anderen Karten Fokus, Markierung und innere Scrollposition.
function arrange(parent, nodes) {
  const keep = new Set(nodes);
  for (const n of [...parent.childNodes]) if (!keep.has(n)) n.remove();
  let at = parent.firstChild;
  for (const n of nodes) { if (n === at) at = at.nextSibling; else parent.insertBefore(n, at); }
}

// createLog baut den Reiter. onError(err, stale): stale heißt, es steht noch ein älterer Stand da.
export function createLog({ root, el, button, api, searchField, spinner, pages, isOpen, onWorked, onError }) {
  const { emptyBook, put, gap, cursorAt, unfinished } = pages;
  const ask = { kind: '', you: false, q: '' };
  try { ask.you = localStorage.getItem('warden-log-mode') === 'you'; } catch { /* egal */ }
  let book = emptyBook, asking = new AbortController(), ticks = 0, typing = 0;
  let refreshing = null, more = '', fruitless = 0; // more: '', loading, failed
  const open = new Map(); // ID einer zusammengefassten Zeile -> ihre Aufrufe, null solange sie laden
  const cards = new Map(), days = new Map(); // gezeichnete Karten und Tage, zum Wiederverwenden

  // Kopf: bleibt stehen, während sich die Liste ändert, sonst verlöre das Suchfeld den Fokus.
  const { node: field, input: search } = searchField({ placeholder: 'Search who, what, reason …', label: 'Search the log',
    onInput: () => { clearTimeout(typing); typing = setTimeout(() => { ask.q = search.value; changed(); }, 250); }, onClear: () => setQuery('') });
  const choice = (cls, label, options, pressed, pick) => {
    const buttons = options.map(([value, text, tone]) => [value, el('button', { type: 'button', class: tone || '', onclick: () => { pick(value); changed(); } },
      tone ? el('span', { class: 'dot', 'aria-hidden': 'true' }) : null, text)]);
    const draw = () => buttons.forEach(([value, b]) => b.setAttribute('aria-pressed', String(pressed() === value)));
    return { node: el('div', { class: cls, role: 'group', 'aria-label': label }, ...buttons.map(([, b]) => b)), draw };
  };
  const seg = choice('seg', 'Which calls', [[false, 'All'], [true, 'By you']], () => ask.you, (v) => {
    ask.you = v;
    try { localStorage.setItem('warden-log-mode', v ? 'you' : 'all'); } catch { /* egal */ }
  });
  const pills = choice('pills', 'Result', KINDS.map(([kind, text]) => [kind, text, kind && `tone ${kind}`]), () => ask.kind, (v) => { ask.kind = v; });
  const list = el('div', { class: 'log-list', 'aria-live': 'off' }), foot = el('div', { class: 'log-foot' });
  root.replaceChildren(field, seg.node, pills.node, list, foot);

  const searching = () => Boolean(ask.kind || ask.you || ask.q.trim());
  const setQuery = (q) => { clearTimeout(typing); ask.q = search.value = q; changed(); };
  const clear = () => { ask.kind = ''; ask.you = false; setQuery(''); };
  const fetchPage = (before, burst) => api('GET', activityPath(ask, before, burst), undefined, { signal: asking.signal });

  // changed: eine neue Frage. Die alte Liste bleibt blass stehen, bis die Antwort da ist.
  function changed() {
    asking.abort();
    asking = new AbortController();
    refreshing = null;
    more = '';
    fruitless = 0;
    open.clear();
    book = emptyBook;
    seg.draw();
    pills.draw();
    pills.node.querySelector('[aria-pressed="true"]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    list.classList.add('stale');
    refresh();
  }

  // refresh holt die oberste Seite neu. Liegt dazwischen mehr als eine Seite Neues, holt es auch das.
  function refresh(tick = false) {
    if (refreshing) return tick ? undefined : refreshing;
    const own = asking.signal;
    const work = async () => {
      const got = [['', await fetchPage()]], last = () => got.at(-1)[1];
      for (let i = 0; i < 5 && gap(book, last()); i++) got.push([last().next, await fetchPage(last().next)]);
      // Nach langer Pause fehlt zu viel: lieber von oben neu als mit einem Loch.
      const anew = gap(book, last());
      // Auch weiter unten kann inzwischen ein Aufruf fertig sein.
      for (const item of anew || ticks ? [] : unfinished(book, last()).slice(0, 3)) got.push([cursorAt(item), await fetchPage(cursorAt(item))]);
      if (own.aborted) return;
      // Erst jetzt einsetzen: Währenddessen kann unten nachgeladen worden sein.
      book = (anew ? got.slice(0, 1) : got).reduce((b, [from, page]) => put(b, page, from), anew ? emptyBook : book);
      onWorked();
      draw();
      for (const id of open.keys()) if (open.get(id)?.count !== burstOf(id)?.count) loadBurst(id);
    };
    refreshing = work().catch((err) => {
      if (own.aborted) return;
      onError(err, book.loaded);
      if (!book.loaded && err.code !== 'auth') { cards.clear(); days.clear(); list.replaceChildren(el('div', { class: 'notice warn' }, el('p', {}, err.message))); }
    }).finally(() => { if (!own.aborted) { refreshing = null; list.classList.remove('stale'); reach(); } });
    return refreshing;
  }

  async function loadMore() {
    if (more === 'loading' || !book.next || !isOpen()) return;
    const own = asking.signal, from = book.next;
    more = 'loading';
    drawFoot();
    try {
      const page = await fetchPage(from);
      if (own.aborted) return;
      fruitless = page.items.length ? 0 : fruitless + 1;
      book = put(book, page, from);
      more = '';
      onWorked();
      draw();
      reach();
    } catch (err) {
      if (own.aborted) return;
      more = 'failed';
      if (err.code === 'auth') onError(err, true);
      drawFoot();
    }
  }

  // reach lädt weiter, solange das Ende der Liste in Sichtweite ist. Der Beobachter meldet nur Wechsel, darum fragt
  // loadMore nach jeder Seite selbst noch einmal.
  const near = () => isOpen() && foot.getBoundingClientRect().top < innerHeight + 900;
  const reach = () => { if (book.loaded && more === '' && fruitless < PATIENCE && near()) loadMore(); };
  // Zusätzlich beim Scrollen selbst: Auf den Beobachter allein ist nicht in jeder Lage Verlass.
  addEventListener('scroll', reach, { passive: true });
  new IntersectionObserver((entries) => { if (entries.at(-1).isIntersecting) reach(); }, { rootMargin: '0px 0px 900px 0px' }).observe(foot);

  const crumb = (o) => el('button', { type: 'button', class: ['chip', o.on ? 'on' : '', o.claimed ? 'claimed' : ''].filter(Boolean).join(' '),
    'aria-label': `Search for ${o.label}`, onclick: () => { setQuery(addTerm(ask.q, o.label)); scrollTo(0, 0); } }, o.label);
  const crumbs = (list) => list.flatMap((o, i) => [i ? el('span', { class: 'sep', 'aria-hidden': 'true' }, '›') : null, crumb(o)]);
  const axis = (label, ...content) => el('div', { class: 'axis' }, el('span', {}, label), el('div', { class: 'chips crumbs' }, ...content));
  const top = (word, info, at) => el('div', { class: 'call-top' }, el('span', { class: 'dot', 'aria-hidden': 'true' }), el('span', { class: 'outcome' }, word),
    el('small', {}, info), el('time', { datetime: at.toISOString() }, clock(at)));

  // Ein Aufruf mit denselben Achsen wie das Bedienfeld. Gefüllt ist, worauf die Entscheidung galt.
  function callCard(c) {
    const [word, tone] = outcomeWord(c.outcome);
    return el('article', { class: `call tone ${tone}` },
      top(word, [c.by, c.duration_ms ? seconds(c.duration_ms) : ''].filter(Boolean).join(' · '), new Date(c.at)),
      c.who.length ? axis('Who', ...crumbs(c.who)) : null, c.what.length ? axis('What', ...crumbs(c.what)) : null,
      c.chosen?.time ? axis('Time', el('span', { class: 'chip on' }, c.chosen.time)) : null,
      c.chosen ? el('p', { class: 'chosen' }, c.chosen.text) : null,
      c.rule ? el('p', { class: 'by-rule' }, c.rule) : null,
      c.reason ? el('p', { class: c.kind === 'event' ? 'why note' : 'why' }, c.reason) : null,
      c.args ? params(c.args) : null,
      c.covered ? coveredList(c.covered) : null);
  }

  // Die Parameter, wie an der Anfrage: jedes Feld einzeln, Geschwärztes so, wie Airlock es protokolliert hat.
  function params(a) {
    return el('details', { class: 'params' }, el('summary', {}, `Parameters (${a.fields.length})`),
      el('dl', {}, ...a.fields.map((f) => el('div', {},
        el('dt', {}, el('span', {}, f.key), el('span', {}, f.type + (f.cut ? ', truncated' : ''))),
        f.value === '' ? el('dd', { class: 'none' }, 'empty text') : el('dd', {}, f.value + (f.cut ? ' …' : ''))))),
      a.truncated ? el('p', { class: 'hint' }, a.hint) : null);
  }

  // Unterschritte eingerückt darunter: was der Aufruf ausgelöst hat (Aufrufkette) und was ein Login gedeckt hat (das
  // Passwort lesen), über mehrere Stufen.
  function coveredList(list) {
    return el('ul', { class: 'covered', 'aria-label': 'Steps of this call' }, ...list.map((c) => {
      const [word, tone] = outcomeWord(c.outcome);
      const note = !c.receipt ? word : c.kind === 'auto-approved' ? 'covered by this login' : `${word} · during this login`;
      return el('li', { class: `tone ${tone}` }, el('span', { class: 'dot', 'aria-hidden': 'true' }),
        el('span', {}, c.what.map((w) => w.label).join(' › '), el('small', {}, note), c.covered ? coveredList(c.covered) : null),
        el('time', { datetime: c.at }, clock(new Date(c.at))));
    }));
  }

  // Viele gleichartige Aufrufe: eine Zeile, aufklappbar zu einer knappen Liste.
  function burstCard(c) {
    const [word, tone] = outcomeWord(c.outcome), t = burstText(c.burst, word), calls = open.get(c.id), isOpen = open.has(c.id);
    const row = (x) => el('li', {}, el('time', { datetime: x.at }, new Date(x.at).toLocaleTimeString('en-GB')),
      el('span', {}, x.what.map((w) => w.label).join(' › '), x.reason ? el('small', {}, x.reason) : null));
    return el('article', { class: `call burst tone ${tone}` }, top(t.what, t.span, new Date(c.at)),
      axis('Who', ...crumbs(c.who)),
      c.what.length ? axis('What', ...crumbs(c.what)) : axis('What', ...c.burst.areas.map((label) => crumb({ label })), c.burst.more_areas ? el('span', { class: 'sep plus' }, `+${c.burst.more_areas}`) : null),
      c.rule ? el('p', { class: 'by-rule' }, c.rule) : null,
      el('button', { type: 'button', class: 'plain unfold', 'aria-expanded': String(isOpen), onclick: () => {
        if (isOpen) open.delete(c.id); else { open.set(c.id, null); loadBurst(c.id); }
        draw();
      } }, isOpen ? 'Hide calls' : 'Show calls'),
      !isOpen ? null : !calls ? el('p', { class: 'none' }, 'Loading …') : el('ol', { class: 'burst-calls scroll', tabindex: '0', 'aria-label': 'Calls' }, ...calls.items.map(row),
        calls.more ? el('li', {}, `… and ${calls.more} more`) : null));
  }

  const burstOf = (id) => book.items.find((i) => i.burst && i.id === id)?.burst;

  async function loadBurst(id) {
    const burst = burstOf(id), own = asking.signal;
    if (!burst) { open.delete(id); return; }
    try {
      const got = await fetchPage(burst.from, id);
      if (!open.has(id) || own.aborted) return;
      if (got.items.length) open.set(id, { ...got, count: burst.count }); else open.delete(id);
      draw();
    } catch (err) {
      if (own.aborted) return;
      if (!open.get(id)) open.delete(id);
      draw();
      onError(err, true);
    }
  }

  function empty() {
    if (searching()) {
      return el('div', { class: 'empty' }, el('p', { class: 'empty-title' }, 'Nothing found'),
        el('p', {}, 'Nothing in the log fits your search and filters.'), button('Clear search and filters', 'plain', clear));
    }
    return el('div', { class: 'empty' }, el('p', { class: 'empty-title' }, 'No calls yet'), el('p', {}, 'Every call through Airlock shows up here.'));
  }

  const when = (s) => new Date(s).toLocaleString('en-GB', { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' });

  function drawFoot() {
    const note = (...content) => el('p', { class: 'source' }, ...content);
    foot.replaceChildren(...[
      !book.loaded || (!book.items.length && !book.next) ? null
        : more === 'failed' ? el('div', { class: 'log-failed' }, note('Couldn’t load older calls.'), button('Retry', 'plain', loadMore))
        : more === 'loading' ? el('div', { class: 'log-loading', role: 'status', 'aria-label': 'Loading older calls' }, spinner(), !book.items.length || fruitless ? note(coverage(book.next, book.since, searching(), when)) : null)
        : fruitless >= PATIENCE ? el('div', { class: 'log-failed' }, note(coverage(book.next, book.since, searching(), when)), button('Search further back', 'plain', () => { fruitless = 0; loadMore(); }))
        : book.next ? null : note(coverage('', null, searching(), when))].filter(Boolean));
  }

  // anchor merkt sich die oberste sichtbare Karte und schiebt die Seite nach dem Zeichnen so, dass sie stehen
  // bleibt. Safari auf iOS macht das nicht von selbst.
  function anchor() {
    if (scrollY <= 0) return () => {};
    const edge = document.querySelector('header').getBoundingClientRect().bottom;
    const [key, card] = [...cards].filter(([, c]) => c.node.isConnected).map(([k, c]) => [k, c.node.getBoundingClientRect()])
      .filter(([, r]) => r.bottom > edge).sort(([, a], [, b]) => a.top - b.top)[0] || [];
    return () => {
      const now = key && cards.get(key)?.node;
      if (now?.isConnected) { const d = now.getBoundingClientRect().top - card.top; if (Math.abs(d) >= 1) scrollBy(0, d); }
    };
  }

  function draw() {
    if (!isOpen() || !book.loaded) return;
    const settle = anchor(), used = new Set(), groups = [];
    for (const c of book.items) {
      const key = (c.burst ? 'b:' : '') + c.id, as = JSON.stringify([c, open.has(c.id), open.get(c.id)]);
      used.add(key);
      if (cards.get(key)?.as !== as) cards.set(key, { as, node: c.burst ? burstCard(c) : callCard(c) });
      const label = dayLabel(new Date(c.at));
      if (groups.at(-1)?.label !== label) groups.push({ label, nodes: [] });
      groups.at(-1).nodes.push(cards.get(key).node);
    }
    for (const key of [...cards.keys()]) if (!used.has(key)) cards.delete(key);
    for (const key of [...days.keys()]) if (!groups.some((g) => g.label === key)) days.delete(key);
    const parts = groups.flatMap(({ label, nodes }) => {
      if (!days.has(label)) days.set(label, [el('h2', { class: 'day' }, label), el('div', { class: 'calls' })]);
      arrange(days.get(label)[1], nodes);
      return days.get(label);
    });
    arrange(list, parts.length || book.next ? parts : [empty()]);
    drawFoot();
    settle();
  }

  seg.draw();
  pills.draw();
  return {
    open() {
      if (book.loaded) draw(); else list.replaceChildren(el('p', { class: 'none' }, 'Loading …'));
      return refresh();
    },
    refresh: () => refresh(),
    // Von außen (Reiter „Rules“): nur diese Suche, ohne alte Filter.
    search(q) { ask.kind = ''; ask.you = false; setQuery(q); },
    // Alle 5 s. Eine Suche liest jedes Mal mehr Log; dann reicht alle 15 s.
    tick() {
      ticks = (ticks + 1) % 3;
      if (ticks === 0 || !searching()) refresh(true);
    },
  };
}
