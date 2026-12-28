// The catalog (“Tools”) in the “Rules” tab, only for looking: all tools as a tree, with search. Rules are under “Active”
// (rules.js). The tree comes from Airlock (catalog.go); which levels exist and what they are called is up to the config.

import { WRENCH } from './icons.js';

export const flatten = (nodes, path = []) => nodes.flatMap((n) => [{ ...n, path: [...path, n.label] }, ...flatten(n.children || [], [...path, n.label])]);

// searchNodes: every word has to occur in the path, the original name, the name the agent sees, or the description.
export function searchNodes(flat, q) {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return [];
  return flat.filter((n) => {
    const text = [...n.path, n.original, n.name, n.description].join(' ').toLowerCase();
    return words.every((w) => text.includes(w));
  });
}

// A plug for a service, a wrench for a tool. Groups are only our own order and have no icon. We do not use the icons of
// the MCP servers: a foreign server could pose as something familiar with them.
const ICONS = {
  service: 'M9 3v5M15 3v5M6.5 8h11v3.5a5.5 5.5 0 0 1-11 0zM12 17v4',
  tool: WRENCH,
};
// In the tree a service is just “firetv”, a level “firetv:elevated”, and a tool has its raw name with a “/”.
export const iconOf = (n) => (n.children?.length ? (/^[^/:]+$/.test(n.key) ? 'service' : '') : 'tool');

function icon(name) {
  const NS = 'http://www.w3.org/2000/svg', svg = document.createElementNS(NS, 'svg'), path = document.createElementNS(NS, 'path');
  for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', class: `kind ${name}`, role: 'img', 'aria-label': name })) svg.setAttribute(k, v);
  path.setAttribute('d', ICONS[name]);
  svg.append(path);
  return svg;
}

const SHOWN = 60;

export function createCatalog({ root, el, button, api, searchField, isOpen, isBusy, onWorked, onError }) {
  let data = null, flat = [], key = '', q = '', typing = 0, loading = false, shown = SHOWN;
  const open = new Set();

  const find = () => { clearTimeout(typing); q = search.value.trim(); shown = SHOWN; draw(); };
  const { node: field, input: search } = searchField({ placeholder: 'Search tools …', label: 'Search tools',
    onInput: () => { clearTimeout(typing); typing = setTimeout(find, 150); }, onClear: find });
  const tree = el('div', {});
  root.replaceChildren(field, tree);

  async function refresh() {
    if (loading) return;
    loading = true;
    try {
      data = await api('GET', '/api/catalog');
      flat = flatten(data.nodes);
      onWorked();
      draw();
    } catch (err) {
      onError(err, Boolean(data));
      if (!data && err.code !== 'auth') tree.replaceChildren(el('div', { class: 'notice warn' }, el('p', {}, err.message)));
    } finally { loading = false; }
  }

  // Folding replaces only this one node, and children are created when it opens. So it stays fast with hundreds of tools,
  // and nothing jumps.
  function row(n, found) {
    const isOpen = open.has(n.key), kids = n.children || [];
    const node = el('li', { class: isOpen ? 'node open' : 'node' });
    const head = el('button', { type: 'button', class: 'node-head', 'aria-expanded': String(isOpen), onclick: () => {
      if (isOpen) open.delete(n.key); else open.add(n.key);
      const next = row(n, found);
      node.replaceWith(next);
      next.firstChild.focus({ preventScroll: true });
    } }, el('span', { class: 'turn', 'aria-hidden': 'true' }, '›'), iconOf(n) ? icon(iconOf(n)) : null, el('span', { class: 'node-name' }, found ? n.path.join(' › ') : n.label),
    n.missing ? el('small', {}, 'not available') : null, n.unsorted ? el('small', { class: 'blocked' }, 'blocked') : null, n.count ? el('small', {}, String(n.count)) : null);
    node.append(head);
    if (!isOpen) return node;
    node.append(el('div', { class: 'node-body' },
      n.unsorted ? el('p', { class: 'about' }, 'Not sorted into a level yet. Airlock blocks these tools until they are, whatever a rule says.') : null,
      n.name ? el('p', { class: 'about' }, 'The agent sees it as ', el('code', {}, n.name), ...(n.original ? ['; the server calls it ', el('code', {}, n.original), '.'] : ['.'])) : null,
      n.description ? el('p', { class: 'about' }, n.description) : null,
      n.missing ? el('p', { class: 'about' }, 'The server doesn’t offer this tool right now.') : null,
      kids.length ? el('ul', { class: 'nodes' }, ...kids.map((k) => row(k, false))) : null));
    return node;
  }

  function unsorted() {
    if (!data.unsorted.length) return null;
    return el('details', { class: 'notice warn unsorted' }, el('summary', {}, `In no service: ${data.unsorted.length}`),
      el('p', {}, 'These tools belong to no service in airlock.yaml (tool_groups). A client can call one only if its own entry there names it.'),
      el('ul', {}, ...data.unsorted.map((t) => el('li', {}, el('b', {}, t.name), t.callable ? el('small', {}, 'a client can call it') : null, t.description ? el('span', {}, t.description) : null))));
  }

  function draw() {
    if (!isOpen() || !data || isBusy()) return;
    const next = JSON.stringify([data, q, shown]);
    if (next === key) return;
    key = next;
    const parts = [];
    if (q) {
      const hits = searchNodes(flat, q);
      parts.push(hits.length ? el('ul', { class: 'nodes tree calls' }, ...hits.slice(0, shown).map((n) => row(n, true)))
        : el('div', { class: 'empty' }, el('p', { class: 'empty-title' }, 'No matching tools'), el('p', {}, 'Search looks at names and descriptions.')));
      if (hits.length > shown) parts.push(button(`Show more (${hits.length - shown} left)`, 'more-calls', () => { shown += SHOWN; draw(); }));
    } else {
      parts.push(unsorted(), el('ul', { class: 'nodes tree calls' }, ...data.nodes.map((n) => row(n, false))));
    }
    parts.push(el('p', { class: 'source' }, `${data.connections.map((c) => `Connection to ${c.name}: ${c.status}.`).join(' ')} Single servers behind it aren’t visible from here.`));
    tree.replaceChildren(...parts.filter(Boolean));
  }

  return {
    open() {
      key = '';
      if (data) draw(); else tree.replaceChildren(el('p', { class: 'none' }, 'Loading …'));
      return refresh();
    },
    refresh,
  };
}
