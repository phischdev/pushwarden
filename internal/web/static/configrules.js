// Rules from airlock.yaml (config_rules.go): the area “Pre-configured” in the “Rules” tab. Nothing here can be changed in
// the app, so there are no buttons.

// toolNames: the tools behind “2 of 3 tools”, to unfold. open remembers what is unfolded while the page is redrawn.
export function toolNames(el, r, open) {
  if (!r.tools) return null;
  const key = JSON.stringify([r.text, r.tools]);
  const node = el('details', { class: 'tool-names', open: open.has(key) ? '' : undefined }, el('summary', { 'aria-label': `Which tools: ${r.text}` }, 'Which tools'),
    el('ul', {}, ...r.tools.map((name) => el('li', {}, name))));
  node.addEventListener('toggle', () => { if (node.open) open.add(key); else open.delete(key); });
  return node;
}

// config: the rules, null while loading, false if they could not be read. The page must not claim more than it knows.
export function configArea(el, config, card) {
  if (config === null) return [el('p', { class: 'about' }, 'Loading …')];
  if (!config) return [el('p', { class: 'about' }, 'Couldn’t check the server’s config. There may be more rules than these.')];
  if (!config.length) return [el('p', { class: 'about' }, 'No allow or block rules for the tools the servers offer right now.')];
  return [el('p', { class: 'about' }, 'These rules can only be changed in airlock.yaml. While a server is offline, rules for its tools can be missing. Airlock’s own tools for asking you are left out.'), el('div', { class: 'calls' }, ...config.map(card))];
}
