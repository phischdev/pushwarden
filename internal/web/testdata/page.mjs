// Just enough of a page: elements remember their children, buttons can be found by their text.
export function el(tag, props = {}, ...kids) {
  return { tag, props, kids: kids.filter((k) => k != null), hidden: false, on: {}, setAttribute(k, v) { this.props[k] = v; }, addEventListener(name, f) { this.on[name] = f; },
    append(...k) { this.kids.push(...k); }, replaceChildren(...k) { this.kids = k; } };
}
export const button = (text, cls, onclick) => el('button', { onclick }, text);
export const all = (e, match) => [...(match(e) ? [e] : []), ...(e.kids || []).flatMap((k) => all(k, match))];
export const find = (e, text) => all(e, (x) => x.kids?.includes(text) && x.props.onclick)[0] || null;
export const text = (e) => (e.kids ? e.kids.map(text).filter(Boolean).join(' ') : e);

globalThis.document = { createElementNS: (_, tag) => el(tag) }; // for icons
