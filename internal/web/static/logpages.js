// The pages of the log in memory: what belongs where, without DOM. A cursor “id-ms” is the border between two pages:
// below it are calls with a smaller pos and events with an earlier time (activity_page.go).

const TOP = { id: Infinity, at: Infinity }, END = { id: -Infinity, at: -Infinity };

const parse = (s) => { const [id, at] = s.split('-').map(Number); return { id, at }; };
const ms = (item) => Date.parse(item.at);
const below = (item, c) => (item.pos ? item.pos < c.id : ms(item) < c.at);

export const emptyBook = { items: [], next: '', loaded: false };

// put inserts a page that starts at from (empty: at the top). It replaces everything in its range; what is already
// loaded above and below stays.
export function put(book, page, from = '') {
  const hi = from ? parse(from) : TOP, lo = page.next ? parse(page.next) : END, old = book.next ? parse(book.next) : END;
  const deeper = !book.loaded || lo.id < old.id || (lo.id === old.id && lo.at < old.at);
  return {
    items: [...book.items.filter((i) => !below(i, hi)), ...page.items, ...book.items.filter((i) => below(i, lo))],
    next: deeper ? page.next || '' : book.next, since: deeper ? page.since : book.since, loaded: true,
  };
}

// gap: something is missing between the freshly loaded top page and what is already there.
export const gap = (book, page) => Boolean(book.items.length && page.next && book.items.every((i) => below(i, parse(page.next))));

// cursorAt: makes a page start exactly at this entry.
export const cursorAt = (item) => `${item.pos + 1}-${ms(item) + 1}`;

// unfinished: running calls below the top page. Their result would never arrive otherwise.
export const unfinished = (book, page) => (page.next ? book.items.filter((i) => i.kind === 'open' && i.pos && below(i, parse(page.next))) : []);
