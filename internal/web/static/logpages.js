// Die Seiten des Logs im Speicher: was wohin gehört, ohne DOM. Ein Cursor „id-ms“ ist die Grenze zwischen zwei
// Seiten: Darunter liegen Aufrufe mit kleinerer pos und Ereignisse mit früherer Zeit (activity_page.go).

const TOP = { id: Infinity, at: Infinity }, END = { id: -Infinity, at: -Infinity };

const parse = (s) => { const [id, at] = s.split('-').map(Number); return { id, at }; };
const ms = (item) => Date.parse(item.at);
const below = (item, c) => (item.pos ? item.pos < c.id : ms(item) < c.at);

export const emptyBook = { items: [], next: '', loaded: false };

// put setzt eine Seite ein, die bei from beginnt (leer: ganz oben). Sie ersetzt alles in ihrem Bereich; was
// darüber und darunter schon geladen ist, bleibt.
export function put(book, page, from = '') {
  const hi = from ? parse(from) : TOP, lo = page.next ? parse(page.next) : END, old = book.next ? parse(book.next) : END;
  const deeper = !book.loaded || lo.id < old.id || (lo.id === old.id && lo.at < old.at);
  return {
    items: [...book.items.filter((i) => !below(i, hi)), ...page.items, ...book.items.filter((i) => below(i, lo))],
    next: deeper ? page.next || '' : book.next, since: deeper ? page.since : book.since, loaded: true,
  };
}

// gap: Zwischen der frisch geladenen obersten Seite und dem, was schon da ist, fehlt ein Stück.
export const gap = (book, page) => Boolean(book.items.length && page.next && book.items.every((i) => below(i, parse(page.next))));

// cursorAt: Damit beginnt eine Seite genau bei diesem Eintrag.
export const cursorAt = (item) => `${item.pos + 1}-${ms(item) + 1}`;

// unfinished: noch laufende Aufrufe unterhalb der obersten Seite. Ihr Ergebnis kommt sonst nie an.
export const unfinished = (book, page) => (page.next ? book.items.filter((i) => i.kind === 'open' && i.pos && below(i, parse(page.next))) : []);
