// What the user has in front of them: whether the page is in the foreground, and which requests were really visible.
import { api } from './api.js';
import { $, scrolling } from './dom.js';
import { foreground, seenNow } from './logic.js';
import { app } from './state.js';

const tab = crypto.randomUUID();
const SHORT = 10000; // for reports that are repeated anyway

export const foregroundNow = () => foreground({ visible: document.visibilityState === 'visible', focused: document.hasFocus(), prompting: app.prompting });

export function reportPresence() {
  const fg = foregroundNow();
  if (app.view === 'login' || app.view === 'start' || fg === null) return;
  // keepalive, because iOS freezes the page as soon as it is left.
  api('POST', '/api/presence', { tab, foreground: fg }, { keepalive: true, limit: SHORT }).catch(() => {});
  if (fg) checkScreen();
}

// The top edge of the tab bar. Whatever is below it is covered.
const tabsTop = () => ($('tabs').hidden ? innerHeight : $('tabs').getBoundingClientRect().top);

// checkScreen reports what can really be seen. A button at the bottom names the requests outside the screen; only
// while it is there do they count as shown, too.
export function checkScreen() {
  const onScreen = [], off = [];
  if (app.view === 'list' && !document.hidden) {
    for (const [id, c] of app.cards) {
      const box = c.node.getBoundingClientRect();
      (box.bottom > 110 && box.top < tabsTop() - 20 ? onScreen : off).push(id);
    }
  }
  const more = $('more');
  const text = off.length === 1 ? '1 more open request' : `${off.length} more open requests`;
  // Write only on change, otherwise every measurement triggers the next one.
  if (more.hidden !== (off.length === 0)) more.hidden = off.length === 0;
  if (off.length && more.textContent !== text) more.textContent = text;
  more.onclick = () => app.cards.get(off[0])?.node.scrollIntoView({ block: 'start', behavior: scrolling() });
  if (!more.hidden) onScreen.push(...off);
  for (const id of seenNow({ foreground: foregroundNow(), listOpen: app.view === 'list', onScreen, confirmed: app.confirmed })) {
    const set = app.confirmed;
    set.add(id);
    api('POST', `/api/requests/${encodeURIComponent(id)}/seen`, undefined, { limit: SHORT }).catch(() => set.delete(id));
  }
}
