import { Failure } from './api.js';
import { $ } from './dom.js';
import { isBrief, WAIT_HINT } from './logic.js';

let timer, loadFailed = false, signedOut = () => {};

export const onSignedOut = (fn) => { signedOut = fn; };

export function say(text, error = false) {
  clearTimeout(timer);
  loadFailed = false;
  const m = $('message'), b = $('brief');
  b.textContent = text && isBrief(text, error) ? text : '';
  b.classList.toggle('hint', text === WAIT_HINT);
  // With large type it may not fit after all. Then it goes to the bottom instead of being cut off.
  if (b.scrollWidth > b.clientWidth || b.scrollHeight > b.clientHeight) b.textContent = '';
  $('title').classList.toggle('away', b.textContent !== '');
  m.hidden = !text || b.textContent !== '';
  m.textContent = m.hidden ? '' : text;
  m.classList.toggle('error', error);
  if (text && !error) timer = setTimeout(() => say(''), 3000);
}

export function showError(err) {
  if (err.code === 'auth') return signedOut('You are no longer signed in. Sign in again.');
  say(err instanceof Failure ? err.message : 'Something went wrong on the page. Reload it.', true);
  if (!(err instanceof Failure)) console.error(err);
}

// showLoadError: if something is on the page already, it stays, and the message says that it may be old. It never
// replaces another error, because the outcome of an action matters more.
export function showLoadError(err, stale) {
  if (err.code === 'auth') return showError(err);
  if (!stale || (!loadFailed && !$('message').hidden && $('message').classList.contains('error'))) return;
  showError(err);
  loadFailed = true;
}

// loadWorked removes the message about a failed load, and only that one.
export function loadWorked() { if (loadFailed) say(''); }

export function ask(title, text, yes) {
  const d = $('ask');
  if (d.open) return Promise.resolve(false);
  $('ask-title').textContent = title;
  $('ask-text').textContent = text;
  $('ask-yes').textContent = yes;
  $('ask-yes').dataset.guard = `ask ${title} ${text}`;
  return new Promise((resolve) => {
    let answer = false;
    $('ask-yes').onclick = () => { answer = true; d.close(); };
    $('ask-no').onclick = () => d.close();
    d.onclose = () => resolve(answer);
    d.showModal();
  });
}
