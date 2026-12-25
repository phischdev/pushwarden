// The “Settings” tab: passkeys and signed-in devices.
import { api } from './api.js';
import { $, button, el } from './dom.js';
import { ask, say, showError } from './messages.js';
import { lockButtons } from './nav.js';
import { addPasskey } from './passkey.js';

const when = (s) => new Date(s).toLocaleString('en-GB', { dateStyle: 'short', timeStyle: 'short' });

const entry = (name, info, label, action) => el('div', { class: 'entry' }, el('div', {}, el('span', { class: 'name' }, name), el('small', {}, info)),
  action ? el('button', { type: 'button', class: 'plain danger', 'aria-label': `${name}: ${label}`, onclick: action }, label) : null);

export function createSettings({ once, withPasskey, registerForm, logout }) {
  const remove = (title, text, yes, url) => async () => {
    if (!await ask(title, text, yes)) return;
    try {
      await api('DELETE', url);
      await render();
    } catch (err) {
      if (err.code === 'unknown') await render();
      showError(err);
    }
  };

  const removePasskey = (k) => async () => {
    if (!await ask('Remove passkey?', `“${k.name}” can no longer approve anything. Sessions opened with it end, except this one.`, 'Remove')) return;
    await once(null, { title: 'You confirm this', facts: [['Action', 'Remove a passkey'], ['Passkey', k.name]] }, async (signal) => {
      try {
        await withPasskey(`/api/passkeys/${encodeURIComponent(k.id)}/remove`, signal);
      } catch (err) {
        if (err.code === 'unknown' || err.code === 'gone') await render();
        throw err;
      }
      await render();
      say('Passkey removed.');
    });
  };

  const created = async () => { await render(); say('Passkey created.'); };
  const unclear = async () => `No clear answer from Warden. ${await render() ? 'The passkey was created only if it is listed here.' : 'Reload the page and check whether the passkey is listed.'}`;
  const ownForm = (code) => registerForm({ done: created, unclear, code });

  // render resolves to whether the page now shows the current state.
  async function render() {
    try {
      const [keys, sessions] = await Promise.all([api('GET', '/api/passkeys'), api('GET', '/api/sessions')]);
      $('manage').replaceChildren(
        el('div', { class: 'card' }, el('h2', {}, 'Passkeys'),
          keys.needs_reserve ? el('p', { class: 'notice warn' }, 'Add a second passkey as a backup, ideally on a separate security key. An iCloud passkey on iPhone and Mac counts only once.') : null,
          ...keys.passkeys.map((k) => entry(k.name, `created ${when(k.created)}${k.used ? `, used ${when(k.used)}` : ''}`, 'Remove', keys.passkeys.length < 2 ? null
            : removePasskey(k))),
          el('details', {}, el('summary', {}, 'Add another passkey'), addPasskey({ el, button, api, once, withPasskey, say, ownForm, when, done: created }))),
        el('div', { class: 'card' }, el('h2', {}, 'Devices'),
          ...sessions.map((s) => entry(s.current ? `${s.name} (this device)` : s.name, `last used ${when(s.used)}, until ${when(s.expires)}, ${s.push ? 'with notifications' : 'without notifications'}`, 'Sign out',
            s.current ? null : remove('Sign out device?', `“${s.name}” gets no more notifications and has to sign in again.`, 'Sign out', `/api/sessions/${encodeURIComponent(s.id)}`)))),
        el('footer', {}, button('Sign out', 'plain danger', logout)));
      lockButtons();
      return true;
    } catch (err) { showError(err); return false; }
  }

  // offerCode: this device was opened through a link with a code.
  function offerCode(code) {
    $('manage').prepend(el('div', { class: 'card' }, el('h2', {}, 'Create a passkey on this device'), ownForm(code)));
  }

  return { render, offerCode };
}
