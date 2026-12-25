// Signing in and out, and creating a passkey with a one-time code.
import { Failure } from './api.js';
import { el } from './dom.js';
import { app } from './state.js';

// deps: once, withPasskey, createPasskey (ceremony.js), api, ask, showError, load, device() -> name of this device,
// opened(): the page is open, live updates may start; push(): sets up notifications; showLogin(reason).
export function createSession({ once, withPasskey, createPasskey, api, ask, showError, load, device, opened, push, showLogin }) {
  // enter runs after every start and every sign-in. It does not wait for notifications: setting them up can take long,
  // and during a sign-in all buttons are locked until enter is done.
  async function enter() {
    app.view = 'start';
    await load();
    if (app.view === 'login' || app.view === 'start') return;
    opened();
    push().catch(showError);
  }

  const login = () => once(null, null, async (signal) => {
    let unclear = false;
    try {
      await withPasskey('/api/login', signal, { name: device() });
    } catch (err) {
      if (err.code !== 'unknown') throw err;
      unclear = true;
    }
    app.confirmed = new Set();
    await enter();
    if (unclear && app.view === 'login') throw new Failure('No clear answer from Warden, and this device is not signed in. Try again.', 'unknown');
  });

  // done() runs once the passkey exists. unclear() -> sentence runs if nobody knows whether it does.
  // code: already known (just issued in Settings or part of the link), then the form asks for the name only.
  function registerForm({ done, unclear, code: preset = '' }) {
    const code = el('input', { name: 'code', required: '', autocomplete: 'off', autocapitalize: 'characters', spellcheck: 'false', maxlength: '40' });
    const name = el('input', { name: 'name', autocomplete: 'off', maxlength: '60', placeholder: 'e.g. iCloud or Backup' });
    code.value = preset;
    const form = el('form', {},
      preset ? null : el('p', {}, 'Get a code on a device that is already signed in: Settings, “Add another passkey”. For the very first passkey, “warden code” on the server prints one.'),
      preset ? null : el('label', {}, 'One-time code', code), el('label', {}, 'Passkey name', name),
      el('button', { type: 'submit', class: 'primary' }, 'Create passkey'));
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      once(null, null, async (signal) => {
        try {
          await withPasskey('/api/register', signal, { code: code.value, name: name.value }, createPasskey);
        } catch (err) {
          throw err.code === 'unknown' ? new Failure(await unclear(), 'unknown') : err;
        }
        form.reset();
        await done();
      });
    });
    return form;
  }

  async function logout() {
    if (!await ask('Sign out?', 'This device will get no more notifications.', 'Sign out')) return;
    try {
      await api('POST', '/api/logout');
    } catch (err) {
      // If the sign-out did happen, load ends up at the sign-in page.
      if (err.code === 'unknown') await load();
      if (err.code !== 'auth') { if (app.view !== 'login') showError(err); return; }
    }
    showLogin();
  }

  return { enter, login, logout, registerForm };
}
