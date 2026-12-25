// Everything that asks for a passkey. The same three steps each time: fetch a challenge (…/begin), have the passkey
// sign it, send the answer (…/finish). “Cancel” counts until the answer is sent, and from then on it is switched off.
import { Failure } from './api.js';
import { createOptions, credentialJSON, getOptions, passkeyMessage } from './logic.js';

// pending: { show(what), sent(what), hide() }, the notice on the page while a prompt is open.
export function createCeremony({ app, api, credentials, pending, lock, say, showError, promptClosed }) {
  let closing;

  async function prompt(fn) {
    clearTimeout(closing);
    app.prompting = true;
    try {
      return credentialJSON(await fn());
    } catch (err) {
      throw new Failure(passkeyMessage(err?.name), 'passkey');
    } finally {
      // The focus returns only shortly after the system's window has closed.
      closing = setTimeout(() => { app.prompting = false; promptClosed(); }, 1500);
    }
  }

  const getPasskey = (options, signal) => prompt(() => credentials().get({ publicKey: getOptions(options), signal }));
  const createPasskey = (options, signal) => prompt(() => credentials().create({ publicKey: createOptions(options), signal }));

  // once keeps two prompts from running at the same time.
  // what stays on the page meanwhile, because the system's window only names the site.
  async function once(id, what, fn) {
    if (app.busy) return;
    const abort = new AbortController(), own = app.busy = { id, what, abort, sent: false, cancelled: false };
    say('');
    if (what) pending.show(what);
    lock();
    try {
      await fn(abort.signal);
    } catch (err) {
      showError(!abort.signal.aborted ? err : own.cancelled ? new Failure(passkeyMessage('AbortError'), 'passkey')
        : new Failure('Already done. The request expired or was decided on another device.', 'done'));
    } finally {
      app.busy = null;
      pending.hide();
      lock();
    }
  }

  // sent: from here on the server may act, so nobody may claim any more that nothing happened.
  function sent() {
    app.busy.sent = true;
    if (app.busy.what) pending.sent(app.busy.what);
  }

  async function withPasskey(path, signal, body, passkey = getPasskey) {
    const options = await api('POST', `${path}/begin`, body, { signal });
    const answer = await passkey(options, signal);
    if (signal.aborted) throw new Failure('', 'aborted');
    sent();
    return api('POST', `${path}/finish`, answer);
  }

  // stop ends a running prompt. byUser: with “Cancel”, not because the request is gone.
  function stop(byUser) {
    if (!app.busy || app.busy.sent || app.busy.abort.signal.aborted) return;
    app.busy.cancelled = byUser;
    app.busy.abort.abort();
  }

  return { once, sent, stop, withPasskey, createPasskey };
}
