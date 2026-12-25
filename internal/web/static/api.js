import { authMessage } from './logic.js';

// Above the server's own limits (30 s for an emergency stop), so that its answer wins over our guess.
export const READ_LIMIT = 30000;
export const ACT_LIMIT = 45000;

export class Failure extends Error {
  constructor(message, code) { super(message); this.code = code; }
}

const unknown = () => new Failure('No clear answer from Warden. It’s unclear whether this took effect. Check the current state before you try again.', 'unknown');

// api asks Warden and throws a Failure with a sentence for the page. Its code is 'auth', 'aborted' (by signal),
// 'offline', 'unreadable', 'http', one of the server's, or 'unknown': the request may have taken effect, so the
// caller has to load the state again. Fetching a challenge (…/begin) changes nothing and is never 'unknown'.
export async function api(method, path, body, { signal, limit, keepalive } = {}) {
  const acts = method !== 'GET' && !(method === 'POST' && path.endsWith('/begin'));
  const abort = new AbortController(), stop = () => abort.abort();
  if (signal?.aborted) stop(); else signal?.addEventListener('abort', stop, { once: true });
  // The limit covers the body too: a connection can also hang after the headers.
  const timer = setTimeout(stop, limit ?? (acts ? ACT_LIMIT : READ_LIMIT));
  let res, data = null;
  try {
    res = await fetch(path, {
      method, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin', cache: 'no-store', keepalive,
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' }, signal: abort.signal,
    });
    if (res.status !== 204) data = await res.json().catch((err) => { if (abort.signal.aborted) throw err; return null; });
  } catch {
    if (signal?.aborted) throw new Failure('Cancelled.', 'aborted');
    throw acts ? unknown() : new Failure('Warden is unreachable. Check your connection to Warden.', 'offline');
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', stop);
  }
  if (res.status === 204) return null;
  if (res.status === 401) throw new Failure('You are no longer signed in.', 'auth');
  if (data === null && acts && (res.ok || res.status >= 500)) throw unknown();
  if (res.ok) {
    if (data === null) throw new Failure('Warden sent an answer this page can’t read. Reload the page.', 'unreadable');
    return data;
  }
  // Only answers with a code carry finished sentences.
  throw data?.code ? new Failure(data.error, data.code) : new Failure(authMessage(path, res.status), 'http');
}
