import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import { ACT_LIMIT, api, READ_LIMIT } from '../static/api.js';

const LIMIT = { timeout: 5000 }; // a flow that never ends fails instead of hanging
const answers = (status, body) => { globalThis.fetch = async () => new Response(body, { status }); };
// hangs until aborted, like a connection that never answers.
const hang = (_, { signal }) => new Promise((_, no) => {
  if (signal.aborted) no(signal.reason);
  signal.addEventListener('abort', () => no(signal.reason));
});
const code = (promise) => promise.then(() => 'worked', (err) => err.code);

test('every request has a time limit', LIMIT, async () => {
  mock.timers.enable({ apis: ['setTimeout'] });
  try {
    globalThis.fetch = hang;
    for (const [method, path, limit, want] of [['GET', '/api/rules', READ_LIMIT, 'offline'], ['POST', '/api/resume/begin', READ_LIMIT, 'offline'], ['POST', '/api/halt', ACT_LIMIT, 'unknown'], ['DELETE', '/api/rules/begin', ACT_LIMIT, 'unknown']]) {
      let got = '';
      const done = code(api(method, path)).then((c) => { got = c; });
      mock.timers.tick(limit - 1);
      await new Promise(setImmediate);
      assert.equal(got, '', path);
      mock.timers.tick(1);
      await done;
      assert.equal(got, want, path);
    }
  } finally { mock.timers.reset(); }
});

test('the time limit covers the body, too', LIMIT, async () => {
  globalThis.fetch = async (_, { signal }) => new Response(new ReadableStream({ start(c) { signal.addEventListener('abort', () => c.error(signal.reason)); } }));
  assert.equal(await code(api('GET', '/api/rules', undefined, { limit: 5 })), 'offline');
  assert.equal(await code(api('POST', '/api/halt', undefined, { limit: 5 })), 'unknown');
});

test('an unreadable answer is never a success', LIMIT, async () => {
  for (const body of ['<html>Sign in</html>', '', '{"message":', 'null']) {
    answers(200, body);
    assert.equal(await code(api('GET', '/api/requests')), 'unreadable', body);
    assert.equal(await code(api('POST', '/api/resume/begin')), 'unreadable', body);
    assert.equal(await code(api('POST', '/api/requests/1/finish', {})), 'unknown', body);
  }
});

test('a proxy error after an action leaves the outcome open, a refusal does not', LIMIT, async () => {
  answers(502, '<html>Bad Gateway</html>');
  assert.equal(await code(api('POST', '/api/halt')), 'unknown');
  assert.equal(await code(api('GET', '/api/rules')), 'http');
  answers(403, 'no');
  assert.equal(await code(api('POST', '/api/halt')), 'http');
  answers(502, '{"error":"Nothing was approved.","code":"refused"}');
  await assert.rejects(api('POST', '/api/requests/1/finish'), { message: 'Nothing was approved.', code: 'refused' });
  answers(401, 'x');
  assert.equal(await code(api('POST', '/api/halt')), 'auth');
});

test('good answers come through, also without content', LIMIT, async () => {
  answers(200, '{"message":"Denied."}');
  assert.deepEqual(await api('POST', '/api/requests/1/deny'), { message: 'Denied.' });
  answers(204, null);
  assert.equal(await api('POST', '/api/logout'), null);
});

test('a request ended by the caller is told apart from one without an answer', LIMIT, async () => {
  globalThis.fetch = hang;
  const abort = new AbortController(), got = code(api('GET', '/api/activity', undefined, { signal: abort.signal }));
  abort.abort();
  assert.equal(await got, 'aborted');
  assert.equal(await code(api('GET', '/api/activity', undefined, { signal: abort.signal })), 'aborted');
});
