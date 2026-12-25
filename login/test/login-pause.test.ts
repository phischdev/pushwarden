import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, test } from 'node:test';
import { LoginService } from '../src/browser-login/login.ts';
import { LoginStop, type Status } from '../src/browser-login/status.ts';
import type { StoreClient } from '../src/browser-login/store-client.ts';
import type { Secret } from '../src/shared/secret.ts';

// The agent's browser only has to answer; no page is opened.
const browser = createServer((_, res) => res.end(JSON.stringify({ webSocketDebuggerUrl: 'ws://x/devtools/browser/abc' })));
before(() => new Promise<void>((done) => browser.listen(0, '127.0.0.1', done)));
after(() => void browser.close());

const ref = { entry_id: 'id-1', name: 'shop', origin: 'https://shop.example' };
const store = {
  resolve: async () => ref,
  get: async () => ({ entry: 'shop', url: 'https://shop.example/login' }) as unknown as Secret,
  changed: async () => false,
} as unknown as StoreClient;

/** A service whose visit to the site ends with `outcome`. `sends`: credentials went out before that. */
function service(outcome: Status, sends = true) {
  const address = `http://127.0.0.1:${(browser.address() as AddressInfo).port}`;
  const s = new LoginService({ store, ownBrowser: address, agentBrowsers: { agent: address } });
  let visits = 0;
  Object.assign(s, {
    run: async (_secret: Secret, _browser: string, _signal: AbortSignal, sent: () => void): Promise<boolean> => {
      visits++;
      if (sends) sent();
      if (outcome === 'logged_in') return true;
      if (outcome === 'logged_in_unconfirmed') return false;
      throw new LoginStop(outcome);
    },
  });
  const login = () => s.login('shop', 'https://shop.example', 'agent', 'receipt', new AbortController().signal);
  return { login, visits: () => visits };
}

for (const outcome of ['wrong_credentials', 'otp_rejected', 'passkey_rejected'] as const) {
  test(`three times ${outcome} pauses the entry, the fourth login never reaches the site`, async () => {
    const s = service(outcome);
    for (let i = 0; i < 3; i++) assert.equal(await s.login(), outcome);
    assert.equal(await s.login(), 'paused_after_failures');
    assert.equal(s.visits(), 3);
  });
}

for (const [outcome, sends] of [['logged_in', true], ['logged_in_unconfirmed', true], ['failed', true], ['no_login_form', false]] as const) {
  test(`${outcome} never pauses`, async () => {
    const s = service(outcome, sends);
    for (let i = 0; i < 5; i++) assert.equal(await s.login(), outcome);
  });
}

test('without a receipt nothing is opened', async () => {
  const s = service('logged_in');
  const bare = new LoginService({ store, ownBrowser: 'http://127.0.0.1:1', agentBrowsers: {} });
  assert.equal(await bare.login('shop', 'https://shop.example', 'agent', null, new AbortController().signal), 'not_approved');
  assert.equal(s.visits(), 0);
});
