import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chooseCode } from '../src/browser-login/code.ts';
import type { Cookie } from 'playwright-core';
import { belongsTo, portable } from '../src/browser-login/handover.ts';
import { Limiter } from '../src/browser-login/limiter.ts';
import { sameDomain, sameSite } from '../src/browser-login/site.ts';
import { storageOf } from '../src/browser-login/storage.ts';

test('sameSite is strict about scheme, port and host', () => {
  assert.ok(sameSite('https://shop.test/login', 'https://www.shop.test/x'));
  for (const bad of ['http://shop.test/', 'https://shop.test:8443/', 'https://evil.test/', 'https://shop.test.evil.test/', 'https://a.shop.test/', 'about:blank', ''])
    assert.ok(!sameSite('https://shop.test/login', bad), bad);
});

test('sameDomain spans subdomains, not foreign or shared hosts', () => {
  assert.ok(sameDomain('https://login.shop.co.uk/', 'https://app.shop.co.uk/'));
  assert.ok(!sameDomain('https://shop.co.uk/', 'https://evil.co.uk/'));
  assert.ok(!sameDomain('https://a.github.io/', 'https://b.github.io/'));
  assert.ok(!sameDomain('https://shop.test/', 'http://shop.test/'));
});

test('belongsTo takes parent domains, not siblings or look-alikes', () => {
  assert.ok(belongsTo('.shop.test', ['www.shop.test']));
  assert.ok(belongsTo('shop.test', ['shop.test']));
  assert.ok(!belongsTo('evilshop.test', ['shop.test']));
  assert.ok(!belongsTo('tracker.test', ['shop.test']));
  assert.ok(!belongsTo('a.shop.test', ['shop.test']));
});

test('limiter pauses after three unverified attempts and recovers', () => {
  const l = new Limiter();
  for (const t of [0, 1, 2]) l.unverified('shop', t);
  assert.ok(l.paused('shop', 3));
  assert.ok(!l.paused('other', 3));
  assert.ok(!l.paused('shop', 15 * 60_000 + 3));
  l.verified('shop');
  assert.ok(!l.paused('shop', 3));
});

test('serial runs one login per entry at a time, also after a failure', async () => {
  const l = new Limiter();
  const order: string[] = [];
  const job = (name: string, fail = false) => async () => {
    order.push(`${name}+`);
    await new Promise((r) => setTimeout(r, 10));
    order.push(`${name}-`);
    if (fail) throw new Error('x');
  };
  await Promise.allSettled([l.serial('e', job('a', true)), l.serial('e', job('b')), l.serial('e', job('c'))]);
  assert.deepEqual(order, ['a+', 'a-', 'b+', 'b-', 'c+', 'c-']);
});

test('chooseCode skips a code about to expire and one already used', () => {
  const codes = [{ code: 'a', from: 0, until: 30_000 }, { code: 'b', from: 30_000, until: 60_000 }];
  assert.deepEqual(chooseCode(codes, 1_000), { code: 'a', from: 0, waitMs: 0 });
  assert.deepEqual(chooseCode(codes, 28_000), { code: 'b', from: 30_000, waitMs: 2_000 });
  assert.deepEqual(chooseCode(codes, 1_000, 0), { code: 'b', from: 30_000, waitMs: 29_000 });
  assert.equal(chooseCode(codes, 59_000), null);
});

test('host-only cookies stay host-only', () => {
  const c = { name: 's', value: 'v', path: '/', secure: true, httpOnly: true, expires: -1, sameSite: 'Lax' };
  assert.equal(portable({ ...c, domain: 'shop.test' } as Cookie).domain, undefined);
  assert.equal(portable({ ...c, domain: 'shop.test' } as Cookie).url, 'https://shop.test/');
  assert.equal(portable({ ...c, domain: '.shop.test' } as Cookie).domain, '.shop.test');
});

test('storageOf takes the entry and the landing page, not siblings, third parties or empty ones', () => {
  const at = (origin: string, n = 1) => ({ origin, localStorage: Array.from({ length: n }, () => ({ name: 'jwt', value: 'x' })) });
  const origins = [at('https://shop.test'), at('https://app.shop.test'), at('https://other.shop.test'), at('https://tracker.test'), at('https://shop.test:8443'), at('http://shop.test')];
  const got = (...a: string[]): string[] => storageOf({ cookies: [], origins }, a).map((o) => o.origin);
  assert.deepEqual(got('https://shop.test/login', 'https://app.shop.test/home'), ['https://shop.test', 'https://app.shop.test']);
  assert.deepEqual(got('http://shop.test/login', 'http://shop.test/'), []);
  assert.deepEqual(storageOf({ cookies: [], origins: [at('https://shop.test', 0)] }, ['https://shop.test/']), []);
});
