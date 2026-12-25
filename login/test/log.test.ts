import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { searchForLog } from '../src/shared/env.ts';

test('searchForLog keeps only the host of an address', () => {
  for (const [query, want] of [
    ['https://shop.example/reset?token=SECRET', 'shop.example'],
    ['https://shop.example:8443/#access_token=SECRET', 'shop.example:8443'],
    ['HTTPS://me:SECRET@shop.example/', 'shop.example'],
    ['shop.example/login?code=SECRET', 'shop.example'],
    ['shop.example?code=SECRET', 'shop.example'],
    ['shop.example#SECRET', 'shop.example'],
    ['//shop.example/SECRET', 'shop.example'],
    ['  https:\\\\shop.example\\SECRET', 'shop.example'],
    ['data:text/html,SECRET', 'text'],
    ['shop.example:8080', 'shop.example'],
    ['my shop', 'my shop'],
    ['GitHub', 'GitHub'],
  ] as const) {
    assert.equal(searchForLog(query), want, query);
    assert.ok(!searchForLog(query).includes('SECRET'), query);
  }
});

test('no service logs a search term as it came in', () => {
  for (const file of ['browser-login', 'secret-store']) {
    const source = readFileSync(new URL(`../src/${file}/main.ts`, import.meta.url), 'utf8');
    for (const [call] of source.matchAll(/log\('(find|resolve|search)',.*\)/g)) assert.doesNotMatch(call, /[{ ](query|name)[,: ](?! ?searchForLog)/, call);
  }
});
