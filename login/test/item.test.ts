import assert from 'node:assert/strict';
import { test } from 'node:test';
import { find, AmbiguousEntry } from '../src/secret-store/backend.ts';
import { credentialId, toSecret, totpCodes, UnusableEntry, type BitwardenItem } from '../src/secret-store/item.ts';

const RFC_SEED = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // "12345678901234567890", RFC 6238 appendix B

test('TOTP matches RFC 6238 and includes the next window', () => {
  const codes = totpCodes(`otpauth://totp/x?secret=${RFC_SEED}&digits=8&period=30`, 59_000);
  assert.deepEqual(codes[0], { code: '94287082', from: 30_000, until: 60_000 });
  assert.equal(codes[1]?.from, 60_000);
  assert.equal(totpCodes('gezd gnbv gy3t qojq gezd gnbv gy3t qojq', 59_000)[0]?.code, '287082'); // plain seed with spaces
});

test('credential ids as GUID and as b64', () => {
  assert.equal(credentialId('00112233-4455-6677-8899-aabbccddeeff').toString('hex'), '00112233445566778899aabbccddeeff');
  assert.equal(credentialId('b64.AQID').toString('hex'), '010203');
  assert.throws(() => credentialId('nonsense'));
});

const key = { credentialId: 'b64.AQID', keyAlgorithm: 'ECDSA', keyCurve: 'P-256', keyValue: '-_8', rpId: 'shop.test', userHandle: 'BAUG', counter: '0' };
const item = (login: BitwardenItem['login']): BitwardenItem => ({ id: '1', name: 'shop', login });

test('never hands out the TOTP seed', () => {
  const secret = toSecret(item({ uris: [{ uri: 'https://shop.test/' }], totp: RFC_SEED, password: 'p' }));
  assert.ok(!JSON.stringify(secret).includes(RFC_SEED));
  assert.equal(secret.totp?.length, 2);
});

test('passkey becomes standard base64; a counting one is left out', () => {
  const uris = [{ uri: 'https://shop.test/' }];
  assert.equal(toSecret(item({ uris, fido2Credentials: [key] })).passkey?.privateKey, '+/8=');
  assert.equal(toSecret(item({ uris, fido2Credentials: [{ ...key, counter: '7' }] })).passkey, undefined);
});

test('needs an https address', () => {
  assert.throws(() => toSecret(item({ uris: [{ uri: 'http://shop.test/' }] })), UnusableEntry);
  assert.throws(() => toSecret(item({ uris: [] })), UnusableEntry);
});

test('two entries with one name are an error', () => {
  assert.throws(() => find([item({}), item({})], 'shop'), AmbiguousEntry);
  assert.equal(find([item({})], 'other'), null);
});
