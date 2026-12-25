import assert from 'node:assert/strict';
import { test } from 'node:test';
import { EncryptJWT, exportJWK, generateKeyPair, importJWK } from 'jose';
import { findSealed, seal, unseal } from '../src/shared/seal.ts';

const pair = async () => {
  const { publicKey, privateKey } = await generateKeyPair('ECDH-ES', { crv: 'X25519', extractable: true });
  return { pub: await exportJWK(publicKey), priv: await exportJWK(privateKey) };
};
const secret = { entry: 'shop', version: 'v', url: 'https://shop.test/', username: 'u', password: 'p' };

test('opens for the recipient and finds the token in an envelope', async () => {
  const { pub, priv } = await pair();
  const sealed = await seal(secret, 'browser-login', pub);
  const found = findSealed(`<untrusted-output-1 tool="x">\n${sealed}\n</untrusted-output-1>`);
  assert.equal(found, sealed);
  assert.deepEqual(await unseal(sealed, 'browser-login', 'shop', priv), secret);
});

test('rejects another key, another recipient and another entry', async () => {
  const { pub, priv } = await pair();
  const sealed = await seal(secret, 'browser-login', pub);
  await assert.rejects(unseal(sealed, 'browser-login', 'shop', (await pair()).priv));
  await assert.rejects(unseal(sealed, 'other', 'shop', priv));
  await assert.rejects(unseal(sealed, 'browser-login', 'bank', priv)); // an answer for another entry must not be swapped in
});

test('rejects an expired token', async () => {
  const { pub, priv } = await pair();
  const old = await new EncryptJWT({ secret }).setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM' }).setIssuer('secret-store')
    .setAudience('browser-login').setSubject('shop').setIssuedAt(1).setExpirationTime(61).encrypt(await importJWK(pub, 'ECDH-ES'));
  await assert.rejects(unseal(old, 'browser-login', 'shop', priv));
});

test('refuses a private key as recipient key', async () => {
  await assert.rejects(seal(secret, 'browser-login', (await pair()).priv));
});

test('finds nothing in ordinary text', () => assert.equal(findSealed('unknown_entry'), null));
