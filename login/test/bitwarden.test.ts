import assert from 'node:assert/strict';
import { test } from 'node:test';
import { logins } from '../src/secret-store/bw-read.ts';
import { refOf, toSecret, UnusableEntry } from '../src/secret-store/item.ts';

const entry = (name: string, more: object = {}) => ({ id: name, type: 1, name, notes: 'private', fields: [{ name: 'pin', value: '1' }], login: { username: 'u' }, ...more });

test('logins only, without notes and fields, not deleted or archived ones', () => {
  const items = [entry('a'), entry('b', { type: 2 }), entry('c', { deletedDate: 'x' }), entry('d', { archivedDate: 'x' })];
  assert.deepEqual(logins(items as never), [{ id: 'a', name: 'a', login: { username: 'u' } }]);
});

test('an entry is named by id, name and website', () => {
  const item = { id: '1', name: 'shop', login: { uris: [{ uri: 'http://old.test' }, { uri: 'https://shop.test/login?x=1' }] } };
  assert.deepEqual(refOf(item), { entry_id: '1', name: 'shop', origin: 'https://shop.test' });
  assert.throws(() => refOf({ id: '1', name: 'shop', login: { uris: [{ uri: 'http://old.test' }] } }), UnusableEntry);
});

test('addresses as people really have them', () => {
  const origin = (uris: object[]): string => refOf({ id: '1', name: 'x', login: { uris: uris as never } }).origin;
  assert.equal(origin([{ uri: 'github.com' }]), 'https://github.com');
  assert.equal(origin([{ uri: 'androidapp://com.x' }, { uri: 'https://.*evil', match: 4 }, { uri: 'https://no.test', match: 5 }, { uri: 'www.shop.test/login', match: 1 }]), 'https://www.shop.test');
  for (const uri of ['http://shop.test', 'localhost', 'just text', '10.0.0.1']) assert.throws(() => origin([{ uri }]), UnusableEntry, uri);
});

test('a code we cannot compute does not stop the password', () => {
  const secret = toSecret({ id: '1', name: 'x', login: { uris: [{ uri: 'https://shop.test' }], password: 'p', totp: 'steam://ABCDEF' } });
  assert.equal(secret.password, 'p');
  assert.equal(secret.totp, undefined);
});
