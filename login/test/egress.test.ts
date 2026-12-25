import assert from 'node:assert/strict';
import { once } from 'node:events';
import { connect, createServer, type AddressInfo, type Server, type Socket } from 'node:net';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { alsoBlock, isPublic, parseTarget, publicAddresses } from '../src/egress/addresses.ts';
import { egressProxy } from '../src/egress/proxy.ts';

test('only public addresses', () => {
  for (const a of ['1.1.1.1', '93.184.216.34', '2606:4700::1111']) assert.ok(isPublic(a), a);
  for (const a of ['127.0.0.1', '10.87.0.10', '172.17.0.1', '192.168.178.1', '100.65.45.122', '169.254.169.254', '0.0.0.0', '224.0.0.1', '255.255.255.255',
    '::1', '::', 'fe80::1', 'fd7a:115c:a1e0::1', '::ffff:10.0.0.1', '::ffff:1.1.1.1', '64:ff9b::a00:1', '2002:a00:1::', '2001:db8::1', 'shop.test', ''])
    assert.ok(!isPublic(a), a);
});

test('only names on port 443', () => {
  assert.equal(parseTarget('shop.example:443'), 'shop.example');
  for (const t of ['shop.example:80', 'shop.example', '1.1.1.1:443', '[::1]:443', 'a b:443', 'x:443:443', '-x.de:443', '']) assert.equal(parseTarget(t), null, t);
});

test('one private address rejects the name', async () => {
  assert.deepEqual(await publicAddresses('x', async () => ['1.1.1.1', '1.0.0.1']), ['1.1.1.1', '1.0.0.1']);
  assert.deepEqual(await publicAddresses('x', async () => ['1.1.1.1', '10.0.0.1']), []);
  assert.deepEqual(await publicAddresses('x', async () => []), []);
});

test("the server's own addresses are not public", () => {
  assert.ok(isPublic('9.9.9.9') && isPublic('2a01:4f8:1:2::1'));
  alsoBlock(['9.9.9.9', '2a01:4f8:1:2::1']);
  assert.ok(!isPublic('9.9.9.9') && !isPublic('2a01:4f8:1:2::ff') && isPublic('9.9.9.8'));
  assert.throws(() => alsoBlock(['example.com']));
});

const listen = async (s: Server): Promise<number> => (await once(s.listen(0, '127.0.0.1'), 'listening'), (s.address() as AddressInfo).port);
const ask = async (port: number, target = 'shop.test:443'): Promise<Socket> => {
  const s = connect(port, '127.0.0.1');
  await once(s, 'connect');
  s.write(`CONNECT ${target} HTTP/1.1\r\nHost: x\r\n\r\n`);
  return s;
};

test('the proxy asks the address filter, and says why it refused', async () => {
  const log: string[] = [];
  const proxy = egressProxy((host, reason) => log.push(`${host} ${reason}`), { addresses: async () => [] });
  const s = await ask(await listen(proxy));
  const [answer] = (await once(s, 'data')) as [Buffer];
  assert.match(answer.toString(), /^HTTP\/1.1 403/);
  assert.deepEqual(log, ['shop.test:443 not a public address']);
  proxy.close();
});

test('a slow reader still gets everything after the site has closed', async () => {
  const body = Buffer.alloc(8_000_000, 'x');
  const site = createServer((c) => c.on('error', () => undefined).end(body));
  const proxy = egressProxy(() => undefined, { addresses: async () => ['127.0.0.1'], port: await listen(site) });
  const s = await ask(await listen(proxy));
  let got = 0;
  s.on('data', (d: Buffer) => (got += d.length));
  await once(s, 'data');
  s.pause();
  await setTimeout(600);
  s.resume();
  await once(s, 'end');
  assert.equal(got, body.length + 'HTTP/1.1 200 Connection Established\r\n\r\n'.length);
  s.destroy();
  proxy.close();
  site.close();
});

test('refused and stuck requests end by themselves', async () => {
  const proxy = egressProxy(() => undefined, { addresses: () => new Promise(() => undefined), openMs: 200 });
  const port = await listen(proxy);
  for (const target of ['shop.test:443', '1.1.1.1:443']) {
    const s = await ask(port, target);
    s.resume();
    await once(s, 'end');
    await setTimeout(50);
    s.destroy();
  }
  const open = await new Promise<number>((r) => proxy.getConnections((_, n) => r(n)));
  assert.equal(open, 0);
  proxy.close();
});

test('with a list of names, nothing else gets out', async () => {
  const log: string[] = [];
  const proxy = egressProxy((host, reason) => log.push(`${host} ${reason}`), { addresses: async () => [], only: ['api.bitwarden.eu'] });
  const port = await listen(proxy);
  for (const target of ['api.bitwarden.eu:443', 'evil.example:443', 'x.api.bitwarden.eu:443']) (await ask(port, target)).resume().once('end', () => undefined);
  await setTimeout(100);
  const s = await ask(port, 'evil.example:443');
  assert.match(String((await once(s, 'data'))[0]), /^HTTP\/1.1 502/); // a 403 would log the CLI out
  log.pop();
  assert.deepEqual(log.sort(), ['api.bitwarden.eu:443 not a public address', 'evil.example:443 not an allowed name', 'x.api.bitwarden.eu:443 not an allowed name']);
  proxy.close();
});
