// Throwaway account on the test Vaultwarden, filled with the items of make-data.ts. Writes data/bw-account.json.
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { createCipheriv, createHmac, generateKeyPairSync, pbkdf2Sync, randomBytes } from 'node:crypto';
const base = 'https://vault.test', email = 'test@vault.test', password = `invented-${randomBytes(8).toString('hex')}`;
const iterations = 600_000;
const master = pbkdf2Sync(password, email, iterations, 32, 'sha256');
const masterPasswordHash = pbkdf2Sync(master, password, 1, 32, 'sha256').toString('base64');
const expand = (info) => createHmac('sha256', master).update(info).update(Buffer.from([1])).digest(); // HKDF-Expand, one block
const enc = (data, key) => { const iv = randomBytes(16), c = createCipheriv('aes-256-cbc', key.subarray(0, 32), iv), ct = Buffer.concat([c.update(data), c.final()]);
  return `2.${[iv, ct, createHmac('sha256', key.subarray(32)).update(iv).update(ct).digest()].map((b) => b.toString('base64')).join('|')}`; };
const userKey = randomBytes(64), rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
const post = async (path, body, headers = {}) => { const r = await fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body) }); const t = await r.text(); if (!r.ok) { console.error(path, r.status, t.slice(0, 300)); process.exit(1); } try { return JSON.parse(t); } catch { return t; } };
const emailVerificationToken = await post('/identity/accounts/register/send-verification-email', { email, name: 'Test', receiveMarketingEmails: false });
await post('/identity/accounts/register/finish', { email, emailVerificationToken, name: 'Test', masterPasswordHash, masterPasswordHint: null, userSymmetricKey: undefined, key: enc(userKey, Buffer.concat([expand('enc'), expand('mac')])), kdf: 0, kdfIterations: iterations,
  keys: { publicKey: rsa.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), encryptedPrivateKey: enc(rsa.privateKey.export({ type: 'pkcs8', format: 'der' }), userKey) } });
const token = await post('/identity/connect/token', new URLSearchParams({ grant_type: 'password', username: email, password: masterPasswordHash, scope: 'api offline_access', client_id: 'cli', deviceType: '8', deviceIdentifier: crypto.randomUUID(), deviceName: 'test' }).toString(), { 'content-type': 'application/x-www-form-urlencoded' });
const key = await post('/api/accounts/api-key', { masterPasswordHash }, { authorization: `Bearer ${token.access_token}` });
const profile = await (await fetch(`${base}/api/accounts/profile`, { headers: { authorization: `Bearer ${token.access_token}` } })).json();
const account = { clientId: `user.${profile.id}`, clientSecret: key.apiKey, password };
writeFileSync('/d/data/bw-account.json', JSON.stringify(account));
const now = new Date().toISOString(); // make-data.ts has only the fields we read; an import needs the rest
const complete = (i) => ({ type: 1, notes: null, favorite: false, reprompt: 0, fields: [], creationDate: now, revisionDate: now, ...i,
  login: { ...i.login, uris: i.login.uris.map((u) => ({ match: null, ...u })), fido2Credentials: (i.login.fido2Credentials ?? []).map((c) => ({ keyCurve: 'P-256', rpName: 'shop', userName: 'testbot', userDisplayName: 'testbot', discoverable: 'true', creationDate: now, ...c })) } });
writeFileSync('/tmp/import.json', JSON.stringify({ encrypted: false, folders: [], items: JSON.parse(readFileSync('/d/data/items.json')).map(complete) }));
const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: '/tmp/bw', HOME: '/tmp', BW_CLIENTID: account.clientId, BW_CLIENTSECRET: account.clientSecret, PW: password, BW_NOINTERACTION: 'true' };
const bw = (...args) => { const r = spawnSync(process.env.BW_BIN, args, { env, encoding: 'utf8' }); if (r.status !== 0) { console.error(args[0], r.stderr.slice(0, 400)); process.exit(1); } return r.stdout.trim(); };
bw('config', 'server', base); bw('login', '--apikey'); env.BW_SESSION = bw('unlock', '--passwordenv', 'PW', '--raw');
console.log(bw('import', 'bitwardenjson', '/tmp/import.json'));
