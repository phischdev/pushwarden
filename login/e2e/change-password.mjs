// New master password, same user key: what the web vault does without "rotate"
import { readFileSync, writeFileSync } from 'node:fs';
import { createCipheriv, createDecipheriv, createHmac, pbkdf2Sync, randomBytes } from 'node:crypto';
const account = JSON.parse(readFileSync('/d/data/bw-account.json')), base = 'https://vault.test', email = 'test@vault.test', old = account.password, next = `${old}-2`; const it = 600_000;
const d = (pw) => { const m = pbkdf2Sync(pw, email, it, 32, 'sha256'); const e = (i) => createHmac('sha256', m).update(i).update(Buffer.from([1])).digest(); return { hash: pbkdf2Sync(m, pw, 1, 32, 'sha256').toString('base64'), key: Buffer.concat([e('enc'), e('mac')]) }; };
const a = d(old), b = d(next);
const f = async (path, o) => { const r = await fetch(base + path, o); const t = await r.text(); if (!r.ok) { console.error(path, r.status, t.slice(0, 300)); process.exit(1); } try { return JSON.parse(t); } catch { return t; } };
const tok = await f('/identity/connect/token', { method: 'POST', body: new URLSearchParams({ grant_type: 'password', username: email, password: a.hash, scope: 'api offline_access', client_id: 'cli', deviceType: '8', deviceIdentifier: crypto.randomUUID(), deviceName: 't' }) });
const [iv, ct] = tok.Key.slice(2).split('|').map((x) => Buffer.from(x, 'base64')); const c = createDecipheriv('aes-256-cbc', a.key.subarray(0, 32), iv); const uk = Buffer.concat([c.update(ct), c.final()]);
const n = randomBytes(16), e = createCipheriv('aes-256-cbc', b.key.subarray(0, 32), n), x = Buffer.concat([e.update(uk), e.final()]);
const key = `2.${[n, x, createHmac('sha256', b.key.subarray(32)).update(n).update(x).digest()].map((z) => z.toString('base64')).join('|')}`;
await f('/api/accounts/password', { method: 'POST', headers: { authorization: `Bearer ${tok.access_token}`, 'content-type': 'application/json' }, body: JSON.stringify({ masterPasswordHash: a.hash, newMasterPasswordHash: b.hash, masterPasswordHint: null, key }) });
writeFileSync('/d/data/bw-account.json', JSON.stringify({ ...account, password: next }));
console.log('master password changed');
