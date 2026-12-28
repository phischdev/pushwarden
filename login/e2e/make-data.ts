// Random test data in e2e/data (git-ignored): vault, site accounts, keys, tokens, TLS key. Nothing real.
import { generateKeyPairSync, randomBytes, randomUUID, createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { exportJWK, generateKeyPair } from 'jose';
import { encryptVault } from '../src/secret-store/backend-file.ts';
import type { BitwardenItem } from '../src/secret-store/item.ts';

const D = new URL('./data/', import.meta.url).pathname;
mkdirSync(D, { recursive: true });
const w = (f: string, c: unknown) => writeFileSync(D + f, typeof c === 'string' ? c : JSON.stringify(c), { mode: 0o644 });
const pw = () => `CANARY-${randomBytes(9).toString('hex')}`;
const token = () => randomBytes(32).toString('hex');
const seed = () => [...randomBytes(32)].map((b) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[b % 32]).join('');

const password = pw(), totpSeed = seed();
const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const revoked = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const handle = randomBytes(16).toString('base64url');
const cred = (k: typeof ec, id = randomUUID()) => ({ credentialId: id, keyType: 'public-key', keyAlgorithm: 'ECDSA', keyCurve: 'P-256',
  keyValue: k.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url'), rpId: 'shop.test', userHandle: handle, counter: '0' });
const good = cred(ec), bad = cred(revoked);
const raw = (id: string) => Buffer.from(id.replaceAll('-', ''), 'hex').toString('base64url');

const item = (name: string, path: string, login: object = {}): BitwardenItem =>
  ({ name, login: { uris: [{ uri: `https://shop.test${path}` }], username: 'testbot', password, ...login } }) as BitwardenItem;
const items = [
  item('simple', '/login'), item('late', '/late'), item('two-steps', '/steps'), item('two-pages', '/name'),
  item('wrong', '/login', { password: pw() }), item('totp', '/login', { username: 'mfabot', totp: totpSeed }),
  item('totp-auto', '/login-auto', { username: 'mfabot', totp: `otpauth://totp/shop?secret=${totpSeed}` }),
  item('totp-wrong', '/login', { username: 'mfabot', totp: seed() }), item('totp-missing', '/login', { username: 'mfabot' }),
  item('passkey', '/passkey', { password: null, fido2Credentials: [good] }), item('passkey-auto', '/passkey-auto', { password: null, fido2Credentials: [good] }),
  item('passkey-revoked', '/passkey', { password: null, fido2Credentials: [bad] }), item('passkey-unused', '/login', { fido2Credentials: [good] }),
  item('to-evil', '/to-evil'), item('name-to-evil', '/name-to-evil'), item('broken', '/broken'), item('storage', '/storage'), item('storage-only', '/storage-only'), item('idb', '/idb'), item('sso', '/sso'),
  item('id-first', '/id-first'), item('id-first-wrong', '/id-first', { password: pw() }), item('public-home', '/to-home'), item('alert', '/alert', { password: pw() }),
  item('code-plain', '/login-code', { username: 'mfabot', totp: totpSeed }), item('code-boxes', '/login-boxes', { username: 'mfabot', totp: totpSeed }),
  item('spa', '/spa'), item('half', '/half'), item('subdomain', '/to-app'), item('slow', '/slow', { username: 'mfabot', totp: totpSeed }), item('spa-code', '/spa-code', { username: 'mfabot', totp: totpSeed }), item('parallel', '/login', { password: pw() }),
  { name: 'www', login: { uris: [{ uri: 'https://www.shop.test/login' }], username: 'testbot', password } },
  item('injection', '/injection'), item('signup-link', '/create-account'), item('signup-only', '/join'), item('double', '/login'), item('double', '/login'),
  // For run-find.sh: what a search must not tell
  { ...item('noted', '/resetpath', { username: 'qzerika' }), notes: 'recovery qz7f3k9, use late' } as BitwardenItem,
  { name: 'elsewhere', login: { uris: [{ uri: 'https://notes.test/login' }], username: 'testbot', password } } as BitwardenItem,
];
const vaultKey = randomBytes(32).toString('base64');
w('vault.jwe', await encryptVault(items, vaultKey)); w('vault.key', vaultKey); w('items.json', items);
w('site.json', { password, totpSeed, passkeys: { [raw(good.credentialId)]: ec.publicKey.export({ format: 'pem', type: 'spki' }) } });
w('canaries.json', { password, totpSeed, passkeyUrl: good.keyValue, passkeyStd: Buffer.from(good.keyValue, 'base64url').toString('base64'), vaultKey });

const box = await generateKeyPair('ECDH-ES', { crv: 'X25519', extractable: true });
w('browser-login.key.json', await exportJWK(box.privateKey)); w('recipients.json', { 'browser-login': await exportJWK(box.publicKey) });
w('agent-browsers.json', { 'agent-a': 'http://10.231.2.10:9223', third: 'http://10.231.2.10:9223', fixed: 'http://10.231.2.10:9223', fresh: 'http://10.231.2.10:9223', rogue: 'http://10.231.3.66:9223' });

const t = { agentA: token(), other: token(), third: token(), rogue: token(), fixed: token(), fresh: token(), service: token(), login: token(), store: token(), mgmt: token() };
w('login.token', t.login); w('store.token', t.store); w('service.token', t.service); w('agent-a.token', t.agentA); w('other.token', t.other); w('third.token', t.third); w('rogue.token', t.rogue); w('fixed.token', t.fixed); w('fresh.token', t.fresh);
w('airlock.env', `MANAGEMENT_API_SECRET=${t.mgmt}\nLOGIN_TOKEN=${t.login}\nSTORE_TOKEN=${t.store}\n`);
const sha = (s: string) => createHash('sha256').update(s).digest('hex');
w('airlock.yaml', `server:
  port: 4111
  host: 0.0.0.0
  auth_required: true
  require_agent_tokens: true
  expose_tools_api: none
  management_api: { enabled: true, api_secret: "\${MANAGEMENT_API_SECRET}", host: 127.0.0.1, port: 4113, insecure_remote_bind: false, expose_hook_api: false }
providers:
  browser-login: { type: http, url: "http://browser-login:8080/mcp", request_timeout_ms: 600000, approval_receipt: { agent: browser-login, tools: [secrets/get], issued_for: [login] }, headers: { Authorization: "Bearer \${LOGIN_TOKEN}" } }
  secrets: { type: http, url: "http://secret-store:8080/mcp", headers: { Authorization: "Bearer \${STORE_TOKEN}" } }
  airlock: { type: builtin, enabled: false }
agents:
  # As shipped: find asks like everything else. The others have it on allow, so that their tests are only about login.
  fresh: { token_sha256: "${sha(t.fresh)}", inherit_default: false, ask: [browser-login/find, browser-login/login], deny: [] }
  agent-a: { token_sha256: "${sha(t.agentA)}", inherit_default: false, allow: [browser-login/find], ask: [browser-login/login, secrets/search], deny: [] }
  other: { token_sha256: "${sha(t.other)}", inherit_default: false, allow: [browser-login/find], ask: [browser-login/login], deny: [] }
  third: { token_sha256: "${sha(t.third)}", inherit_default: false, allow: [browser-login/find], ask: [browser-login/login], deny: [] }
  rogue: { token_sha256: "${sha(t.rogue)}", inherit_default: false, allow: [browser-login/find], ask: [browser-login/login], deny: [] }
  # What must never be configured (nix/login-lock.mjs stops it): login without a question. The store has to refuse.
  fixed: { token_sha256: "${sha(t.fixed)}", inherit_default: false, allow: [browser-login/find, browser-login/login], ask: [], deny: [] }
  browser-login: { token_sha256: "${sha(t.service)}", inherit_default: false, allow: [secrets/resolve, secrets/refresh, secrets/get], ask: [], deny: [] }
approvals: { timeout_ms: 86400000, mode: sync, provider: [] }
audit: { db_path: /data/audit.db, redact_fields: [] }
`);
