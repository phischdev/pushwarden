// Setup steps behind "./warden login" in the Compose variant (compose/login.yaml, service login-setup). Runs as root with
// CHOWN, DAC_OVERRIDE and FOWNER only, without network, and hands every file to the one service that reads it:
//   /keys/store    secret-store (uid 10016): store-token, vault-key, recipients.json
//   /keys/browser  browser-login (uid 10017): login-token, service-token, private-key.json, agent-browsers.json
//   /data          secret-store's data: vault.jwe or bitwarden/data.json;   /session: Bitwarden's session key
//
//   setup.ts init     creates what is missing, keeps what exists. Prints the two tokens Airlock sends to the services,
//                     as NAME=value lines for secrets.env; the wrapper adds only those that are not there yet.
//   setup.ts service-token      stores the token of the agent browser-login, from stdin (./warden token browser-login)
//   setup.ts has-service-token  exits 0 if that token is stored, 1 if not
//   setup.ts agents   reads "name address" lines on stdin (login.agents), writes agent-browsers.json, prints the Compose
//                     file with one internal network per agent (login.agents.yaml).
import { randomBytes } from 'node:crypto';
import { chmodSync, chownSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { text } from 'node:stream/consumers';
import { exportJWK, generateKeyPair } from 'jose';

const STORE = 10016;
const BROWSER = 10017;
const NAME = /^[a-z0-9][a-z0-9-]{0,40}$/;
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

const fail = (message: string): never => {
  console.error(message);
  process.exit(1);
};

/** Written next to the target and renamed: a crash leaves the old file or the new one, never half of one. */
function put(path: string, content: string, owner: number, mode: number): void {
  const next = `${path}.${randomBytes(4).toString('hex')}`;
  writeFileSync(next, content, { mode, flag: 'wx' });
  chmodSync(next, mode); // before chown: afterwards root no longer owns it
  chownSync(next, owner, owner);
  renameSync(next, path);
}

function dir(path: string, owner: number): void {
  mkdirSync(path, { recursive: true });
  chmodSync(path, 0o700);
  chownSync(path, owner, owner);
}

const token = (): string => randomBytes(32).toString('hex');
const keep = (path: string, make: () => string, owner: number, mode = 0o400): string => {
  if (!existsSync(path)) put(path, make(), owner, mode);
  return readFileSync(path, 'utf8').trim();
};

async function init(): Promise<void> {
  // The volumes stay readable for their service only; the files inside narrow it down further
  dir('/keys/store', STORE);
  dir('/keys/browser', BROWSER);
  dir('/data', STORE);
  dir('/data/bitwarden', STORE);
  dir('/session', STORE);

  const store = keep('/keys/store/store-token', token, STORE);
  keep('/keys/store/vault-key', () => randomBytes(32).toString('base64'), STORE);
  const login = keep('/keys/browser/login-token', token, BROWSER);
  if (!existsSync('/keys/browser/private-key.json')) {
    // A new pair: the public half tells the store whom it may seal secrets for, the private half never leaves this volume
    const { publicKey, privateKey } = await generateKeyPair('ECDH-ES', { crv: 'X25519', extractable: true });
    put('/keys/store/recipients.json', JSON.stringify({ 'browser-login': await exportJWK(publicKey) }), STORE, 0o400);
    put('/keys/browser/private-key.json', JSON.stringify(await exportJWK(privateKey)), BROWSER, 0o400);
  }
  keep('/keys/browser/agent-browsers.json', () => '{}', BROWSER);
  console.log(`LOGIN_TOKEN=${login}\nSTORE_TOKEN=${store}`);
}

async function agents(): Promise<void> {
  const browsers: Record<string, string> = {};
  const subnets = new Map<string, string>();
  for (const [i, raw] of (await text(process.stdin)).split('\n').entries()) {
    const line = raw.replace(/#.*/, '').trim();
    if (line === '') continue;
    const where = `login.agents, line ${i + 1}`;
    const [name, address, extra] = line.split(/\s+/);
    if (extra !== undefined || name === undefined || address === undefined) fail(`${where}: expected "<agent> <address>"`);
    if (!NAME.test(name!)) fail(`${where}: agent names use a-z, 0-9 and "-" only, as in airlock.yaml`);
    const parts = IPV4.exec(address!);
    if (parts === null || parts.slice(1).some((p) => Number(p) > 255) || ['0', '1', '255'].includes(parts[4]!)) {
      fail(`${where}: ${address} is not a usable IPv4 address (the last number must be 2 to 254)`);
    }
    if (browsers[name!] !== undefined) fail(`${where}: ${name} is listed twice`);
    const subnet = `${parts![1]}.${parts![2]}.${parts![3]}.0/24`;
    // A shared network would let one agent drive the other's browser and take its sessions
    if (subnets.has(subnet)) fail(`${where}: ${name} and ${subnets.get(subnet)} share ${subnet}; every agent needs a /24 of its own`);
    subnets.set(subnet, name!);
    browsers[name!] = `http://${address}:9223`;
  }
  put('/keys/browser/agent-browsers.json', JSON.stringify(browsers), BROWSER, 0o400);

  const names = Object.keys(browsers);
  const lines = ['# Written by ./warden login from login.agents. Do not edit; edit login.agents and run ./warden login on.'];
  if (names.length === 0) {
    lines.push('services: {}');
  } else {
    lines.push('services:', '  browser-login:', '    networks:', ...names.map((n) => `      agent-${n}: {}`), 'networks:');
    for (const n of names) {
      const subnet = [...subnets].find(([, owner]) => owner === n)![0];
      // The name is fixed, so the agent's own Compose project can join it as an external network
      lines.push(`  agent-${n}: { internal: true, name: warden-login-${n}, ipam: { config: [{ subnet: "${subnet}" }] } }`);
    }
  }
  console.log(lines.join('\n'));
}

/** Warden issues the token (./warden token browser-login) and keeps only its hash; the plain value goes here, unseen. */
async function serviceToken(): Promise<void> {
  const value = (await text(process.stdin)).trim();
  if (!/^[\x21-\x7e]{32,}$/.test(value)) fail('no token on stdin: pipe ./warden token browser-login into this');
  put('/keys/browser/service-token', value, BROWSER, 0o400);
}

async function hasServiceToken(): Promise<void> {
  process.exit(existsSync('/keys/browser/service-token') ? 0 : 1);
}

const commands: Record<string, () => Promise<void>> = { init, agents, 'service-token': serviceToken, 'has-service-token': hasServiceToken };
const run = commands[process.argv[2] ?? ''];
if (run === undefined) fail('usage: setup.ts init | agents < login.agents | service-token < token | has-service-token');
await run!();
