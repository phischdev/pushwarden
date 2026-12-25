// Stops a configuration in which passwords could be read without a question. node login-lock.mjs airlock.json
//
// The user approves the login; reading the entry afterwards (secrets/get) does not ask again. That is fine only while no
// agent has the login itself on a fixed allow. The store would refuse such a login anyway (no receipt, see
// login/src/shared/receipt.ts); this lock is the second barrier. It cannot see rules made in Warden.
import { readFileSync } from 'node:fs';

const LOGIN = 'browser-login/login';
const GET = 'secrets/get';
const config = JSON.parse(readFileSync(process.argv[2], 'utf8'));

const allows = []; // [where, pattern]
const names = new Set([LOGIN]); // the tool, every alias of it, and every tool-group node an allow opens it with
const matches = (pattern, name) => new RegExp(`^${pattern.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`).test(name);

// Tool groups: the service, the levels that hold the login, and the levels that include one of those.
for (const [service, { match = [], levels }] of Object.entries(config.tool_groups ?? {})) {
  const prefix = [match].flat().map((p) => p.slice(0, -1)).find((p) => LOGIN.startsWith(p));
  if (prefix === undefined) continue;
  names.add(service);
  // Without levels the server's hints decide, so any level may hold it.
  if (!levels || Object.keys(levels).length === 0) for (const l of ['read', 'write', 'destructive']) names.add(`${service}:${l}`);
  const short = LOGIN.slice(prefix.length);
  const holds = (l, seen = []) =>
    !seen.includes(l) &&
    ((levels[l]?.tools ?? []).some((t) => matches(t, LOGIN) || matches(t, short)) ||
      (levels[l]?.includes ?? []).some((i) => holds(i, [...seen, l])));
  for (const l of Object.keys(levels ?? {})) if (holds(l)) names.add(`${service}:${l}`);
}
(function walk(node, path) {
  if (node === null || typeof node !== 'object') return;
  if (Array.isArray(node.allow)) for (const p of node.allow) if (typeof p === 'string') allows.push([path, p]);
  for (const [alias, t] of Object.entries(node.tool_overrides ?? {})) if (t?.alias_of === LOGIN) names.add(alias);
  for (const [k, v] of Object.entries(node)) walk(v, path === '' ? k : `${path}.${k}`);
})(config, '');

const get = allows.filter(([, p]) => matches(p, GET));
const login = allows.filter(([, p]) => [...names].some((n) => matches(p, n)));
if (get.length > 0 && login.length > 0) {
  const list = (l) => l.map(([where, p]) => `${where}: ${p}`).join(', ');
  console.error(`warden: ${GET} is on allow (${list(get)}) and so is the login (${list(login)}). Then nobody is asked before a password is used. Put the login on ask.`);
  process.exit(1);
}
