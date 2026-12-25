import { readFileSync } from 'node:fs';

export function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is not set`);
  return v;
}

/** Secrets come from files (sops, Docker secrets), never from the environment, where every child process inherits them. */
export const secretFile = (name: string): string => readFileSync(env(name), 'utf8').trim();

export const jsonFile = <T>(name: string): T => JSON.parse(readFileSync(env(name), 'utf8')) as T;

/**
 * A search term from an agent, fit for the log. Agents are asked for the address of their page, and that can carry a
 * reset, OAuth or session token: of an address only the host stays, with or without https:// in front.
 */
export function searchForLog(query: string): string {
  const [, scheme = '', rest = ''] = /^\s*([a-z][a-z0-9+.-]*:)?(.*)$/is.exec(query) ?? [];
  const address = scheme !== '' || /[/?#@]/.test(rest);
  if (!address) return query;
  const authority = rest.replace(/^[/\\]+/, '').split(/[/\\?#]/)[0] ?? '';
  const host = authority.slice(authority.lastIndexOf('@') + 1);
  // name:8080 looks like a scheme, too
  return host === '' || /^\d+$/.test(host) ? scheme.replace(/:$/, '') : host;
}

/** One JSON line per event. Callers pass names and status codes only, never values from an entry. */
export const log = (event: string, fields: Record<string, string | number | boolean | undefined> = {}): void =>
  console.log(JSON.stringify({ time: new Date().toISOString(), event, ...fields }));
