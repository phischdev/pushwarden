import { readFileSync } from 'node:fs';

export function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is not set`);
  return v;
}

/** Secrets come from files (sops, Docker secrets), never from the environment, where every child process inherits them. */
export const secretFile = (name: string): string => readFileSync(env(name), 'utf8').trim();

export const jsonFile = <T>(name: string): T => JSON.parse(readFileSync(env(name), 'utf8')) as T;

/** One JSON line per event. Callers pass names and status codes only, never values from an entry. */
export const log = (event: string, fields: Record<string, string | number | boolean | undefined> = {}): void =>
  console.log(JSON.stringify({ time: new Date().toISOString(), event, ...fields }));
