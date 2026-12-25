import { fork } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import type { BrowserContext, Cookie, Page } from 'playwright-core';
import { dismissDialogs, MainDocument, sameDomain, sameSite, settled, Traffic } from './site.ts';
import { LoginStop } from './status.ts';
import { storageOf, type OriginStorage } from './storage.ts';

const DEADLINE_MS = 40_000;

/** Does a cookie belong to one of these hosts? Covers host-only cookies and cookies of a parent domain. */
export const belongsTo = (cookieDomain: string, hosts: string[]): boolean => {
  const d = cookieDomain.replace(/^\./, '');
  return hosts.some((h) => h === d || h.endsWith(`.${d}`));
};

/** As CDP takes it. Playwright's own addCookies cannot set a host-only cookie together with its path. */
export interface CookieParam extends Pick<Cookie, 'name' | 'value' | 'path' | 'secure' | 'httpOnly'> {
  url?: string;
  domain?: string;
  sameSite?: Cookie['sameSite'];
  expires?: number;
}

/** Host-only cookies go over by address, not by domain: with a domain, Chromium would widen them to all subdomains. */
export function portable(c: Cookie): CookieParam {
  const hostOnly = !c.domain.startsWith('.');
  return {
    name: c.name,
    value: c.value,
    path: c.path,
    secure: c.secure,
    httpOnly: c.httpOnly,
    ...(hostOnly ? { url: `https://${c.domain}${c.path}` } : { domain: c.domain }),
    sameSite: c.sameSite,
    ...(c.expires > 0 ? { expires: c.expires } : {}),
  };
}

export interface HandoverJob {
  browser: string;
  cookies: CookieParam[];
  storage: OriginStorage[];
  target: string;
}

/** What a visitor sees at an address. */
export interface Sight {
  /** Loaded, still on that site, and not asking for a login. */
  ok: boolean;
  path: string;
  asksLogin: boolean;
}

export async function look(page: Page, target: string): Promise<Sight> {
  const main = new MainDocument(page);
  const traffic = new Traffic(page, target);
  dismissDialogs(page);
  await page.goto(target, { waitUntil: 'load', timeout: 15_000 });
  const state = await settled(page, traffic, 10_000, 600);
  const asksLogin = state.password || state.code || state.passkeyButton;
  return { ok: main.status < 400 && sameSite(target, page.url()) && !asksLogin, path: new URL(page.url()).pathname, asksLogin };
}

/**
 * Decides in our own browser, not by what the agent's browser claims: the landing page must work with the session and
 * not without it, and the login address must no longer ask for the login. The last part catches half-finished logins
 * ("approve on your phone"), which also have a cookie.
 */
async function proven(session: BrowserContext, stranger: BrowserContext, target: string, entryUrl: string): Promise<boolean> {
  const path = new URL(target).pathname;
  const at = async (context: BrowserContext, url: string): Promise<Sight> => look(await context.newPage(), url);
  try {
    const [inside, outside, again] = await Promise.all([at(session, target), at(stranger, target), at(session, entryUrl)]);
    const worksFor = (s: Sight): boolean => s.ok && s.path === path;
    return worksFor(inside) && !worksFor(outside) && !again.asksLogin;
  } catch {
    return false;
  }
}

/**
 * Gives the agent's browser the session, and nothing else: cookies and local storage, no password, no key.
 * Runs in a process of its own that never knew a credential: the agent controls what answers there. It may read only
 * our code, so not the token and key files, nor /proc of this process. Node calls this a seat belt, not a sandbox: it
 * stops a tricked script, not native code taken over by a bug in Node itself.
 */
const code = fileURLToPath(new URL('../../', import.meta.url));
// Playwright asks on loading whether these exist, and does not start if it may not ask. They do not, outside Windows.
const wsl = ['/proc/sys/fs/binfmt_misc/WSLInterop', '/run/WSL'];
export const fences = ['--permission', `--allow-fs-read=${code}*`, '--allow-fs-read=/tmp/*', '--allow-fs-write=/tmp/*', ...wsl.map((f) => `--allow-fs-read=${f}`)];
function handToAgent(job: HandoverJob, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = fork(new URL('./handover-child.ts', import.meta.url), { env: { PATH: process.env.PATH, HOME: '/tmp' }, execArgv: ['--max-old-space-size=128', ...fences], stdio: ['ignore', 'ignore', 'ignore', 'ipc'] });
    const end = (act: () => void): void => {
      clearTimeout(timer);
      signal.removeEventListener('abort', stop);
      child.kill('SIGKILL');
      act();
    };
    const stop = (): void => end(() => reject(new LoginStop('session_not_transferable')));
    const timer = setTimeout(stop, DEADLINE_MS);
    signal.addEventListener('abort', stop);
    child.on('error', stop);
    child.on('exit', stop);
    child.on('message', (m: unknown) => {
      const s = m as Partial<Sight> | null;
      const good = s?.ok === true && s.path === new URL(job.target).pathname;
      end(() => (good ? resolve() : reject(new LoginStop('session_not_transferable'))));
    });
    child.send(job);
  });
}

/** Hands the session over. Returns whether the login is proven. */
export async function handover(session: BrowserContext, stranger: BrowserContext, page: Page, entryUrl: string, agentBrowser: string, signal: AbortSignal): Promise<boolean> {
  const landed = new URL(page.url());
  if (!sameDomain(entryUrl, landed.href)) throw new LoginStop('left_site');
  const state = await session.storageState();
  const cookies = state.cookies.filter((c) => belongsTo(c.domain, [new URL(entryUrl).hostname, landed.hostname]));
  const storage = storageOf(state, [entryUrl, landed.href]);
  if (cookies.length === 0 && storage.length === 0) throw new LoginStop('session_not_transferable');
  const target = landed.origin + landed.pathname; // without query and fragment: they can carry one-time tokens
  await handToAgent({ browser: agentBrowser, cookies: cookies.map(portable), storage, target }, signal);
  return proven(session, stranger, target, entryUrl);
}
