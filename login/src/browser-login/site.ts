import type { Page, Request } from 'playwright-core';
import { getDomain } from 'tldts';
import { inspect, type PageState } from './inpage.ts';
import { LoginStop } from './status.ts';

/** Same scheme, port and host; only a leading "www." may differ. Stricter than autologin-mcp, which ignores the scheme. */
export function sameSite(expected: string, actual: string): boolean {
  try {
    const a = new URL(expected);
    const b = new URL(actual);
    const host = (u: URL): string => u.hostname.replace(/^www\./, '');
    return a.protocol === b.protocol && a.port === b.port && host(a) === host(b);
  } catch {
    return false;
  }
}

/** Same registrable domain, https on both: login.example.com and app.example.com, but not two customers of one host. */
export function sameDomain(expected: string, actual: string): boolean {
  const domain = (u: string): string | null => (u.startsWith('https://') ? getDomain(u, { allowPrivateDomains: true }) : null);
  const d = domain(expected);
  return d !== null && d === domain(actual);
}

/** A request that loads the page itself. Playwright throws for one whose frame it does not know yet: a new page. */
const loadsPage = (page: Page, r: Request): boolean => {
  if (!r.isNavigationRequest()) return false;
  try {
    return r.frame() === page.mainFrame();
  } catch {
    return true;
  }
};

/** Status of the last main document: an error page without a password field must not count as success. */
export class MainDocument {
  status = 200;
  constructor(page: Page) {
    page.on('response', (r) => {
      if (loadsPage(page, r.request()) && (r.status() < 300 || r.status() >= 400)) this.status = r.status();
    });
  }
  assertOk(): void {
    if (this.status >= 400) throw new LoginStop('site_error');
  }
}

const LONG_POLL_MS = 10_000;
const POLLING = 2;

/** The page's own requests: whether something is still on its way, and whether anything was sent to the site. */
export class Traffic {
  private readonly open = new Map<Request, number>();
  private readonly asked = new Map<string, number>();
  /** Navigations and non-GET requests to the site. Analytics, images and polling do not count. */
  submissions = 0;

  constructor(page: Page, site: string) {
    page.on('request', (r) => {
      if (!['document', 'fetch', 'xhr'].includes(r.resourceType()) || !sameDomain(site, r.url())) return;
      const navigation = loadsPage(page, r);
      if (navigation || r.method() !== 'GET') this.submissions += 1;
      // The same address again and again is polling, which would never let the page come to rest.
      const address = r.url().split('?')[0]!;
      const times = (this.asked.get(address) ?? 0) + 1;
      this.asked.set(address, times);
      if (navigation || r.method() !== 'GET' || times <= POLLING) this.open.set(r, Date.now());
    });
    page.on('requestfinished', (r) => this.open.delete(r));
    page.on('requestfailed', (r) => this.open.delete(r));
  }

  /** Requests older than this are long polls, not answers we wait for. */
  idle(now = Date.now()): boolean {
    return ![...this.open.values()].some((t) => now - t < LONG_POLL_MS);
  }
}

export const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

/** Polls until `check` holds; errors while the page navigates count as "not yet". */
export async function until(check: () => Promise<boolean>, timeoutMs: number, pollMs = 150): Promise<boolean> {
  for (const end = Date.now() + timeoutMs; Date.now() < end; await sleep(pollMs)) {
    if (await check().catch(() => false)) return true;
  }
  return false;
}

/**
 * What the page asks for once it has come to rest: fully loaded, nothing on its way, the same answer for a while.
 * Until the site answers, the old form is still there; and single-page apps show a spinner without any field in between.
 */
export async function settled(page: Page, traffic: Traffic, timeoutMs: number, quietMs = 1_200): Promise<PageState> {
  let last = '';
  let since = 0;
  let state: PageState | null = null;
  for (const end = Date.now() + timeoutMs; Date.now() < end; await sleep(150)) {
    const now = await page.evaluate(inspect).catch(() => null);
    const key = now?.complete && traffic.idle() ? JSON.stringify([now, page.url()]) : '';
    if (key === '' || key !== last) {
      last = key;
      since = Date.now();
      state = now;
    } else if (Date.now() - since >= quietMs && state !== null) {
      return state;
    }
  }
  throw new LoginStop('failed');
}

/** An open alert() blocks every script in the page. */
export const dismissDialogs = (page: Page): void => void page.on('dialog', (d) => void d.dismiss().catch(() => undefined));
