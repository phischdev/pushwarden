// Sessions that sites keep in local storage instead of cookies, in the shape of Playwright's storageState.
import type { BrowserContext } from 'playwright-core';

export type StorageState = Awaited<ReturnType<BrowserContext['storageState']>>;
export type OriginStorage = Pick<StorageState['origins'][number], 'origin' | 'localStorage'>;

/** Only the site of the entry and the page the login ended on. Whatever embedded third parties stored stays here. */
export function storageOf(state: StorageState, addresses: string[]): OriginStorage[] {
  const wanted = new Set(addresses.map((a) => new URL(a).origin).filter((o) => o.startsWith('https://')));
  return state.origins.filter((o) => wanted.has(o.origin) && o.localStorage.length > 0).map(({ origin, localStorage }) => ({ origin, localStorage }));
}

/**
 * Local storage can only be written from a page of its origin. We answer that page ourselves, so the site is not
 * contacted and none of its scripts run in between.
 * Not context.setStorageState(): it first clears everything in the context, and here that is every other login the
 * agent has. IndexedDB can only be written that way, so sessions kept there are not transferable.
 */
export async function writeStorage(context: BrowserContext, { origin, localStorage }: OriginStorage): Promise<void> {
  const page = await context.newPage();
  try {
    await page.route('**/*', (r) => r.fulfill({ contentType: 'text/html', body: '<!doctype html>' }));
    await page.goto(`${origin}/`);
    await page.evaluate((items) => {
      for (const { name, value } of items) window.localStorage.setItem(name, value);
    }, localStorage);
  } finally {
    await page.close().catch(() => undefined);
  }
}
