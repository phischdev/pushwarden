// Bitwarden often keeps the address of the page an account was created on, a signup page. Credentials never go into a
// signup form: autologin-mcp would fill and send it like a login form, and on a site that asks for nothing more that
// creates an account. From a signup page we follow the page's own link to its login page; without one, no_login_form.
import type { Page } from 'playwright-core';
import { sameSite, until } from './site.ts';
import { LoginStop } from './status.ts';

export interface PageKind {
  signup: boolean;
  /** Absolute address of a login link on the page, if there is one. */
  login: string | null;
}

/** Runs in the page, so it has to be self-contained. */
export function pageKind(this: void): PageKind {
  'use strict';
  const SIGNUP = /sign[\s_-]?up|register|registration|create[\s_-]?(an?[\s_-])?account|join|enrol|registrier|konto erstellen/;
  const LOGIN = /log[\s_-]?in|sign[\s_-]?in|anmelden|einloggen/;
  const NAME = /^(first|last|full|given|family|display|your)?[\s_-]?name$|^vorname$|^nachname$/;
  const low = (s: string | null | undefined): string => (s ?? '').toLowerCase().trim();
  const visible = (e: Element): boolean => (e as HTMLElement).offsetWidth > 0 || (e as HTMLElement).offsetHeight > 0 || e.getClientRects().length > 0;
  const passwords = [...document.querySelectorAll('input[type=password]')].filter(visible) as HTMLInputElement[];
  const form = passwords[0]?.closest('form') ?? document.body;
  const inputs = ([...form.querySelectorAll('input')] as HTMLInputElement[]).filter(visible);
  const buttons = ([...form.querySelectorAll('button,input[type=submit]')] as HTMLInputElement[]).map((b) => low(b.innerText || b.value));
  const signup =
    passwords.length > 0 &&
    (passwords.length >= 2 || // password and its confirmation
      (passwords.some((p) => p.autocomplete === 'new-password') && !passwords.some((p) => p.autocomplete === 'current-password')) ||
      inputs.some((i) => ['text', ''].includes(i.type) && [i.name, i.id, i.autocomplete].some((a) => NAME.test(low(a)))) || // a name, not a username
      (buttons.some((t) => SIGNUP.test(t)) && !buttons.some((t) => LOGIN.test(t))) ||
      SIGNUP.test(low(location.pathname)));
  const link = ([...document.querySelectorAll('a[href]')] as HTMLAnchorElement[]).find(
    (a) => visible(a) && LOGIN.test(low(a.innerText)) && !SIGNUP.test(low(a.innerText)) && /^https?:$/.test(a.protocol),
  );
  return { signup, login: link?.href ?? null };
}

/** A page that signs in on its own (passkey) may be moving on just now. Then the next page is the one to look at. */
async function kindOf(page: Page): Promise<PageKind> {
  let kind: PageKind | null = null;
  await until(async () => (kind = await page.evaluate(pageKind)) !== null, 5_000);
  if (kind === null) throw new LoginStop('failed');
  return kind;
}

/** After the entry's page has loaded: stay on a login page, move from a signup page to its login page, or stop. */
export async function toLoginPage(page: Page, entryUrl: string, timeout: number): Promise<void> {
  const here = await kindOf(page);
  if (!here.signup) return;
  if (here.login === null || !sameSite(entryUrl, here.login)) throw new LoginStop('no_login_form');
  await page.goto(here.login, { waitUntil: 'load', timeout });
  if (!sameSite(entryUrl, page.url())) throw new LoginStop('left_site');
  if ((await kindOf(page)).signup) throw new LoginStop('no_login_form');
}
