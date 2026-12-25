import { performLogin } from 'autologin-mcp/dist/login/engine.js';
import { parseRootUrl } from 'autologin-mcp/dist/store/match.js';
import type { Page } from 'playwright-core';
import type { Secret } from '../shared/secret.ts';
import { insertInto } from './inpage.ts';
import { adaptPage } from './page-adapter.ts';
import { sameSite } from './site.ts';
import { LoginStop } from './status.ts';

const TIMING = { detectTimeoutMs: 6_000, verifyTimeoutMs: 10_000, pollMs: 150, earlyFailAfterMs: 1_000 };

/** Username and password through autologin-mcp. `sent` is called before the password is typed. */
export async function passwordLogin(page: Page, secret: Secret, sent: () => void): Promise<void> {
  const { username, password } = secret;
  if (!username || !password) throw new LoginStop('needs_human_other');
  const parsed = parseRootUrl(secret.url);
  if (!parsed.ok) throw new LoginStop('entry_unavailable');
  const adapted = adaptPage(page);
  const guarded = {
    ...adapted,
    // The library checks the site through url(). Anything our stricter rule rejects looks like a foreign page to it.
    url: () => (sameSite(secret.url, adapted.url()) ? adapted.url() : 'about:blank'),
    insertText: async (text: string) => {
      if (text === password) sent();
      // First the field, then the address: the handle belongs to one document and fails once the page is replaced.
      const field = await page.$('[data-autologin-mcp]:focus');
      const origin = new URL(page.url()).origin;
      if (!sameSite(secret.url, origin)) throw new LoginStop('left_site');
      if (field === null || !(await field.evaluate(insertInto, { text, origin }))) throw new LoginStop('failed');
    },
  };
  const result = await performLogin(
    guarded,
    {
      name: 'entry',
      key: 'ENTRY',
      url: parsed.normalized,
      // The library accepts an added "www." but not a dropped one; sameSite above is the rule that counts.
      root: { ...parsed.root, host: parsed.root.host.replace(/^www\./, '') },
      username,
      password,
      autoLogin: null,
      selectors: {},
      problems: [],
    },
    TIMING,
  );
  switch (result.status) {
    case 'success':
      return;
    case 'needs_human':
      if (result.reason === 'mfa_required') return; // the caller looks at the page again and finds the field
      if (result.reason === 'left_profile_site') throw new LoginStop('left_site');
      if (result.reason === 'sso') throw new LoginStop('needs_human_sso');
      if (result.reason === 'passkey') throw new LoginStop('needs_human_passkey');
      if (result.reason === 'captcha') throw new LoginStop('needs_human_captcha');
      throw new LoginStop('needs_human_other');
    case 'failed':
      throw new LoginStop('wrong_credentials');
    case 'no_login_form':
      throw new LoginStop('no_login_form');
    default:
      throw new LoginStop('failed');
  }
}
