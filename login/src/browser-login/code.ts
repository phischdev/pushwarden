import type { Page } from 'playwright-core';
import type { Secret, TotpCode } from '../shared/secret.ts';
import { insertInto } from './inpage.ts';
import { sameSite, settled, sleep, until, type Traffic } from './site.ts';
import { LoginStop } from './status.ts';

const MIN_LEFT_MS = 3_000;
const FIELD = '[data-warden-code]';

/** Last code window used per entry: many sites accept a code only once. */
const used = new Map<string, number>();

/** The code to type now, or the moment from which the next one is valid. `after` is the window already used up. */
export function chooseCode(codes: TotpCode[], now: number, after = -1): { code: string; from: number; waitMs: number } | null {
  for (const c of codes) if (c.from > after && c.until - now >= MIN_LEFT_MS) return { code: c.code, from: c.from, waitMs: Math.max(0, c.from - now) };
  return null;
}

/** Whether the codes we hold still allow a login. They age while a call waits for another login of the same entry. */
export const codesUsable = (secret: Secret): boolean => !secret.totp || chooseCode(secret.totp, Date.now(), used.get(secret.entry)) !== null;

/** Types the second factor. The store only gives out codes, so a login that took too long cannot make new ones. */
export async function codeLogin(page: Page, secret: Secret, traffic: Traffic): Promise<void> {
  const chosen = chooseCode(secret.totp ?? [], Date.now(), used.get(secret.entry));
  if (chosen === null) throw new LoginStop('needs_human_code');
  await sleep(chosen.waitMs);
  used.set(secret.entry, chosen.from);

  const field = await page.$(FIELD);
  if (field === null) throw new LoginStop('needs_human_code');
  await field.focus();
  const origin = new URL(page.url()).origin;
  if (!sameSite(secret.url, origin)) throw new LoginStop('left_site');

  const before = traffic.submissions;
  const single = await field.evaluate((el) => (el as unknown as HTMLInputElement).maxLength !== 1);
  if (single) {
    if (!(await field.evaluate(insertInto, { text: chosen.code, origin }))) throw new LoginStop('failed');
  } else {
    // One box per digit: the page moves the focus on, so each digit checks site and field for itself.
    for (const digit of chosen.code) {
      const box = await page.$('input:focus');
      if (!sameSite(secret.url, page.url())) throw new LoginStop('left_site');
      if (box === null || !(await box.evaluate(insertInto, { text: digit, origin }))) throw new LoginStop('failed');
      await sleep(40);
    }
  }
  // Many pages send the code on the last digit. Sending it twice would use it up, so give them a moment.
  if (!(await until(async () => traffic.submissions > before, 800))) {
    // Without a form Enter does nothing, so prefer the button.
    const button = await page.$('[data-warden-send]');
    await (button ? button.click({ force: true }) : page.keyboard.press('Enter'));
  }
  const state = await settled(page, traffic, 20_000);
  if (state.code || state.password) throw new LoginStop('otp_rejected');
}
