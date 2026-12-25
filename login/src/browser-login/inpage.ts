/*
 * These functions are serialized and run inside the page: no imports, no references to module scope.
 */

export interface PageState {
  complete: boolean;
  password: boolean;
  code: boolean;
  passkeyButton: boolean;
}

/** What the page still asks for. Tags the one-time-code field, its button and the passkey button for the next step. */
export function inspect(): PageState {
  const visible = (el: Element): boolean => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
  };
  const tag = (name: string, el: Element | undefined): void => {
    document.querySelectorAll(`[${name}]`).forEach((old) => old.removeAttribute(name));
    el?.setAttribute(name, '');
  };
  const fields = [...document.querySelectorAll('input')].filter((el) => visible(el) && !el.disabled && !el.readOnly);
  const typed = fields.filter((el) => !['checkbox', 'radio', 'submit', 'button', 'image', 'reset', 'password', 'search'].includes(el.type));

  const CODE = /(^|[[_-])(otp|totp|mfa|2fa|two[-_]?factor|one[-_]?time[-_]?(code|password)|verification[-_]?code)([\]_-]|$)|(otp|totp|mfa|2fa|two[-_]?factor)[-_]?(code|token|attempt|input)/i;
  const PLAIN = /^(code|token|pin|passcode)$/i;
  const named = (el: HTMLInputElement): boolean =>
    (el.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/).includes('one-time-code') || [el.name, el.id].some((w) => CODE.test(w));
  // A bare "code" could be a voucher field, so it only counts when the page asks for nothing else.
  const code = typed.find(named) ?? (typed.length === 1 && [typed[0]!.name, typed[0]!.id].some((w) => PLAIN.test(w)) ? typed[0] : undefined);
  tag('data-warden-code', code);
  const buttons = [...document.querySelectorAll<HTMLElement>('button, a, [role="button"], input[type="button"], input[type="submit"]')].filter(visible);
  const label = (el: HTMLElement): string => (el instanceof HTMLInputElement ? el.value : (el.textContent ?? '')).trim();
  const SEND = /^(ok|verify|confirm|continue|submit|next|log ?in|sign ?in|best(ä|ae)tigen|pr(ü|ue)fen|weiter|anmelden|einloggen|absenden)\b/i;
  const after = (el: HTMLElement): boolean => code !== undefined && (code.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
  tag('data-warden-send', buttons.find((el) => after(el) && SEND.test(label(el))));

  const PASSKEY = /passkey|passschl(ü|ue)ssel|security key|sicherheitsschl(ü|ue)ssel|face id|touch id|windows hello/i;
  // Buttons that add or manage passkeys are not logins.
  const OTHER = /add|create|register|manage|remove|learn|what|hinzuf|erstell|einricht|verwalt|entfern|mehr|was ist/i;
  const button = buttons.find((el) => label(el).length <= 80 && PASSKEY.test(label(el)) && !OTHER.test(label(el)));
  tag('data-warden-passkey', button);

  return {
    complete: document.readyState === 'complete',
    password: fields.some((el) => el.type === 'password'),
    code: code !== undefined,
    passkeyButton: button !== undefined,
  };
}

/**
 * Types into exactly this element, checking the origin first and in the same step. Called through an element handle,
 * so it fails once the page was replaced. Strict mode keeps page code from reading the arguments through the call stack.
 * `insertText` makes trusted input events.
 */
export function insertInto(this: void, el: Element, input: { text: string; origin: string }): boolean {
  'use strict';
  const { text, origin } = input;
  if (location.origin !== origin) return false;
  if (document.activeElement !== el) return false;
  // Second line of defence behind signup.ts: never into a field for a new password or next to its confirmation
  if (el instanceof HTMLInputElement && el.type === 'password') {
    const all = [...(el.form ?? document).querySelectorAll('input[type=password]')].filter((p) => (p as HTMLElement).offsetWidth > 0 || (p as HTMLElement).offsetHeight > 0);
    if (el.autocomplete === 'new-password' || all.length >= 2) return false;
  }
  return document.execCommand('insertText', false, text);
}
