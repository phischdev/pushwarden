// What autologin-mcp needs from a page. It ships this for Puppeteer (dist/browser/adapter.js); this is the same for
// Playwright. `force` clicks like Puppeteer does: in the middle of the element, without waiting for overlays to go.
import { autologinInpage } from 'autologin-mcp/dist/inpage.js';
import type { PageLike } from 'autologin-mcp/dist/login/engine.js';
import type { Page } from 'playwright-core';

export function adaptPage(page: Page): PageLike {
  return {
    url: () => page.url(),
    // As source text, because Playwright passes a function one argument and this one takes two
    run: (action, arg) => page.evaluate(`(${autologinInpage.toString()})(${JSON.stringify(action)}, ${JSON.stringify(arg)})`),
    element: async (selector) => {
      const handle = await page.$(selector);
      return handle === null ? null : { focus: () => handle.focus(), click: () => handle.click({ force: true }) };
    },
    insertText: (text) => page.keyboard.insertText(text),
    press: (key) => page.keyboard.press(key),
    bringToFront: () => page.bringToFront(),
  };
}
