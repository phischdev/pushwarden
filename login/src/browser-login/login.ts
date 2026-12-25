import { toLoginPage } from './signup.ts';
import type { BrowserContext } from 'playwright-core';
import type { Secret } from '../shared/secret.ts';
import { Slots } from '../shared/slots.ts';
import { connect, endpoint } from './browsers.ts';
import { codeLogin, codesUsable } from './code.ts';
import { handover } from './handover.ts';
import { Limiter } from './limiter.ts';
import { passkeyLogin } from './passkey.ts';
import { passwordLogin } from './password.ts';
import { dismissDialogs, MainDocument, sameSite, settled, Traffic } from './site.ts';
import { LoginStop, type Status } from './status.ts';
import type { StoreClient } from './store-client.ts';
import type { Trace } from '../shared/trace.ts';

const LOAD_MS = 20_000;
const DEADLINE_MS = 150_000;
const PARALLEL = 2; // across all entries: every login opens tabs and a process of its own

export interface LoginOptions {
  store: StoreClient;
  /** Our own Chromium. Agents must have no network path to it. */
  ownBrowser: string;
  /** Which browser belongs to which agent: proven id at Airlock to CDP address. */
  agentBrowsers: Record<string, string>;
}

export class LoginService {
  private readonly limiter = new Limiter();
  private readonly slots = new Slots(PARALLEL);
  private readonly o: LoginOptions;
  constructor(options: LoginOptions) {
    this.o = options;
  }

  /** The CDP address of the agent's browser, if one answers there. */
  private async browserOf(agent: string): Promise<string> {
    const address = Object.hasOwn(this.o.agentBrowsers, agent) ? this.o.agentBrowsers[agent] : undefined;
    if (address === undefined) throw new LoginStop('no_browser_for_agent');
    await endpoint(address).catch(() => {
      throw new LoginStop('no_browser_for_agent');
    });
    return address;
  }

  /**
   * Name and website of the one entry that matches, for the login call. Nobody is asked for this. It also says early
   * what would make an approval pointless: no browser, or an entry that is paused.
   */
  async find(query: string, agent: string, signal: AbortSignal, trace: Trace = {}): Promise<{ entry: string; website: string }> {
    await this.browserOf(agent);
    const ref = await this.o.store.resolve(query, signal, trace);
    if (this.limiter.paused(ref.entry_id)) throw new LoginStop('paused_after_failures');
    return { entry: ref.name, website: ref.origin };
  }

  /** Runs after the approval. Entry and website are what the user saw; anything else in the vault ends the login. */
  async login(entry: string, website: string, agent: string, receipt: string | null, signal: AbortSignal, trace: Trace = {}): Promise<Status> {
    if (receipt === null) return 'not_approved'; // a fixed allow in Airlock's configuration is no approval
    let agentBrowser: string;
    let secret: Secret;
    let key: string;
    try {
      agentBrowser = await this.browserOf(agent);
      const ref = await this.o.store.resolve(entry, signal, trace);
      if (ref.name !== entry || ref.origin !== website) return 'entry_changed';
      key = ref.entry_id;
      if (this.limiter.paused(key)) return 'paused_after_failures';
      secret = await this.o.store.get(ref, receipt, agent, signal, trace);
    } catch (error) {
      return error instanceof LoginStop ? error.status : 'failed';
    }
    const attempt = async (): Promise<Status> => {
      if (signal.aborted) return 'failed';
      if (this.limiter.paused(key)) return 'paused_after_failures';
      if (!codesUsable(secret)) return 'try_again';
      let sent = false;
      let status: Status;
      try {
        const proven = await this.run(secret, agentBrowser, signal, () => (sent = true));
        status = proven ? 'logged_in' : 'logged_in_unconfirmed';
      } catch (error) {
        status = error instanceof LoginStop ? error.status : 'failed';
      }
      // Only a rejection by the site counts toward the pause; a page without a login form or a timeout is no attempt.
      if (status === 'logged_in') this.limiter.verified(key);
      else if (sent && status === 'wrong_credentials') this.limiter.unverified(key);
      // The password may have been changed a minute ago. A new try only for a new version, never the same one again.
      if (status === 'wrong_credentials' && !signal.aborted && (await this.o.store.changed(secret, signal, trace).catch(() => false))) return 'try_again';
      return status;
    };
    return this.limiter.serial(key, () => this.slots.run(attempt));
  }

  /** Fresh, isolated browser contexts per login: nothing from before can interfere, nothing is left behind. */
  private async run(secret: Secret, agentBrowser: string, caller: AbortSignal, sent: () => void): Promise<boolean> {
    const signal = AbortSignal.any([caller, AbortSignal.timeout(DEADLINE_MS)]);
    const own = await connect(this.o.ownBrowser);
    const contexts: BrowserContext[] = [];
    // Closing the contexts makes every pending step fail at once.
    const close = async (): Promise<void> => void (await Promise.allSettled(contexts.map((c) => c.close())));
    const onAbort = (): void => void close();
    signal.addEventListener('abort', onAbort);
    try {
      const context = await own.newContext({ acceptDownloads: false });
      contexts.push(context);
      const stranger = await own.newContext({ acceptDownloads: false });
      contexts.push(stranger);
      signal.throwIfAborted();
      const page = await context.newPage();
      page.setDefaultTimeout(LOAD_MS);
      dismissDialogs(page);
      const main = new MainDocument(page);
      const traffic = new Traffic(page, secret.url);
      const open = async (): Promise<void> => {
        await page.goto(secret.url, { waitUntil: 'load', timeout: LOAD_MS });
        main.assertOk();
        if (!sameSite(secret.url, page.url())) throw new LoginStop('left_site');
        await toLoginPage(page, secret.url, LOAD_MS); // never a signup form
      };
      const viaPasskey = secret.passkey !== undefined && (await passkeyLogin(page, secret.passkey, open, traffic, sent)) === 'done';
      if (!viaPasskey) {
        await open();
        await passwordLogin(page, secret, sent);
      }
      const state = await settled(page, traffic, 20_000);
      main.assertOk();
      if (state.password) throw new LoginStop('wrong_credentials');
      if (state.code) await codeLogin(page, secret, traffic);
      main.assertOk();
      signal.throwIfAborted();
      return await handover(context, stranger, page, secret.url, agentBrowser, signal);
    } finally {
      signal.removeEventListener('abort', onAbort);
      await close();
      await own.close().catch(() => undefined);
    }
  }
}
