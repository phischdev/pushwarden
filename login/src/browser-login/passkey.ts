import type { Page } from 'playwright-core';
import type { Passkey } from '../shared/secret.ts';
import { inspect } from './inpage.ts';
import { settled, until, type Traffic } from './site.ts';
import { LoginStop } from './status.ts';

/**
 * Signs in with the passkey from the store. Chromium's virtual authenticator holds exactly this one key, only for this
 * page, and answers without a person: the approval in Warden takes that place. The browser itself ties the key to its
 * rpId, so a foreign page cannot use it.
 */
export async function passkeyLogin(page: Page, passkey: Passkey, open: () => Promise<void>, traffic: Traffic, sent: () => void): Promise<'done' | 'not_offered'> {
  const cdp = await page.context().newCDPSession(page);
  let asserted = false;
  cdp.on('WebAuthn.credentialAsserted', () => {
    asserted = true;
    sent();
  });
  await cdp.send('WebAuthn.enable', { enableUI: false });
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      ctap2Version: 'ctap2_1',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
      // Bitwarden's passkeys are synced ones; sites may check that these flags never change.
      defaultBackupEligibility: true,
      defaultBackupState: true,
    },
  });
  try {
    await cdp.send('WebAuthn.addCredential', {
      authenticatorId,
      credential: {
        credentialId: passkey.credentialId,
        isResidentCredential: true,
        rpId: passkey.rpId,
        privateKey: passkey.privateKey,
        userHandle: passkey.userHandle,
        signCount: -1,
      },
    });
    await open();
    // Some pages ask on their own (conditional UI), the others need the button.
    if (!(await until(async () => asserted, 1_500))) {
      if (!(await until(async () => (await page.evaluate(inspect)).passkeyButton, 3_000))) return 'not_offered';
      await page.click('[data-warden-passkey]', { force: true, timeout: 3_000 }).catch(() => undefined);
      if (!(await until(async () => asserted, 8_000))) return 'not_offered';
    }
    // The key was used. If the page still offers the same login, the site did not accept it.
    const state = await settled(page, traffic, 20_000);
    if (state.password || state.passkeyButton) throw new LoginStop('passkey_rejected');
    return 'done';
  } finally {
    await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId }).catch(() => undefined);
    await cdp.detach().catch(() => undefined);
  }
}
