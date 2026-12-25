/**
 * Everything an agent can ever get back. Fixed words only: a page's own error text would be a way to inject
 * instructions into the agent, and details of an entry are none of its business.
 */
export type Status =
  | 'logged_in'
  /** The session was handed over, but the page looks the same without them. The agent has to look for itself. */
  | 'logged_in_unconfirmed'
  | 'wrong_credentials'
  | 'otp_rejected'
  | 'passkey_rejected'
  | 'needs_human_sso'
  | 'needs_human_passkey'
  | 'needs_human_captcha'
  | 'needs_human_code'
  | 'needs_human_other'
  | 'left_site'
  | 'no_login_form'
  | 'site_error'
  | 'session_not_transferable'
  | 'not_approved'
  /** The gateway did not answer, so nobody decided anything. */
  | 'gateway_unavailable'
  | 'entry_unavailable'
  /** Name and website are not, or no longer, exactly those of one entry: call find again. */
  | 'entry_changed'
  /** The store could not read its vault. */
  | 'store_error'
  /** The user has to connect Bitwarden (again). */
  | 'store_needs_setup'
  | 'paused_after_failures'
  /** Waited too long behind another login of the same entry, or the entry has changed since: call again. */
  | 'try_again'
  | 'no_browser_for_agent'
  | 'failed';

/** Ends a login with a status. */
export class LoginStop extends Error {
  readonly status: Status;
  constructor(status: Status) {
    super(status);
    this.status = status;
  }
}
