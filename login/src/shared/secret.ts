/** Names one entry beyond doubt. All of it goes into the request, so a rule ends when an entry is renamed or moves to another site. */
export interface EntryRef {
  entry_id: string;
  name: string;
  origin: string;
}

/** What secret-store hands to one trusted service. It never contains a TOTP seed. */
export interface Secret {
  entry: string;
  /** Opaque; tells secret-store which version of the entry this was. */
  version: string;
  url: string;
  username?: string;
  password?: string;
  /** Codes for the current and the next time window, so a slow login does not run into the change. */
  totp?: TotpCode[];
  passkey?: Passkey;
}

export interface TotpCode {
  code: string;
  from: number;
  until: number;
}

/** Binary fields are standard base64, as Chromium's WebAuthn CDP domain expects them. */
export interface Passkey {
  credentialId: string;
  rpId: string;
  /** PKCS#8, ECDSA P-256 */
  privateKey: string;
  userHandle: string;
}
