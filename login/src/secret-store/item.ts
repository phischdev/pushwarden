import { Secret as OtpSecret, TOTP, URI } from 'otpauth';
import type { EntryRef, Passkey, Secret, TotpCode } from '../shared/secret.ts';

/** The fields we use from `bw get item`. */
export interface BitwardenItem {
  id: string;
  name: string;
  login?: {
    uris?: { uri: string | null; match?: number | null }[] | null;
    username?: string | null;
    password?: string | null;
    totp?: string | null;
    fido2Credentials?: Fido2Credential[] | null;
  } | null;
}

export interface Fido2Credential {
  credentialId: string;
  keyAlgorithm: string;
  keyCurve: string;
  keyValue: string;
  rpId: string;
  userHandle?: string | null;
  counter: string;
}

/** Codes for now and the next window. Accepts what Bitwarden accepts: a base32 seed or an otpauth:// URI. */
export function totpCodes(seed: string, now = Date.now()): TotpCode[] {
  const parsed = seed.startsWith('otpauth://') ? URI.parse(seed) : new TOTP({ secret: OtpSecret.fromBase32(seed.replace(/[\s-]/g, '')) });
  if (!(parsed instanceof TOTP)) throw new Error('only time-based codes are supported');
  const step = parsed.period * 1000;
  const start = Math.floor(now / step) * step;
  return [start, start + step].map((from) => ({ code: parsed.generate({ timestamp: from }), from, until: from + step }));
}

/** Bitwarden stores credential ids as a GUID or as "b64." plus base64url; keys and handles are base64url. */
export function credentialId(encoded: string): Buffer {
  if (encoded.startsWith('b64.')) return Buffer.from(encoded.slice(4), 'base64url');
  const hex = encoded.replaceAll('-', '');
  if (!/^[0-9a-f]{32}$/i.test(hex)) throw new Error('invalid credential id');
  return Buffer.from(hex, 'hex');
}

function passkey(c: Fido2Credential): Passkey | undefined {
  // A real signature counter would have to be written back after every login; Bitwarden creates passkeys with 0.
  if (c.keyAlgorithm !== 'ECDSA' || c.keyCurve !== 'P-256' || Number(c.counter) !== 0 || !c.userHandle) return undefined;
  return {
    credentialId: credentialId(c.credentialId).toString('base64'),
    rpId: c.rpId,
    privateKey: Buffer.from(c.keyValue, 'base64url').toString('base64'),
    userHandle: Buffer.from(c.userHandle, 'base64url').toString('base64'),
  };
}

export class UnusableEntry extends Error {}

const REGEX = 4;
const NEVER = 5;

/** The first address one can open. Bitwarden also stores patterns, app ids and bare names like github.com. */
const address = (item: BitwardenItem): string => {
  for (const { uri, match } of item.login?.uris ?? []) {
    if (!uri || match === REGEX || match === NEVER) continue;
    const url = /^[a-z0-9.-]+\.[a-z]{2,}([/?#].*)?$/i.test(uri) ? `https://${uri}` : uri;
    if (url.startsWith('https://') && URL.canParse(url)) return url;
  }
  throw new UnusableEntry('entry has no https address');
};

/** Without a usable seed the login still works up to the code, and then says needs_human_code. */
const codes = (seed: string, now: number): { totp?: TotpCode[] } => {
  try {
    return { totp: totpCodes(seed, now) };
  } catch {
    return {};
  }
};

export const refOf = (item: BitwardenItem): EntryRef => ({ entry_id: item.id, name: item.name, origin: new URL(address(item)).origin });

export function toSecret(item: BitwardenItem, now = Date.now()): Omit<Secret, 'version'> {
  const url = address(item);
  const login = item.login!; // address() looked into it
  const key = login.fido2Credentials?.map(passkey).find((p) => p !== undefined);
  return {
    entry: item.name,
    url,
    ...(login.username ? { username: login.username } : {}),
    ...(login.password ? { password: login.password } : {}),
    ...(login.totp ? codes(login.totp, now) : {}),
    ...(key ? { passkey: key } : {}),
  };
}
