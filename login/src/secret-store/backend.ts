import type { BitwardenItem } from './item.ts';

/**
 * The replaceable part. Items use the shape of `bw get item`, so a Bitwarden CLI backend needs no mapping of its own.
 * `item` looks up the way Bitwarden's CLI does (see find below); `null` means unknown, several hits are an error, never
 * a guess.
 */
export interface Backend {
  names(): Promise<string[]>;
  item(query: string): Promise<BitwardenItem | null>;
  /** Fetch the latest state from wherever the entries live, now. May fail; the last known state stays usable. */
  refresh(): Promise<void>;
}

export class AmbiguousEntry extends Error {}

/** The account is not connected, or no longer: after a new master password Bitwarden logs every client out. */
export class NeedsSetup extends Error {}

/**
 * Two ways to ask, both taken from Bitwarden's CLI:
 *   a URL with http(s)://   the entries that autofill on that page     (bw list items --url)
 *   anything else           a search term, as in `bw get password x`   (bw list items --search): each word, ignoring
 *                           case, somewhere in the name, the username or the host name of a website
 */
export function siteOf(query: string): URL | null {
  const q = query.trim();
  if (!/^https?:\/\//i.test(q)) return null;
  try {
    return new URL(q);
  } catch {
    return null;
  }
}

/**
 * Of several hits, the one whose name is the query, ignoring case, wins. Bitwarden's CLI would refuse here; without
 * this rule "GitHub" could never be told apart from "GitHub old".
 */
export function one(hits: BitwardenItem[], query: string): BitwardenItem | null {
  if (hits.length <= 1) return hits[0] ?? null;
  const q = query.trim().toLowerCase();
  const named = hits.filter((i) => i.name.toLowerCase() === q);
  if (named.length === 1) return named[0]!;
  throw new AmbiguousEntry();
}

const hostOf = (uri: string): string | null => {
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:/i.test(uri) ? uri : `https://${uri}`).hostname.toLowerCase();
  } catch {
    return null;
  }
};
const hosts = (item: BitwardenItem): string[] =>
  (item.login?.uris ?? []).flatMap((u) => (u.uri ? [hostOf(u.uri)] : [])).filter((h): h is string => h !== null);

/** The CLI's basic search, for connectors without the CLI. Notes are not searched: no connector keeps them. */
export function search(items: BitwardenItem[], query: string): BitwardenItem[] {
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return items.filter((i) => words.every((w) => [i.name, i.login?.username ?? '', ...hosts(i)].some((t) => t.toLowerCase().includes(w))));
}

/**
 * Bitwarden's default match "base domain", simplified: same host, or the same last two labels. Wrong for suffixes like
 * co.uk; only connectors without the CLI use it, the Bitwarden connector asks the CLI.
 */
export function forSite(items: BitwardenItem[], site: URL): BitwardenItem[] {
  const base = (h: string): string => h.split('.').slice(-2).join('.');
  const host = site.hostname.toLowerCase();
  return items.filter((i) => hosts(i).some((h) => h === host || base(h) === base(host)));
}

/** Lookup for connectors that hold all entries themselves. */
export function find(items: BitwardenItem[], query: string): BitwardenItem | null {
  const site = siteOf(query);
  return one(site ? forSite(items, site) : search(items, query), query);
}
