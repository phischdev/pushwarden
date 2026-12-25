import { readFile } from 'node:fs/promises';
import { CompactEncrypt, compactDecrypt } from 'jose';
import { find, type Backend } from './backend.ts';
import type { BitwardenItem } from './item.ts';

const key = (base64: string): Uint8Array => {
  const k = Buffer.from(base64, 'base64');
  if (k.length !== 32) throw new Error('vault key must be 32 bytes');
  return k;
};

export const encryptVault = (items: BitwardenItem[], vaultKey: string): Promise<string> =>
  new CompactEncrypt(Buffer.from(JSON.stringify(items))).setProtectedHeader({ alg: 'dir', enc: 'A256GCM' }).encrypt(key(vaultKey));

export async function decryptVault(content: string, vaultKey: string): Promise<BitwardenItem[]> {
  const { plaintext } = await compactDecrypt(content.trim(), key(vaultKey));
  return JSON.parse(Buffer.from(plaintext).toString()) as BitwardenItem[];
}

/** One encrypted JSON file. Read again on every call, so a changed entry needs no restart. */
export function fileBackend(path: string, vaultKey: string): Backend {
  const load = async (): Promise<BitwardenItem[]> => (await decryptVault(await readFile(path, 'utf8'), vaultKey)).map((i) => ({ ...i, id: i.id ?? i.name }));
  return {
    names: async () => (await load()).map((i) => i.name),
    item: async (query) => find(await load(), query),
    refresh: async () => undefined, // always reads the file
  };
}
