import { createHmac, randomBytes } from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { JWK } from 'jose';
import { z } from 'zod';
import { env, jsonFile, log, searchForLog, secretFile } from '../shared/env.ts';
import { callerOf, reply, serveMcp, surviveStrayRejections } from '../shared/mcp-http.ts';
import { coveredAgent } from '../shared/receipt.ts';
import { seal } from '../shared/seal.ts';
import { AmbiguousEntry, NeedsSetup, type Backend } from './backend.ts';
import { bitwardenBackend } from './backend-bitwarden.ts';
import { fileBackend } from './backend-file.ts';
import { refOf, toSecret, UnusableEntry, type BitwardenItem } from './item.ts';

/** Which services may receive secrets, and their public keys. From our configuration, never from a request. */
const recipients = jsonFile<Record<string, JWK>>('RECIPIENTS_FILE');
const backends: Record<string, () => Backend> = {
  file: () => fileBackend(env('VAULT_FILE'), secretFile('VAULT_KEY_FILE')),
  bitwarden: () => bitwardenBackend({ sessionFile: env('SESSION_FILE'), dataFile: env('BW_DATA'), env: process.env }),
};
const create = backends[env('BACKEND')];
if (create === undefined) throw new Error('BACKEND must be file or bitwarden');
const backend = create();

/** Airlock's name of the login tool. Only an approved call to it opens an entry. */
const loginTool = env('LOGIN_TOOL');

const MAX_HITS = 20;

/** Tells two versions of an entry apart without saying anything about it: the key lives as long as this process. */
const versionKey = randomBytes(32);
const versionOf = (item: BitwardenItem | null): string => createHmac('sha256', versionKey).update(JSON.stringify(item)).digest('base64url').slice(0, 16);

function build(): McpServer {
  const server = new McpServer({ name: 'secret-store', version: '0.1.0' });

  server.registerTool(
    'search',
    { description: 'Find login entries by name. Returns names only.', inputSchema: { query: z.string().min(2).max(100) } },
    async ({ query }, extra) => {
      const agent = callerOf(extra) ?? 'unknown';
      try {
        const q = query.toLowerCase();
        const hits = (await backend.names()).filter((n) => n.toLowerCase().includes(q)).slice(0, MAX_HITS);
        log('search', { agent, hits: hits.length });
        return reply(hits.length > 0 ? hits.join('\n') : 'no match');
      } catch (error) {
        const status = error instanceof NeedsSetup ? 'store_needs_setup' : 'store_error';
        log('search', { agent, status }); // never the message: it can quote paths or content
        return reply(status, true);
      }
    },
  );

  const isRecipient = (caller: string | null): caller is string => caller !== null && Object.hasOwn(recipients, caller);
  const statusOf = (error: unknown): string =>
    error instanceof NeedsSetup ? 'store_needs_setup' : error instanceof AmbiguousEntry ? 'ambiguous_entry' : error instanceof UnusableEntry ? 'unusable_entry' : 'store_error';

  server.registerTool(
    'resolve',
    { description: 'For services: id, name and website of one entry, to ask for exactly that one. No credentials.', inputSchema: { name: z.string().min(1).max(200) } },
    async ({ name }, extra) => {
      const caller = callerOf(extra);
      if (!isRecipient(caller)) return reply('not_a_recipient', true);
      let status = 'ok';
      try {
        const item = await backend.item(name);
        if (item !== null) return reply(JSON.stringify(refOf(item)));
        status = 'unknown_entry';
      } catch (error) {
        status = statusOf(error);
      } finally {
        log('resolve', { agent: caller, name: searchForLog(name), status });
      }
      return reply(status, true);
    },
  );

  server.registerTool(
    'get',
    {
      description: 'Sealed credentials of one entry, readable only by the calling service.',
      // From resolve. Name and website must be those of the approved login (receipt.ts).
      inputSchema: { entry_id: z.string().min(1).max(200), name: z.string().min(1).max(200), origin: z.string().min(1).max(300) },
    },
    async ({ entry_id, name, origin }, extra) => {
      const caller = callerOf(extra);
      const agent = coveredAgent(extra._meta, loginTool, name, origin);
      const done = (status: string) => log('get', { agent: caller ?? 'unknown', on_behalf_of: agent ?? 'nobody', name, status });
      // Second lock behind Airlock's policy: without a configured key there is nothing to seal to.
      if (!isRecipient(caller)) {
        done('not_a_recipient');
        return reply('not_a_recipient', true);
      }
      // Third lock: whatever Airlock's policy says, no entry without a login that the user approved for it
      if (agent === null) {
        done('not_covered');
        return reply('not_covered', true);
      }
      try {
        const item = await backend.item(name);
        const ref = item === null ? null : refOf(item);
        // What was approved must still be what it says
        if (item === null || ref?.entry_id !== entry_id || ref.origin !== origin) {
          done('unknown_entry');
          return reply('unknown_entry', true);
        }
        const sealed = await seal({ ...toSecret(item), version: versionOf(item) }, caller, recipients[caller]!);
        done('sealed');
        return reply(sealed);
      } catch (error) {
        const status = statusOf(error);
        done(status);
        return reply(status, true);
      }
    },
  );

  server.registerTool(
    'refresh',
    {
      description: 'For services: fetch the latest state after a rejected login. Says only whether the entry changed since that version.',
      inputSchema: { entry: z.string().min(1).max(200), version: z.string().min(1).max(64) },
    },
    async ({ entry, version }, extra) => {
      const caller = callerOf(extra);
      if (!isRecipient(caller)) return reply('not_a_recipient', true);
      let status = 'unchanged';
      try {
        await backend.refresh();
        if (versionOf(await backend.item(entry)) !== version) status = 'changed';
      } catch {
        status = 'store_error';
      }
      log('refresh', { agent: caller, entry, status });
      return reply(status, status === 'store_error');
    },
  );
  return server;
}

surviveStrayRejections();
serveMcp(Number(env('PORT')), secretFile('AIRLOCK_TOKEN_FILE'), build);
