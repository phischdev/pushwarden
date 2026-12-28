import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { JWK } from 'jose';
import { z } from 'zod';
import { env, jsonFile, log, searchForLog, secretFile } from '../shared/env.ts';
import { callerOf, reply, serveMcp, surviveStrayRejections } from '../shared/mcp-http.ts';
import { receiptOf } from '../shared/receipt.ts';
import { traceOf } from '../shared/trace.ts';
import { assertAddress } from './browsers.ts';
import { LoginService } from './login.ts';
import { LoginStop } from './status.ts';
import { StoreClient } from './store-client.ts';

const ownBrowser = env('OWN_BROWSER');
const agentBrowsers = jsonFile<Record<string, string>>('AGENT_BROWSERS_FILE');
[ownBrowser, ...Object.values(agentBrowsers)].forEach(assertAddress);

const service = new LoginService({
  store: new StoreClient({
    url: env('STORE_URL'),
    provider: env('STORE_PROVIDER'),
    self: env('SELF'),
    token: secretFile('STORE_TOKEN_FILE'),
    privateKey: jsonFile<JWK>('PRIVATE_KEY_FILE'),
  }),
  ownBrowser,
  agentBrowsers,
});

function build(): McpServer {
  const server = new McpServer({ name: 'browser-login', version: '0.1.0' });
  server.registerTool(
    'find',
    {
      description: 'Find the saved login for a website. Returns entry and website, which login needs. No credentials. May wait for an approval.',
      inputSchema: {
        query: z
          .string()
          .min(1)
          .max(200)
          .describe('The URL of the page you want to be logged in on (preferred), or a search term such as the name of the site.'),
      },
    },
    async ({ query }, extra) => {
      const agent = callerOf(extra);
      if (agent === null) return reply('failed', true);
      let status = 'ok';
      try {
        return reply(JSON.stringify(await service.find(query, agent, extra.signal, traceOf(extra._meta))));
      } catch (error) {
        status = error instanceof LoginStop ? error.status : 'failed';
        return reply(status, true);
      } finally {
        log('find', { agent, query: searchForLog(query), status });
      }
    },
  );

  server.registerTool(
    'login',
    {
      description:
        'Log your browser in to a website. Open your browser first and call find for the two arguments. Waits for the approval. Returns a status word. After logged_in, reload the site in your browser; after logged_in_unconfirmed, also check there whether it worked.',
      // Nothing else belongs here: every argument is part of "exactly this login", which the user can allow for good.
      inputSchema: {
        entry: z.string().min(1).max(200).describe('Exactly as find returned it.'),
        website: z
          .string()
          .max(300)
          .regex(/^https:\/\/[^\/\s?#@]+$/)
          .describe('Exactly as find returned it.'),
      },
    },
    async ({ entry, website }, extra) => {
      const agent = callerOf(extra);
      if (agent === null) return reply('failed', true);
      const started = Date.now();
      const status = await service.login(entry, website, agent, receiptOf(extra._meta), extra.signal, traceOf(extra._meta));
      log('login', { agent, entry, website, status, ms: Date.now() - started });
      return reply(status, !status.startsWith('logged_in'));
    },
  );
  return server;
}

surviveStrayRejections();
serveMcp(Number(env('PORT')), secretFile('AIRLOCK_TOKEN_FILE'), build, env('LISTEN'));
