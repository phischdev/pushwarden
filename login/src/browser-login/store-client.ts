import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport, StreamableHTTPError } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import type { JWK } from 'jose';
import { Agent, fetch as undiciFetch } from 'undici';
import { log } from '../shared/env.ts';
import { RECEIPT } from '../shared/receipt.ts';
import type { Trace } from '../shared/trace.ts';
import { findSealed, unseal } from '../shared/seal.ts';
import { z } from 'zod';
import type { EntryRef, Secret } from '../shared/secret.ts';
import { LoginStop } from './status.ts';

// Airlock holds the call until the user decides (up to 24 h). undici's default of 5 minutes would end it early.
const patient = new Agent({ headersTimeout: 0, bodyTimeout: 0 });
const WAIT_MS = 24 * 60 * 60_000 + 60_000;

const refSchema = z.object({ entry_id: z.string(), name: z.string(), origin: z.string() });

/** Ends the wait when the stream with the answer closes, however it closes: the SDK alone would wait on (up to 24 h). */
function watched(response: Response, broken: AbortController): Response {
  if (response.body === null) return response;
  const reader = response.body.getReader();
  const over = (): void => void setTimeout(() => broken.abort(), 1_000); // time for the SDK to read a last answer
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { done, value } = await reader.read();
        if (!done) return controller.enqueue(value);
        over();
        controller.close();
      } catch (error) {
        over();
        controller.error(error);
      }
    },
    cancel: (reason) => reader.cancel(reason),
  });
  return new Response(body, { status: response.status, headers: response.headers });
}

/**
 * Why a call got no answer, or null if the gateway did answer and refused. Fixed words and codes only: the messages can
 * quote what was sent or received.
 */
function outage(error: unknown): string | null {
  if (error instanceof McpError) {
    if (error.code === ErrorCode.ConnectionClosed) return 'connection closed';
    return error.code === ErrorCode.RequestTimeout ? 'connection lost' : null;
  }
  if (error instanceof StreamableHTTPError) return `HTTP ${error.code}`;
  const cause = (error as { cause?: { code?: unknown } } | null)?.cause?.code;
  return typeof cause === 'string' && /^[A-Z_]{1,40}$/.test(cause) ? cause : 'no connection';
}

export interface StoreOptions {
  /** Airlock, as our own agent. */
  url: string;
  token: string;
  /** How Airlock calls the store: get becomes <provider>/get. */
  provider: string;
  /** Our name at Airlock and the private key belonging to it. */
  self: string;
  privateKey: JWK;
}

export class StoreClient {
  private readonly o: StoreOptions;
  constructor(options: StoreOptions) {
    this.o = options;
  }

  async resolve(name: string, signal: AbortSignal, trace: Trace = {}): Promise<EntryRef> {
    const text = await this.call('resolve', { name }, trace, signal); // Airlock puts a tag around it that marks it as untrusted
    try {
      return refSchema.parse(JSON.parse(/\{.*\}/s.exec(text)?.[0] ?? ''));
    } catch {
      throw new LoginStop('failed');
    }
  }

  /** The receipt belongs to the approved login; the store opens the entry of that login and no other. */
  async get(ref: EntryRef, receipt: string, agent: string, signal: AbortSignal, trace: Trace = {}): Promise<Secret> {
    // Airlock refuses a call that asks without a reason. It is not part of the call's fingerprint.
    const reason = { _airlock: { reason: `Login of ${agent}, approved in Warden` } };
    const sealed = findSealed(await this.call('get', { ...ref, ...reason }, { ...trace, [RECEIPT]: receipt }, signal));
    if (sealed === null) throw new LoginStop('failed');
    return unseal(sealed, this.o.self, ref.name, this.o.privateKey);
  }

  /** After a rejected login: is there a newer version of the entry? */
  async changed(secret: Secret, signal: AbortSignal, trace: Trace = {}): Promise<boolean> {
    return (await this.call('refresh', { entry: secret.entry, version: secret.version }, trace, signal)).includes('unchanged') === false;
  }

  private async call(tool: string, args: Record<string, unknown>, meta: Record<string, unknown>, signal: AbortSignal): Promise<string> {
    const broken = new AbortController();
    const client = new Client({ name: this.o.self, version: '0.1.0' });
    const transport = new StreamableHTTPClientTransport(new URL(this.o.url), {
      requestInit: { headers: { Authorization: `Bearer ${this.o.token}` } },
      fetch: (async (url: string | URL, init?: RequestInit) => {
        // The SDK also opens a stream for server messages. We need none, and its failures must not end the call.
        if ((init?.method ?? 'GET') === 'GET') return new Response(null, { status: 405 });
        const response = await undiciFetch(url, { ...(init as object), dispatcher: patient });
        return typeof init?.body === 'string' && init.body.includes('"tools/call"') ? watched(response as unknown as Response, broken) : response;
      }) as unknown as typeof fetch,
    });
    let text: string;
    let failed: boolean;
    try {
      await client.connect(transport as Parameters<Client['connect']>[0]);
      const result = await client.callTool({ name: `${this.o.provider}/${tool}`, arguments: args, _meta: meta }, undefined, { timeout: WAIT_MS, signal: AbortSignal.any([signal, broken.signal]) });
      text = (result.content as { type: string; text?: string }[]).map((c) => c.text ?? '').join('\n');
      failed = result.isError === true;
    } catch (error) {
      if (signal.aborted) throw new LoginStop('failed'); // the agent hung up
      const reason = outage(error);
      if (reason === null) throw new LoginStop('not_approved');
      log('gateway_unavailable', { tool, reason });
      throw new LoginStop('gateway_unavailable');
    } finally {
      await client.close().catch(() => undefined);
    }
    if (!failed) return text;
    const known = /store_needs_setup|store_error|unknown_entry|ambiguous_entry|unusable_entry/.exec(text)?.[0];
    if (known === 'store_needs_setup' || known === 'store_error') throw new LoginStop(known);
    // Denied, blocked or expired: for the agent it is the same
    throw new LoginStop(known === undefined ? 'not_approved' : 'entry_unavailable');
  }
}
