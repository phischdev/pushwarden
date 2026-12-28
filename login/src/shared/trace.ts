/**
 * The call chain (docs/patches.md, patch/call-chain; W3C Trace Context in _meta as MCP SEP-414 has it).
 *
 *   Airlock -> browser-login   TRACEPARENT   names the agent's find or login call
 *   browser-login -> Airlock   TRACEPARENT   the same value, unchanged, with every follow-up call (resolve, get, refresh)
 *
 * Airlock files the follow-up calls as sub-steps of the agent's call in its log. It grants no rights: secrets/get still
 * needs the receipt. A missing or malformed value is simply not sent on; everything else works as before.
 */
export const TRACEPARENT = 'traceparent';
export type Trace = Record<string, string>;

const form = /^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/;

/** The _meta to send on with each follow-up call: the caller's traceparent, or nothing. */
export function traceOf(meta: Record<string, unknown> | undefined): Trace {
  const value = meta?.[TRACEPARENT];
  return typeof value === 'string' && form.test(value) ? { [TRACEPARENT]: value } : {};
}
