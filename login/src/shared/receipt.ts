/**
 * The receipt: how the store knows that the user approved exactly this login (approval_receipt on the provider, docs/patches.md).
 *
 *   Airlock -> browser-login   RECEIPT      a random id, only if the login was approved or covered by a rule in Warden
 *   browser-login -> Airlock   RECEIPT      the same id with secrets/get; valid once and while that login runs
 *   Airlock -> secret-store    APPROVED_CALL   which call that was, from Airlock's own memory
 *
 * Airlock drops both keys when a caller sets them, except the id it redeems. So APPROVED_CALL is as trustworthy as
 * authenticatedAgentId, and browser-login cannot open an entry nobody asked for.
 */
import { z } from 'zod';

export const RECEIPT = 'dev.airlock/receipt';
export const APPROVED_CALL = 'dev.airlock/approvedCall';
type Meta = Record<string, unknown> | undefined;

export function receiptOf(meta: Meta): string | null {
  const id = meta?.[RECEIPT];
  return typeof id === 'string' && id !== '' ? id : null;
}

const covered = z.object({ agent: z.string().min(1), tool: z.string(), args: z.object({ entry: z.string(), website: z.string() }) });

/** The agent whose approved login covers reading this entry, or null. Name and website must be the approved ones. */
export function coveredAgent(meta: Meta, loginTool: string, name: string, origin: string): string | null {
  const c = covered.safeParse(meta?.[APPROVED_CALL]);
  if (!c.success || c.data.tool !== loginTool) return null;
  return c.data.args.entry === name && c.data.args.website === origin ? c.data.agent : null;
}
