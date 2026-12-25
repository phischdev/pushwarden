import type { Status } from './status.ts';

const WINDOW_MS = 15 * 60_000;
const MAX_REJECTED = 3;

/**
 * What counts as a failed attempt: the site refused what we sent. A page without a login form or a timeout does not
 * count, and neither does a login that went through but could not be confirmed.
 */
const REJECTED: ReadonlySet<Status> = new Set<Status>(['wrong_credentials', 'otp_rejected', 'passkey_rejected']);
export const rejected = (status: Status): boolean => REJECTED.has(status);

/** Pauses an entry after a few rejections, so that a looping agent does not get the account locked. */
export class Limiter {
  private readonly attempts = new Map<string, number[]>();
  private readonly queues = new Map<string, Promise<unknown>>();

  paused(entry: string, now = Date.now()): boolean {
    return this.recent(entry, now).length >= MAX_REJECTED;
  }

  failed(entry: string, now = Date.now()): void {
    this.attempts.set(entry, [...this.recent(entry, now), now]);
  }

  succeeded(entry: string): void {
    this.attempts.delete(entry);
  }

  /** One login per entry at a time, so parallel calls cannot all slip past `paused`. */
  async serial<T>(entry: string, task: () => Promise<T>): Promise<T> {
    const before = this.queues.get(entry) ?? Promise.resolve();
    const run = before.then(task, task);
    const tail = run.then(
      () => undefined,
      () => undefined,
    );
    this.queues.set(entry, tail);
    try {
      return await run;
    } finally {
      if (this.queues.get(entry) === tail) this.queues.delete(entry);
    }
  }

  private recent(entry: string, now: number): number[] {
    return (this.attempts.get(entry) ?? []).filter((t) => now - t < WINDOW_MS);
  }
}
