const WINDOW_MS = 15 * 60_000;
const MAX_UNVERIFIED = 3;

/**
 * Stops after a few logins that sent credentials but did not end in a confirmed session. Counting everything
 * unconfirmed, not only clear rejections, keeps a looping agent from locking the account on sites we cannot read.
 */
export class Limiter {
  private readonly attempts = new Map<string, number[]>();
  private readonly queues = new Map<string, Promise<unknown>>();

  paused(entry: string, now = Date.now()): boolean {
    return this.recent(entry, now).length >= MAX_UNVERIFIED;
  }

  unverified(entry: string, now = Date.now()): void {
    this.attempts.set(entry, [...this.recent(entry, now), now]);
  }

  verified(entry: string): void {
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
