import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { Slots } from '../src/shared/slots.ts';

test('never more than two at once, and a failure frees its slot', async () => {
  const slots = new Slots(2);
  let now = 0;
  let most = 0;
  const task = (fail: boolean) => async (): Promise<void> => {
    most = Math.max(most, ++now);
    await setTimeout(5);
    now -= 1;
    if (fail) throw new Error('x');
  };
  const results = await Promise.allSettled([true, false, true, false, false, true].map((f) => slots.run(task(f))));
  assert.equal(most, 2);
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 3);
  await slots.run(task(false));
});
