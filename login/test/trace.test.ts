import assert from 'node:assert/strict';
import { test } from 'node:test';
import { traceOf } from '../src/shared/trace.ts';

const good = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';

test('traceOf passes a well-formed traceparent on unchanged', () => {
  assert.deepEqual(traceOf({ traceparent: good, 'dev.airlock/receipt': 'x' }), { traceparent: good });
});

test('traceOf sends nothing for a missing or malformed value', () => {
  assert.deepEqual(traceOf(undefined), {});
  assert.deepEqual(traceOf({}), {});
  assert.deepEqual(traceOf({ traceparent: 42 }), {});
  assert.deepEqual(traceOf({ traceparent: good.toUpperCase() }), {});
  assert.deepEqual(traceOf({ traceparent: `${good}\nx` }), {});
  assert.deepEqual(traceOf({ traceparent: '00-short-00f067aa0ba902b7-01' }), {});
});
