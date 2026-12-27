import assert from 'node:assert/strict';
import test from 'node:test';
import { ApoControlClient } from '../src/api.ts';

for (const [scenario, payload, expectedHeader, expectedResets] of [
  ['restored hub', { min_retained_event_seq: 20, reset_event_seq: 40 }, '40', [40]],
  ['empty restored hub', { min_retained_event_seq: 1, reset_event_seq: 0 }, undefined, [0]],
  ['retention gap', { min_retained_event_seq: 6000 }, '5999', []],
  ['broadcast lag', { last_sent_seq: 40 }, '5000', []],
]) {
  test(`SSE reconnect after ${scenario}`, { timeout: 5000 }, async (t) => {
    const client = new ApoControlClient({ baseUrl: '', token: 'test' });
    const resets = [];
    const headers = [];
    t.mock.method(globalThis, 'fetch', async (_url, options) => {
      headers.push(options.headers['Last-Event-ID']);
      if (headers.length === 1) {
        return new Response(`event: resync_required\ndata: ${JSON.stringify(payload)}\n\n`);
      }
      return new Response(null, { status: 401 });
    });
    await new Promise((resolve) => {
      const stop = client.subscribeEvents({
        initialLastEventId: 5000,
        onEvent() {},
        onStateChange() {},
        onCursorReset: (seq) => resets.push(seq),
        onAuthError: resolve,
      });
      t.after(stop);
    });
    assert.deepEqual(headers, ['5000', expectedHeader]);
    assert.deepEqual(resets, expectedResets);
  });
}
