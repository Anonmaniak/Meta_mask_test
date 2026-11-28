import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ScopedSendQueue } from '../src/services/messageQueue.ts';
import { mergeLocalEntries, type LocalEntryLike } from '../src/services/chatSync.ts';
import { resilientFetch } from '../src/services/resilientFetch.ts';

describe('ScopedSendQueue: sequential per-conversation FIFO messaging', () => {
  it('executes messages in the same scope strictly one-by-one in enqueue order', async () => {
    const q = new ScopedSendQueue();
    const events: string[] = [];
    let activeInScope = 0;
    let maxConcurrent = 0;

    const makeTask = (label: string, ms: number) => async () => {
      activeInScope += 1;
      maxConcurrent = Math.max(maxConcurrent, activeInScope);
      events.push(`run:${label}`);
      await new Promise((r) => setTimeout(r, ms));
      events.push(`done:${label}`);
      activeInScope -= 1;
      return label;
    };

    assert.equal(q.pendingCount('public_room'), 0);
    const p1 = q.enqueue('public_room', makeTask('m1', 20), { onStart: () => events.push('start:m1') });
    assert.equal(q.pendingCount('public_room'), 1);
    const p2 = q.enqueue('public_room', makeTask('m2', 5), { onStart: () => events.push('start:m2') });
    assert.equal(q.pendingCount('public_room'), 2);
    const p3 = q.enqueue('public_room', makeTask('m3', 5), { onStart: () => events.push('start:m3') });
    assert.equal(q.pendingCount('public_room'), 3);

    assert.deepEqual(await Promise.all([p1, p2, p3]), ['m1', 'm2', 'm3']);
    assert.equal(maxConcurrent, 1);
    assert.deepEqual(events, [
      'start:m1', 'run:m1', 'done:m1',
      'start:m2', 'run:m2', 'done:m2',
      'start:m3', 'run:m3', 'done:m3',
    ]);
    assert.equal(q.pendingCount('public_room'), 0);
  });

  it('continues draining subsequent messages after a failure in the same scope', async () => {
    const q = new ScopedSendQueue();
    const order: string[] = [];

    const p1 = q.enqueue('dm|alice', async () => {
      order.push('m1');
      throw new Error('transient error');
    });
    const p2 = q.enqueue('dm|alice', async () => {
      order.push('m2');
      return 'ok';
    });

    await assert.rejects(p1, /transient error/);
    assert.equal(await p2, 'ok');
    assert.deepEqual(order, ['m1', 'm2']);
    assert.equal(q.pendingCount('dm|alice'), 0);
  });

  it('runs different conversation scopes concurrently without blocking each other', async () => {
    const q = new ScopedSendQueue();
    let releaseSlow!: () => void;
    const slowGate = new Promise<void>((resolve) => {
      releaseSlow = resolve;
    });

    const slow = q.enqueue('groups|g1', () => slowGate);
    const fast = q.enqueue('dm|bob', async () => 'fast-done');

    assert.equal(await fast, 'fast-done');
    assert.equal(q.pendingCount('groups|g1'), 1);
    releaseSlow();
    await slow;
    assert.equal(q.pendingCount('groups|g1'), 0);
  });
});

describe('chatSync queued entries', () => {
  it('preserves queued messages in order behind server messages', () => {
    type M = LocalEntryLike & { text: string };
    const out = mergeLocalEntries<M>(
      [{ id: 's1', text: 's1' }],
      [
        { id: 'q1', text: 'q1', sendStatus: 'sending', localScope: 'dm|bob' },
        { id: 'q2', text: 'q2', sendStatus: 'queued', localScope: 'dm|bob' },
      ],
      'dm|bob'
    );
    assert.deepEqual(out.map((m) => m.id), ['s1', 'q1', 'q2']);
  });
});

describe('resilientFetch 503 recovery for auth and queued sends', () => {
  it('retries POST automatically when the server returns 503 with Retry-After', async () => {
    const origFetch = globalThis.fetch;
    let calls = 0;
    globalThis.fetch = (async () => {
      calls += 1;
      if (calls === 1) {
        return new Response(JSON.stringify({ detail: 'Database connection was refreshed. Please retry.' }), {
          status: 503,
          headers: { 'Retry-After': '0', 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ success: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    try {
      const res = await resilientFetch('https://example.test/api/e2ee/auth/verify', { method: 'POST' }, { retryOn503: true });
      assert.equal(res.status, 200);
      assert.equal(calls, 2);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('does not retry a non-idempotent POST 500 or 401', async () => {
    const origFetch = globalThis.fetch;
    let calls = 0;
    globalThis.fetch = (async () => {
      calls += 1;
      return new Response(JSON.stringify({ detail: 'bad' }), { status: 401 });
    }) as typeof fetch;

    try {
      const res = await resilientFetch('https://example.test/api/e2ee/dm/messages', { method: 'POST' }, { retryOn503: true });
      assert.equal(res.status, 401);
      assert.equal(calls, 1);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
