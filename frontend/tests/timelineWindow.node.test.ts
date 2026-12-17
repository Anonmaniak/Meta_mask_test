import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_WINDOW_SIZE,
  olderStart,
  revealStart,
  shouldReturnToLatest,
  windowStart,
} from '../src/services/timelineWindow.ts';

const keysOf = (n: number) => Array.from({ length: n }, (_, i) => `m${i}`);

describe('timeline window: which messages of a long chat are drawn', () => {
  it('short chats are drawn whole', () => {
    assert.equal(windowStart(keysOf(10), null, 60), 0);
    assert.equal(windowStart(keysOf(60), null, 60), 0);
  });

  it('a long chat opens on its latest messages only', () => {
    assert.equal(windowStart(keysOf(5000), null, 60), 4940);
    assert.equal(5000 - windowStart(keysOf(5000), null, DEFAULT_WINDOW_SIZE), DEFAULT_WINDOW_SIZE);
  });

  it('follows new messages while the reader is at the bottom', () => {
    assert.equal(windowStart(keysOf(5001), null, 60), 4941);
  });

  it('a pinned window keeps its first message while new ones arrive', () => {
    const keys = keysOf(5000);
    const start = windowStart(keys, 'm4800', 60);
    assert.equal(start, 4800);
    assert.equal(windowStart(keysOf(5050), 'm4800', 60), 4800); // nothing above the reader moved
  });

  it('a pinned first message that disappears (deleted) does not make the window jump', () => {
    const keys = keysOf(5000).filter((k) => k !== 'm4800');
    assert.equal(windowStart(keys, 'm4800', 60, 200), keys.length - 200);
    assert.equal(windowStart(keys, 'm4800', 60, null), keys.length - 60);
  });

  it('scrolling up draws the next older block, never past the first message', () => {
    assert.equal(olderStart(4940, 60), 4880);
    assert.equal(olderStart(30, 60), 0);
    assert.equal(olderStart(0, 60), 0);
    assert.equal(olderStart(10, 0), 9); // a bad size still makes progress
  });

  it('jumping to an older message draws it with a little context above', () => {
    assert.equal(revealStart(4940, 100), 95);
    assert.equal(revealStart(4940, 2), 0);
    assert.equal(revealStart(4940, 4950), 4940); // already drawn: unchanged
    assert.equal(revealStart(4940, -1), 4940); // not found: unchanged
  });

  it('returns to the latest messages only at the bottom and only when far more is drawn', () => {
    assert.equal(shouldReturnToLatest(400, 60, true), true);
    assert.equal(shouldReturnToLatest(400, 60, false), false);
    assert.equal(shouldReturnToLatest(120, 60, true), false);
    assert.equal(shouldReturnToLatest(121, 60, true), true);
    assert.equal(shouldReturnToLatest(5000, 0, true), false); // window off
  });
});
