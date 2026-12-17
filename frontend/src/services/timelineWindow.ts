/**
 * Which part of a long conversation is put on the page.
 *
 * A chat can hold thousands of messages. Drawing all of them at once makes opening the chat slow and
 * keeps the phone busy for nothing, because only a screenful is visible. So the timeline shows the
 * latest `size` messages, adds `size` older ones each time the reader scrolls near the top, and goes
 * back to the latest `size` when the reader returns to the bottom.
 *
 * The window is described by the key of its FIRST shown message (`startKey`):
 *   - null           -> "the latest `size` messages" (follows new messages as they arrive);
 *   - a message key  -> pinned: that message and everything after it, so nothing moves under a reader
 *                       who scrolled up, even while new messages arrive at the bottom.
 * Pure functions only (unit-tested in tests/timelineWindow.node.test.ts).
 */

export const DEFAULT_WINDOW_SIZE = 60;

/** Index of the first shown message. `prevFromEnd`: how many were shown last time (used when the
 *  pinned first message has just disappeared, e.g. deleted, so the window does not jump). */
export function windowStart(
  keys: readonly string[],
  startKey: string | null,
  size: number,
  prevFromEnd: number | null = null
): number {
  const n = keys.length;
  if (size <= 0 || n <= size) return 0;
  if (startKey !== null) {
    const idx = keys.indexOf(startKey);
    if (idx >= 0) return idx;
    if (prevFromEnd !== null && prevFromEnd > 0) return Math.max(0, n - prevFromEnd);
  }
  return Math.max(0, n - size);
}

/** First index after showing `size` more older messages. */
export function olderStart(start: number, size: number): number {
  return Math.max(0, start - Math.max(1, size));
}

/** First index so that the message at `target` is shown, with a few messages of context above it. */
export function revealStart(start: number, target: number, context = 5): number {
  if (target < 0 || target >= start) return start;
  return Math.max(0, target - Math.max(0, context));
}

/** Back at the bottom with far more than a screenful drawn: return to the latest `size` messages. */
export function shouldReturnToLatest(shownCount: number, size: number, nearBottom: boolean): boolean {
  return nearBottom && size > 0 && shownCount > size * 2;
}
