/**
 * Per-conversation sequential (FIFO) outbound message queue.
 *
 * Why this exists
 * ---------------
 * All three chat types (Members' room, 1-to-1 private chats, and Group chats)
 * let the user send multiple messages in quick succession without waiting for the
 * network. Within a given conversation (`scope`), messages MUST be encrypted and
 * posted strictly one-by-one in the order clicked so:
 *   1. Message order is preserved even when multiple messages or attachments fly at once.
 *   2. Olm v2 Double Ratchet and MLS TreeKEM epoch states are never mutated concurrently.
 *   3. Different conversations never block each other.
 *
 * Kept free of React / browser APIs so it can be unit-tested with the Node runner.
 */

export interface EnqueueOptions {
  /** Called immediately before this item begins executing at the head of its scope queue. */
  onStart?: () => void;
}

export class ScopedSendQueue {
  private tails = new Map<string, Promise<void>>();
  private counts = new Map<string, number>();

  /** Number of items currently queued or actively sending for `scope`. */
  pendingCount(scope: string): number {
    return this.counts.get(scope) ?? 0;
  }

  /**
   * Enqueues `task` behind any earlier tasks for `scope`.
   * Resolves when `task` finishes; rejects if `task` throws, without stalling
   * subsequent items in the same scope.
   */
  enqueue<T>(scope: string, task: () => Promise<T>, opts?: EnqueueOptions): Promise<T> {
    const prevCount = this.counts.get(scope) ?? 0;
    this.counts.set(scope, prevCount + 1);

    const prevTail = this.tails.get(scope) ?? Promise.resolve();
    let tailRef!: Promise<void>;
    const resultPromise = prevTail.then(async () => {
      opts?.onStart?.();
      try {
        return await task();
      } finally {
        const remaining = (this.counts.get(scope) ?? 1) - 1;
        if (remaining <= 0) {
          this.counts.delete(scope);
        } else {
          this.counts.set(scope, remaining);
        }
      }
    });

    tailRef = resultPromise.then(
      () => undefined,
      () => undefined
    ).finally(() => {
      if (this.tails.get(scope) === tailRef) {
        this.tails.delete(scope);
      }
    });

    this.tails.set(scope, tailRef);
    return resultPromise;
  }

  /** Drops tracking metadata for `scope` (or all scopes on sign-out). */
  clear(scope?: string): void {
    if (scope !== undefined) {
      this.tails.delete(scope);
      this.counts.delete(scope);
    } else {
      this.tails.clear();
      this.counts.clear();
    }
  }
}
