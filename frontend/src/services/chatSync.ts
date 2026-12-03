/**
 * Pure helpers for the chat view's incremental sync and instant ("optimistic") sending.
 * Kept free of React / browser APIs so they can be unit-tested with the Node runner.
 */

export type LocalSendStatus = 'queued' | 'sending' | 'delivered' | 'failed';

export interface LocalEntryLike {
  id: string;
  localScope?: string;
  sendStatus?: LocalSendStatus;
}

/**
 * Combine the messages the server returned with this browser's own not-yet-confirmed entries.
 *
 * - Local entries (queued / sending / just delivered / failed) of the SAME conversation stay visible.
 * - An entry disappears from the local list as soon as the server list contains its id
 *   (the real message replaces the optimistic one, no duplicate).
 * - Entries that belong to another conversation never leak into this one.
 */
export function mergeLocalEntries<T extends LocalEntryLike>(
  server: T[],
  prev: T[],
  scope: string
): T[] {
  const ids = new Set(server.map((m) => m.id));
  const locals = prev.filter(
    (m) =>
      m.localScope === scope &&
      (m.sendStatus === 'queued' ||
        m.sendStatus === 'sending' ||
        m.sendStatus === 'delivered' ||
        m.sendStatus === 'failed') &&
      !ids.has(m.id)
  );
  return locals.length ? [...server, ...locals] : server;
}

/**
 * The id a Retry must send with. A retry is the SAME logical message, so it always reuses the id of
 * the first attempt: if that attempt was actually stored (only the answer was lost), the server
 * returns the stored original instead of saving a second copy.
 */
export function retryMessageId(failed: { msgId?: string }, fallback: () => string): string {
  const id = (failed.msgId || '').trim();
  return id || fallback();
}

/**
 * True only for the server's "group epoch moved on" answer (409 with `code: 'epoch_conflict'`, or
 * the older shape that only carries `current_epoch`). Any other 409, e.g. `message_id_conflict`, is
 * not fixed by syncing commits and re-encrypting, so the caller must not retry it as one.
 */
export function isEpochConflictError(err: unknown): boolean {
  const e = err as { status?: number; detail?: unknown } | null | undefined;
  if (!e || e.status !== 409) return false;
  const d = e.detail as { code?: unknown; current_epoch?: unknown } | null | undefined;
  if (!d || typeof d !== 'object') return false;
  if (d.code !== undefined) return d.code === 'epoch_conflict';
  return typeof d.current_epoch === 'number';
}

/** True when the server refused the id because another message already uses it (retrying cannot help). */
export function isMessageIdConflictError(err: unknown): boolean {
  const e = err as { status?: number; detail?: { code?: unknown } | null } | null | undefined;
  return Boolean(e && e.status === 409 && e.detail && typeof e.detail === 'object' && e.detail.code === 'message_id_conflict');
}

/**
 * True when the server refused a private message because some of its per-device copies are not for
 * active devices of the two members (a device was revoked, or the cached device list is out of date).
 * Nothing was stored, so refreshing both device lists, encrypting again and resending with the same
 * message id fixes it.
 */
export function isDeviceListChangedError(err: unknown): boolean {
  const e = err as { status?: number; detail?: { code?: unknown } | null } | null | undefined;
  return Boolean(e && e.status === 422 && e.detail && typeof e.detail === 'object' && e.detail.code === 'invalid_device_ciphertexts');
}

/**
 * Runs a private-message send. If the server answers that the device lists were out of date, runs it
 * once more with `freshDeviceLists = true` (the caller fetches both lists again, bypassing any cache,
 * and re-encrypts). Any other error, or a second refusal, goes back to the caller unchanged.
 */
export async function sendWithDeviceRefresh<T>(attempt: (freshDeviceLists: boolean) => Promise<T>): Promise<T> {
  try {
    return await attempt(false);
  } catch (err) {
    if (!isDeviceListChangedError(err)) throw err;
    return attempt(true);
  }
}

/**
 * Runs an encrypted group send (a message, or a reaction / edit / poll vote). If the server answers that
 * the group's epoch moved on (someone was added or removed meanwhile), runs `resync` (process the new
 * commits) and then `attempt` once more: `attempt` encrypts afresh with the current group state and must
 * keep the same message id, so a send that was in fact stored is answered with the original, never a
 * second copy. Only an epoch conflict is retried, and only once: any other error, or a second conflict,
 * goes back to the caller unchanged.
 */
export async function sendWithEpochRetry<T>(attempt: () => Promise<T>, resync: () => Promise<void>): Promise<T> {
  try {
    return await attempt();
  } catch (err) {
    if (!isEpochConflictError(err)) throw err;
    await resync();
    return attempt();
  }
}