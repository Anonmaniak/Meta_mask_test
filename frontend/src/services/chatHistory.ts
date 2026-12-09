/**
 * Chat history on every device.
 *
 * Why this exists: private chats (Olm) and groups (MLS) encrypt every message separately for each
 * device that exists when it is sent. A browser that signs in later (a new laptop, a phone, a cleared
 * browser) gets no copy of the older messages, so they showed "not available on this device".
 *
 * How it works:
 * - Every member has ONE random "history key" (AES-256-GCM). It is stored on the server wrapped under
 *   a key that only the member's wallet can produce: HKDF over the wallet's signature of a fixed text
 *   (`historySignText`). Wallet signatures (RFC 6979) are deterministic, so the same wallet produces
 *   the same wrapping key on any device. The server never sees the signature or either key.
 * - Each device that can read a message (it sent it, or decrypted its own copy) also uploads it
 *   encrypted under the history key. A device that cannot decrypt a message downloads that copy.
 * - The key is kept in this browser's encrypted vault, so the wallet is asked to sign only once per
 *   device (and again only if the browser's data is cleared).
 *
 * Deleting a message for everyone, or a message disappearing, removes these copies on the server too.
 */
import {
  fetchHistoryBackups,
  fetchHistoryKeyState,
  putHistoryBackups,
  putHistoryKey,
  type WrappedHistoryKey,
} from './e2eeApi.ts';
import { base64ToBytes, bytesToBase64, deleteVaultRecord, getVaultRecord, putVaultRecord } from './e2eeVault.ts';

export type HistoryStatus =
  /** not checked yet */
  | 'idle'
  /** this device has no key yet: the wallet must sign once */
  | 'locked'
  | 'unlocking'
  | 'ready'
  /** the account's key was created with another linked wallet that this one cannot open */
  | 'other_wallet'
  | 'error';

export interface HistoryState {
  status: HistoryStatus;
  userId: string | null;
  error?: string;
}

interface StoredHistoryKey {
  keyId: string;
  keyB64: string;
}

interface ActiveKey {
  userId: string;
  keyId: string;
  key: CryptoKey;
}

const enc = new TextEncoder();
const dec = new TextDecoder();
const vaultId = (userId: string) => `hist_key:${userId}`;

let state: HistoryState = { status: 'idle', userId: null };
let active: ActiveKey | null = null;
/** The account this tab is working for now; work started for another account is dropped. */
let boundUser: string | null = null;
/** Bumped on every account change: an operation started under an older value must not apply. */
let generation = 0;

function bindUser(userId: string): void {
  if (boundUser !== userId) {
    if (boundUser !== null || active) forgetActiveHistoryKey();
    boundUser = userId;
  }
}
const listeners = new Set<(s: HistoryState) => void>();

function setState(next: HistoryState): void {
  state = next;
  for (const fn of listeners) {
    try {
      fn(state);
    } catch {
      // a listener's error must not stop the others
    }
  }
}

export function getHistoryState(): HistoryState {
  return state;
}

export function subscribeHistoryState(fn: (s: HistoryState) => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

/** The text the wallet signs. It must never change: the signature is the key to the history. */
export function historySignText(walletAddress: string): string {
  return [
    'Zyphra: unlock my chat history',
    '',
    'Signing lets this device read your end-to-end encrypted chats.',
    'It is not a transaction and costs no gas.',
    'Only sign this on Zyphra.',
    '',
    `Wallet: ${walletAddress.toLowerCase()}`,
    'Purpose: chat-history-key',
    'Version: 1',
  ].join('\n');
}

function subtle(): SubtleCrypto {
  const c = globalThis.crypto;
  if (!c?.subtle) throw new Error('WebCrypto is required for chat history');
  return c.subtle;
}

function buf(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]*$/.test(clean) || clean.length % 2) throw new Error('Wallet returned an invalid signature');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function randomId(): string {
  const b = globalThis.crypto.getRandomValues(new Uint8Array(18));
  return 'hk_' + bytesToBase64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Wrapping key from the wallet signature. Only r||s are used: wallets differ in how they write v. */
export async function deriveWrappingKey(signatureHex: string, userId: string, walletAddress: string): Promise<CryptoKey> {
  const sig = hexToBytes(signatureHex);
  if (sig.length < 64) throw new Error('Wallet returned an invalid signature');
  const ikm = await subtle().importKey('raw', buf(sig.slice(0, 64)), 'HKDF', false, ['deriveKey']);
  return subtle().deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: buf(enc.encode('zyphra-history-kek-v1')),
      info: buf(enc.encode(`${userId}|${walletAddress.toLowerCase()}`)),
    },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

const wrapAad = (userId: string, keyId: string) => buf(enc.encode(`zyphra-history-wrap-v1|${userId}|${keyId}`));
const msgAad = (userId: string, messageId: string) => buf(enc.encode(`zyphra-history-v1|${userId}|${messageId}`));

export async function wrapHistoryKey(kek: CryptoKey, raw: Uint8Array, userId: string, keyId: string): Promise<WrappedHistoryKey> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle().encrypt({ name: 'AES-GCM', iv: buf(iv), additionalData: wrapAad(userId, keyId) }, kek, buf(raw));
  return { key_id: keyId, iv_b64: bytesToBase64(iv), wrapped_key_b64: bytesToBase64(new Uint8Array(ct)) };
}

export async function unwrapHistoryKey(kek: CryptoKey, wrapped: WrappedHistoryKey, userId: string): Promise<Uint8Array> {
  const pt = await subtle().decrypt(
    { name: 'AES-GCM', iv: buf(base64ToBytes(wrapped.iv_b64)), additionalData: wrapAad(userId, wrapped.key_id) },
    kek,
    buf(base64ToBytes(wrapped.wrapped_key_b64))
  );
  return new Uint8Array(pt);
}

async function importHistoryKey(raw: Uint8Array): Promise<CryptoKey> {
  return subtle().importKey('raw', buf(raw), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

export async function encryptHistoryEntry(
  key: CryptoKey,
  userId: string,
  messageId: string,
  value: unknown
): Promise<{ iv_b64: string; ciphertext_b64: string }> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle().encrypt(
    { name: 'AES-GCM', iv: buf(iv), additionalData: msgAad(userId, messageId) },
    key,
    buf(enc.encode(JSON.stringify(value)))
  );
  return { iv_b64: bytesToBase64(iv), ciphertext_b64: bytesToBase64(new Uint8Array(ct)) };
}

export async function decryptHistoryEntry<T>(
  key: CryptoKey,
  userId: string,
  messageId: string,
  ivB64: string,
  ciphertextB64: string
): Promise<T> {
  const pt = await subtle().decrypt(
    { name: 'AES-GCM', iv: buf(base64ToBytes(ivB64)), additionalData: msgAad(userId, messageId) },
    key,
    buf(base64ToBytes(ciphertextB64))
  );
  return JSON.parse(dec.decode(pt)) as T;
}

async function activate(userId: string, stored: StoredHistoryKey, gen: number): Promise<boolean> {
  const key = await importHistoryKey(base64ToBytes(stored.keyB64));
  if (gen !== generation || boundUser !== userId) return false; // the account changed meanwhile
  active = { userId, keyId: stored.keyId, key };
  missingUntil.clear();
  setState({ status: 'ready', userId });
  scheduleFlush(50);
  return true;
}

/**
 * No wallet prompt: uses the key this browser already keeps. Returns true when history is ready.
 * Call it whenever the signed-in member is known (page load, account switch).
 */
export async function loadHistoryKeyFromDevice(userId: string): Promise<boolean> {
  bindUser(userId);
  if (active?.userId === userId) return true;
  const gen = generation;
  const stored = await getVaultRecord<StoredHistoryKey>(vaultId(userId)).catch(() => null);
  if (gen !== generation) return false;
  if (stored?.keyId && stored.keyB64) {
    return activate(userId, stored, gen);
  }
  if (state.userId !== userId || state.status === 'idle') setState({ status: 'locked', userId });
  return false;
}

/** One unlock at a time per account and wallet (never shared between accounts). */
const unlockInflight = new Map<string, Promise<HistoryStatus>>();

/**
 * Opens (or, the first time ever, creates) the member's history key with one wallet signature.
 * `sign(text)` must ask the wallet for a personal_sign of `text`.
 */
export function unlockChatHistory(
  userId: string,
  walletAddress: string,
  sign: (text: string) => Promise<string>
): Promise<HistoryStatus> {
  bindUser(userId);
  const k = `${userId}|${walletAddress.toLowerCase()}|${generation}`;
  const existing = unlockInflight.get(k);
  if (existing) return existing;
  const p = doUnlock(userId, walletAddress, sign, generation).finally(() => {
    unlockInflight.delete(k);
  });
  unlockInflight.set(k, p);
  return p;
}

async function doUnlock(
  userId: string,
  walletAddress: string,
  sign: (text: string) => Promise<string>,
  gen: number,
  attempt = 0
): Promise<HistoryStatus> {
  // Everything below re-checks this before changing anything: the member may switch accounts while
  // the wallet is still waiting for the signature.
  const stale = () => gen !== generation || boundUser !== userId;
  const setMine = (next: HistoryState) => {
    if (!stale()) setState(next);
  };
  const finish = async (stored: StoredHistoryKey): Promise<HistoryStatus> => {
    if (stale()) return 'idle';
    await putVaultRecord(vaultId(userId), stored);
    return (await activate(userId, stored, gen)) ? 'ready' : 'idle';
  };
  setMine({ status: 'unlocking', userId });
  try {
    const server = await fetchHistoryKeyState(walletAddress);
    const local = await getVaultRecord<StoredHistoryKey>(vaultId(userId)).catch(() => null);
    if (stale()) return 'idle';

    // This wallet already has the key on the server.
    if (server.key) {
      if (local && local.keyId === server.key.key_id) {
        return (await activate(userId, local, gen)) ? 'ready' : 'idle';
      }
      const kek = await deriveWrappingKey(await sign(historySignText(walletAddress)), userId, walletAddress);
      if (stale()) return 'idle';
      let raw: Uint8Array;
      try {
        raw = await unwrapHistoryKey(kek, server.key, userId);
      } catch {
        setMine({
          status: 'error',
          userId,
          error: 'Your wallet gave a different signature than before, so older chats cannot be opened with it.',
        });
        return 'error';
      }
      const stored = { keyId: server.key.key_id, keyB64: bytesToBase64(raw) };
      raw.fill(0);
      return finish(stored);
    }

    // The account has a key, made with another linked wallet, and this browser does not hold it.
    if (server.existing_key_id && (!local || local.keyId !== server.existing_key_id)) {
      setMine({ status: 'other_wallet', userId });
      return 'other_wallet';
    }

    // Either this browser holds the account's key (add this wallet), or there is no key yet (create it).
    const stored: StoredHistoryKey =
      local && (!server.existing_key_id || local.keyId === server.existing_key_id)
        ? local
        : { keyId: randomId(), keyB64: bytesToBase64(globalThis.crypto.getRandomValues(new Uint8Array(32))) };
    const kek = await deriveWrappingKey(await sign(historySignText(walletAddress)), userId, walletAddress);
    if (stale()) return 'idle';
    const wrapped = await wrapHistoryKey(kek, base64ToBytes(stored.keyB64), userId, stored.keyId);
    try {
      await putHistoryKey(walletAddress, wrapped);
    } catch (e: any) {
      // Another device of this member created the key a moment ago: use that one instead.
      if (e?.status === 409 && attempt === 0) return doUnlock(userId, walletAddress, sign, gen, 1);
      throw e;
    }
    return finish(stored);
  } catch (e: any) {
    if (e?.code === 4001) {
      // The member pressed Reject in the wallet.
      setMine({ status: 'locked', userId });
      return 'locked';
    }
    setMine({ status: 'error', userId, error: e?.message || 'Could not unlock chat history' });
    return 'error';
  }
}

/** Sign-out / account switch: drop the key from memory (it stays in this browser's vault). */
export function forgetActiveHistoryKey(): void {
  generation += 1;
  boundUser = null;
  active = null;
  pending.clear();
  checked.clear();
  missingUntil.clear();
  setState({ status: 'idle', userId: null });
}

/** Device revoked: remove the key from this browser too. */
export async function wipeHistoryKey(userId: string): Promise<void> {
  if (active?.userId === userId) forgetActiveHistoryKey();
  await deleteVaultRecord(vaultId(userId)).catch(() => { });
}

async function handleStaleKey(key: ActiveKey): Promise<void> {
  if (active !== key) return;
  active = null;
  missingUntil.clear();
  await deleteVaultRecord(vaultId(key.userId)).catch(() => { });
  if (boundUser === key.userId) setState({ status: 'locked', userId: key.userId });
}

// ---------------------------------------------------------------------------------------------
// Upload queue
// ---------------------------------------------------------------------------------------------

interface PendingItem {
  userId: string;
  value: unknown;
  tries: number;
  notBefore: number;
}

const MAX_PENDING = 3000;
const BATCH = 100;
const MAX_CT_B64 = 96 * 1024;
const pending = new Map<string, PendingItem>();
/** ids this tab has uploaded or found already on the server */
const checked = new Set<string>();
let flushTimer: ReturnType<typeof setTimeout> | null = null;
let flushing = false;

function scheduleFlush(ms = 1200): void {
  if (flushTimer) return;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    void flush();
  }, ms);
}

/** Keeps a copy of a readable message for the member's other (and future) devices. */
export function queueHistoryBackup(userId: string, messageId: string, value: unknown): void {
  if (!messageId || checked.has(messageId)) return;
  if (pending.size >= MAX_PENDING && !pending.has(messageId)) return; // picked up again by backfill later
  pending.set(messageId, { userId, value, tries: 0, notBefore: 0 });
  scheduleFlush();
}

async function flush(): Promise<void> {
  if (flushing) return;
  const key = active;
  if (!key || !pending.size) return;
  flushing = true;
  try {
    while (true) {
      const now = Date.now();
      const batch: Array<[string, PendingItem]> = [];
      for (const [id, it] of pending) {
        if (it.userId !== key.userId) {
          pending.delete(id);
          continue;
        }
        if (it.notBefore > now) continue;
        batch.push([id, it]);
        if (batch.length >= BATCH) break;
      }
      if (!batch.length) break;
      const items: Array<{ message_id: string; iv_b64: string; ciphertext_b64: string }> = [];
      for (const [id, it] of batch) {
        const ct = await encryptHistoryEntry(key.key, key.userId, id, it.value);
        if (ct.ciphertext_b64.length > MAX_CT_B64) {
          pending.delete(id);
          continue;
        }
        items.push({ message_id: id, ...ct });
      }
      if (!items.length) continue;
      let res: { stored: string[]; rejected: string[] };
      try {
        res = await putHistoryBackups(key.keyId, items);
      } catch (e: any) {
        if (e?.status === 409 && active === key) {
          // This browser's key is out of date (the account's key is a different one): drop it and
          // ask for the signature again, which loads the current key. Queued copies stay queued.
          await handleStaleKey(key);
          break;
        }
        for (const [, it] of batch) it.notBefore = Date.now() + 15000;
        break;
      }
      if (active !== key) break;
      for (const id of res.stored) {
        pending.delete(id);
        checked.add(id);
      }
      for (const id of res.rejected) {
        // Usually our own message the server has not stored yet: try a few more times.
        const it = pending.get(id);
        if (!it) continue;
        it.tries += 1;
        if (it.tries >= 4) pending.delete(id);
        else it.notBefore = Date.now() + 5000 * it.tries;
      }
    }
  } finally {
    flushing = false;
    if (pending.size && active) scheduleFlush(5000);
  }
}

/**
 * Messages this device can read: make sure the server has the member's copy of each, uploading
 * the ones it lacks. Each id is checked once per tab, so repeated polls cost nothing.
 */
export async function backfillHistory(userId: string, entries: Array<[string, unknown]>): Promise<void> {
  if (!active || active.userId !== userId) return;
  const todo = entries.filter(([id]) => id && !checked.has(id) && !pending.has(id));
  for (let i = 0; i < todo.length; i += 200) {
    const slice = todo.slice(i, i + 200);
    let have: Set<string>;
    const key: ActiveKey | null = active;
    try {
      const res = await fetchHistoryBackups(slice.map(([id]) => id), true);
      have = new Set(res.items.map((r) => r.message_id));
    } catch {
      return;
    }
    if (!key || active !== key) return; // account changed meanwhile
    for (const [id, value] of slice) {
      if (have.has(id)) checked.add(id);
      else queueHistoryBackup(userId, id, value);
    }
  }
}

// ---------------------------------------------------------------------------------------------
// Download
// ---------------------------------------------------------------------------------------------

/** ids the server had no copy of: not asked again for a minute */
const missingUntil = new Map<string, number>();

/** The member's copies of messages this device could not decrypt itself. */
export async function restoreFromHistory<T>(userId: string, messageIds: string[]): Promise<Map<string, T>> {
  const out = new Map<string, T>();
  const key = active;
  if (!key || key.userId !== userId || !messageIds.length) return out;
  const now = Date.now();
  const ask = Array.from(new Set(messageIds)).filter((id) => (missingUntil.get(id) || 0) <= now);
  for (let i = 0; i < ask.length; i += 200) {
    const slice = ask.slice(i, i + 200);
    let rows;
    try {
      rows = (await fetchHistoryBackups(slice)).items;
    } catch {
      return out;
    }
    if (active !== key) return new Map(); // account changed meanwhile: hand nothing back
    const found = new Set<string>();
    for (const r of rows) {
      if (!r.iv_b64 || !r.ciphertext_b64 || r.key_id !== key.keyId) continue;
      try {
        out.set(r.message_id, await decryptHistoryEntry<T>(key.key, userId, r.message_id, r.iv_b64, r.ciphertext_b64));
        found.add(r.message_id);
        checked.add(r.message_id);
      } catch {
        // not readable with this key: treat as missing
      }
    }
    for (const id of slice) if (!found.has(id)) missingUntil.set(id, now + 60000);
  }
  return out;
}

/** Test helper: the current in-memory key (null when locked). */
export function _activeHistoryKeyForTests(): ActiveKey | null {
  return active;
}