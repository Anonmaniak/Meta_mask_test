import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  decryptHistoryEntry,
  deriveWrappingKey,
  encryptHistoryEntry,
  getHistoryState,
  historySignText,
  loadHistoryKeyFromDevice,
  queueHistoryBackup,
  restoreFromHistory,
  unlockChatHistory,
  unwrapHistoryKey,
  wipeHistoryKey,
  wrapHistoryKey,
} from '../src/services/chatHistory.ts';

/** A stand-in for a wallet: deterministic per (wallet, text), like RFC 6979 ECDSA. 65 bytes, v last. */
function fakeWallet(secret: string, v = 0x1b) {
  return async (text: string) => {
    const a = createHash('sha256').update(`${secret}|r|${text}`).digest('hex');
    const b = createHash('sha256').update(`${secret}|s|${text}`).digest('hex');
    return '0x' + a + b + v.toString(16).padStart(2, '0');
  };
}

/** Minimal in-memory version of the /api/e2ee/history endpoints. */
function fakeServer() {
  const keys = new Map<string, { key_id: string; iv_b64: string; wrapped_key_b64: string }>();
  const backups = new Map<string, { key_id: string; iv_b64: string; ciphertext_b64: string }>();
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const handler = async (input: any, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input.url);
    const method = (init?.method || 'GET').toUpperCase();
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    if (url.pathname.endsWith('/e2ee/history/key') && method === 'GET') {
      const w = (url.searchParams.get('wallet_address') || '').toLowerCase();
      const any = keys.values().next().value;
      return json({ key: keys.get(w) || null, existing_key_id: any ? any.key_id : null });
    }
    if (url.pathname.endsWith('/e2ee/history/key') && method === 'PUT') {
      const any = keys.values().next().value;
      if (any && any.key_id !== body.key_id) return json({ detail: { message: 'conflict', existing_key_id: any.key_id } }, 409);
      keys.set(String(body.wallet_address).toLowerCase(), { key_id: body.key_id, iv_b64: body.iv_b64, wrapped_key_b64: body.wrapped_key_b64 });
      return json({ success: true });
    }
    if (url.pathname.endsWith('/e2ee/history/put')) {
      const stored: string[] = [];
      for (const it of body.items) {
        if (!backups.has(it.message_id)) backups.set(it.message_id, { key_id: body.key_id, iv_b64: it.iv_b64, ciphertext_b64: it.ciphertext_b64 });
        stored.push(it.message_id);
      }
      return json({ stored, rejected: [] });
    }
    if (url.pathname.endsWith('/e2ee/history/get')) {
      const items = (body.message_ids as string[])
        .filter((id) => backups.has(id))
        .map((id) => (body.ids_only ? { message_id: id } : { message_id: id, ...backups.get(id)! }));
      return json({ items });
    }
    return json({ detail: 'not found' }, 404);
  };
  return { keys, backups, handler };
}

const UID = 'usr_history_test';
const WALLET = '0xAbC0000000000000000000000000000000000001';
const WALLET2 = '0xabc0000000000000000000000000000000000002';

describe('chat history crypto', () => {
  it('the wrapping key depends only on r||s, the member and the wallet', async () => {
    const sigA = await fakeWallet('w1', 0x1b)('x');
    const sigB = await fakeWallet('w1', 0x00)('x'); // same r,s, other way of writing v
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const wrapped = await wrapHistoryKey(await deriveWrappingKey(sigA, UID, WALLET), raw, UID, 'hk_test_aaaaaaaaaaaaaaaa');
    const back = await unwrapHistoryKey(await deriveWrappingKey(sigB, UID, WALLET.toLowerCase()), wrapped, UID);
    assert.deepEqual(back, raw);
    await assert.rejects(unwrapHistoryKey(await deriveWrappingKey(sigA, 'usr_other', WALLET), wrapped, UID));
    await assert.rejects(unwrapHistoryKey(await deriveWrappingKey(await fakeWallet('w2')('x'), UID, WALLET), wrapped, UID));
  });

  it('a message copy only opens for the same member and message id', async () => {
    const key = await crypto.subtle.importKey('raw', crypto.getRandomValues(new Uint8Array(32)), 'AES-GCM', false, ['encrypt', 'decrypt']);
    const env = { v: 1, text: 'hello', sent_at: 'now' };
    const ct = await encryptHistoryEntry(key, UID, 'm1', env);
    assert.deepEqual(await decryptHistoryEntry(key, UID, 'm1', ct.iv_b64, ct.ciphertext_b64), env);
    await assert.rejects(decryptHistoryEntry(key, UID, 'm2', ct.iv_b64, ct.ciphertext_b64));
    await assert.rejects(decryptHistoryEntry(key, 'usr_other', 'm1', ct.iv_b64, ct.ciphertext_b64));
  });

  it('the text to sign is fixed per wallet', () => {
    assert.equal(historySignText(WALLET), historySignText(WALLET.toLowerCase()));
    assert.match(historySignText(WALLET), /not a transaction/);
  });
});

describe('chat history across devices', () => {
  const server = fakeServer();
  const origFetch = globalThis.fetch;
  before(() => {
    globalThis.fetch = server.handler as typeof fetch;
  });
  after(async () => {
    globalThis.fetch = origFetch;
    await wipeHistoryKey(UID);
  });

  it('a message read on one device can be read on a brand-new device after one signature', async () => {
    let prompts = 0;
    const wallet = fakeWallet('member-wallet');
    const sign = async (t: string) => {
      prompts += 1;
      return wallet(t);
    };

    // Device A: first time ever -> creates the key
    assert.equal(await loadHistoryKeyFromDevice(UID), false);
    assert.equal(getHistoryState().status, 'locked');
    assert.equal(await unlockChatHistory(UID, WALLET, sign), 'ready');
    assert.equal(prompts, 1);
    assert.equal(server.keys.size, 1);

    const env = { v: 1, text: 'sent from device A', sent_at: '2026-11-24T10:06:00Z' };
    queueHistoryBackup(UID, 'msg_nov24', env);
    for (let i = 0; i < 40 && !server.backups.has('msg_nov24'); i++) await new Promise((r) => setTimeout(r, 100));
    assert.ok(server.backups.has('msg_nov24'), 'backup uploaded');
    assert.ok(!server.backups.get('msg_nov24')!.ciphertext_b64.includes('device A'));

    // Same browser later: no prompt at all
    assert.equal(await loadHistoryKeyFromDevice(UID), true);
    assert.equal(prompts, 1);

    // Device B: empty browser (nothing in its vault)
    await wipeHistoryKey(UID);
    assert.equal(await loadHistoryKeyFromDevice(UID), false);
    assert.equal((await restoreFromHistory(UID, ['msg_nov24'])).size, 0);
    assert.equal(await unlockChatHistory(UID, WALLET, sign), 'ready');
    assert.equal(prompts, 2);
    const got = await restoreFromHistory<typeof env>(UID, ['msg_nov24', 'msg_unknown']);
    assert.deepEqual(got.get('msg_nov24'), env);
    assert.equal(got.has('msg_unknown'), false);
  });

  it('device A adds a second linked wallet; an empty device with that wallet then opens the same history', async () => {
    const w2 = fakeWallet('second-wallet');
    // An empty device with only wallet 2: the key exists but not for this wallet yet
    await wipeHistoryKey(UID);
    assert.equal(await unlockChatHistory(UID, WALLET2, w2), 'other_wallet');

    // Device holding the key (unlock with wallet 1), then wallet 2 is added to it
    assert.equal(await unlockChatHistory(UID, WALLET, fakeWallet('member-wallet')), 'ready');
    assert.equal(await unlockChatHistory(UID, WALLET2, w2), 'ready');
    assert.equal(server.keys.size, 2);

    await wipeHistoryKey(UID);
    assert.equal(await unlockChatHistory(UID, WALLET2, w2), 'ready');
    assert.equal((await restoreFromHistory(UID, ['msg_nov24'])).get('msg_nov24') !== undefined, true);
  });

  it('a wallet that signs differently cannot open the key, and Reject in the wallet just stays locked', async () => {
    await wipeHistoryKey(UID);
    assert.equal(await unlockChatHistory(UID, WALLET, fakeWallet('someone-else')), 'error');
    await wipeHistoryKey(UID);
    const reject = async () => {
      const e: any = new Error('User rejected');
      e.code = 4001;
      throw e;
    };
    assert.equal(await unlockChatHistory(UID, WALLET, reject), 'locked');
  });
});
