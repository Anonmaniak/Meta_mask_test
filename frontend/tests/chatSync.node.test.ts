import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  mergeLocalEntries,
  retryMessageId,
  isEpochConflictError,
  isMessageIdConflictError,
  isDeviceListChangedError,
  sendWithDeviceRefresh,
  type LocalEntryLike,
} from '../src/services/chatSync.ts';

type M = LocalEntryLike & { text: string };
const srv = (id: string): M => ({ id, text: id });
const local = (id: string, status: 'sending' | 'delivered' | 'failed', scope = 'dm|bob'): M => ({
  id,
  text: id,
  sendStatus: status,
  localScope: scope,
});

describe('chat sync: merging server messages with local (optimistic) entries', () => {
  it('keeps a message that is still sending after a reload that does not contain it yet', () => {
    const out = mergeLocalEntries([srv('a')], [srv('a'), local('x', 'sending')], 'dm|bob');
    assert.deepEqual(out.map((m) => m.id), ['a', 'x']);
  });

  it('replaces the optimistic entry with the real one (no duplicate) once the server has it', () => {
    const out = mergeLocalEntries([srv('a'), srv('x')], [srv('a'), local('x', 'delivered')], 'dm|bob');
    assert.deepEqual(out.map((m) => m.id), ['a', 'x']);
    assert.equal(out[1].sendStatus, undefined); // the server copy wins
  });

  it('keeps a just-delivered message visible if the reload raced ahead of the server insert', () => {
    const out = mergeLocalEntries([srv('a')], [local('x', 'delivered')], 'dm|bob');
    assert.deepEqual(out.map((m) => m.id), ['a', 'x']);
  });

  it('keeps failed entries (so the Retry button survives background syncs)', () => {
    const out = mergeLocalEntries([], [local('f', 'failed')], 'dm|bob');
    assert.deepEqual(out.map((m) => m.id), ['f']);
  });

  it('never leaks local entries of another conversation', () => {
    const out = mergeLocalEntries([srv('a')], [local('x', 'sending', 'groups|g1')], 'dm|bob');
    assert.deepEqual(out.map((m) => m.id), ['a']);
  });

  it('returns the server list unchanged when there is nothing local', () => {
    const server = [srv('a'), srv('b')];
    assert.equal(mergeLocalEntries(server, [srv('a')], 'dm|bob'), server);
  });

  it('preserves send order: server messages first, then still-pending local ones in the order sent', () => {
    const out = mergeLocalEntries(
      [srv('a')],
      [local('p1', 'sending'), local('p2', 'sending')],
      'dm|bob'
    );
    assert.deepEqual(out.map((m) => m.id), ['a', 'p1', 'p2']);
  });
});

describe('chat sync: retrying a failed message is the same message', () => {
  it('Retry reuses the id of the first attempt and never makes a new one', () => {
    let made = 0;
    const fresh = () => `emsg_new_${++made}`;
    assert.equal(retryMessageId({ msgId: 'emsg_abc123' }, fresh), 'emsg_abc123');
    assert.equal(retryMessageId({ msgId: 'emsg_abc123' }, fresh), 'emsg_abc123'); // every retry
    assert.equal(made, 0);
  });

  it('only an entry without any id gets a new one', () => {
    assert.equal(retryMessageId({}, () => 'emsg_new'), 'emsg_new');
    assert.equal(retryMessageId({ msgId: '  ' }, () => 'emsg_new'), 'emsg_new');
  });

  it('a failed bubble that carries the message id disappears once the server has that message', () => {
    // The send was stored but its answer was lost: the next sync brings the real message, no duplicate.
    const out = mergeLocalEntries([srv('a'), srv('emsg_1')], [local('emsg_1', 'failed')], 'dm|bob');
    assert.deepEqual(out.map((m) => m.id), ['a', 'emsg_1']);
    assert.equal(out[1].sendStatus, undefined);
  });
});

describe('chat sync: which 409 answers are an epoch conflict', () => {
  it('recognises the epoch conflict (new shape with code, and the older shape)', () => {
    assert.equal(isEpochConflictError({ status: 409, detail: { code: 'epoch_conflict', current_epoch: 3 } }), true);
    assert.equal(isEpochConflictError({ status: 409, detail: { current_epoch: 3, expected_epoch: 2 } }), true);
  });

  it('a message id conflict is NOT an epoch conflict (must not be re-encrypted and resent)', () => {
    const idConflict = { status: 409, detail: { code: 'message_id_conflict', message: 'taken' } };
    assert.equal(isEpochConflictError(idConflict), false);
    assert.equal(isMessageIdConflictError(idConflict), true);
  });

  it('other errors are neither', () => {
    for (const e of [
      { status: 409, detail: 'Duplicate group message_id rejected' },
      { status: 403, detail: { code: 'admins_only' } },
      { status: 503 },
      new Error('network'),
      null,
      undefined,
    ]) {
      assert.equal(isEpochConflictError(e), false);
      assert.equal(isMessageIdConflictError(e), false);
    }
  });
});

describe('chat sync: private message refused because the device lists were out of date', () => {
  const deviceErr = () => Object.assign(new Error('Some entries are not for active devices'), {
    status: 422,
    detail: { code: 'invalid_device_ciphertexts', message: 'x', invalid_device_ids: ['dev_abcdefgh1'] },
  });

  it('recognises only the device-list refusal', () => {
    assert.equal(isDeviceListChangedError(deviceErr()), true);
    assert.equal(isDeviceListChangedError({ status: 409, detail: { code: 'message_id_conflict' } }), false);
    assert.equal(isDeviceListChangedError({ status: 409, detail: { code: 'invalid_device_ciphertexts' } }), false);
    assert.equal(isDeviceListChangedError({ status: 422, detail: [{ loc: ['body'], msg: 'x' }] }), false); // request validation
    assert.equal(isDeviceListChangedError({ status: 422, detail: { code: 'other' } }), false);
    assert.equal(isDeviceListChangedError({ status: 422, detail: 'invalid_device_ciphertexts' }), false);
    assert.equal(isDeviceListChangedError(new Error('device')), false);
    assert.equal(isDeviceListChangedError(null), false);
    assert.equal(isDeviceListChangedError(undefined), false);
  });

  it('sends once when nothing is wrong', async () => {
    const calls: boolean[] = [];
    const out = await sendWithDeviceRefresh(async (fresh) => { calls.push(fresh); return 'sent'; });
    assert.equal(out, 'sent');
    assert.deepEqual(calls, [false]);
  });

  it('after a device-list refusal, sends once more with fresh lists', async () => {
    const calls: boolean[] = [];
    const out = await sendWithDeviceRefresh(async (fresh) => {
      calls.push(fresh);
      if (!fresh) throw deviceErr();
      return 'sent';
    });
    assert.equal(out, 'sent');
    assert.deepEqual(calls, [false, true]);
  });

  it('gives up after the second refusal (no loop)', async () => {
    const calls: boolean[] = [];
    await assert.rejects(
      sendWithDeviceRefresh(async (fresh) => { calls.push(fresh); throw deviceErr(); }),
      (err: unknown) => isDeviceListChangedError(err),
    );
    assert.deepEqual(calls, [false, true]);
  });

  it('does not resend for any other error', async () => {
    for (const err of [
      { status: 409, detail: { code: 'message_id_conflict' } },
      { status: 403, detail: 'Sender device is not registered and active for the authenticated user' },
      { status: 422, detail: [{ loc: ['body', 'device_ciphertexts'], msg: 'x' }] },
      new Error('network down'),
    ]) {
      const calls: boolean[] = [];
      await assert.rejects(sendWithDeviceRefresh(async (fresh) => { calls.push(fresh); throw err; }), (e) => e === err);
      assert.deepEqual(calls, [false]);
    }
  });
});
