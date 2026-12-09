import test from 'node:test';
import assert from 'node:assert/strict';
import { deleteMlsGroupVaultState, loadMlsGroupVaultState } from '../src/services/e2eeVault.ts';
import {
  generateMlsKeyPackagesForDevice,
  initializeNewMlsGroupLocal,
  buildMlsAddMembersCommit,
  joinMlsGroupFromWelcomeB64,
  processIncomingMlsCommits,
  encryptMlsGroupMessage,
  decryptMlsGroupMessage,
} from '../src/services/mlsGroupService.ts';
import { syncGroupDevices, _resetGroupDeviceSyncForTests } from '../src/services/groupDeviceSync.ts';
import type { E2EEGroupRecord } from '../src/services/e2eeApi.ts';

test('syncGroupDevices: members keep GroupInfo current; a new device joins its groups by itself', async () => {
  const alice = 'usr_gds_alice';
  const bob = 'usr_gds_bob';
  const gid = 'grp_gds_01';

  const init = await initializeNewMlsGroupLocal(alice, 'dev_alice_1');
  await init.finalizeWithServerGroupId(gid);
  const kps = await generateMlsKeyPackagesForDevice(bob, 'dev_bob_1', 1);
  const add = await buildMlsAddMembersCommit(alice, gid, [{ user_id: bob, device_id: 'dev_bob_1', key_package_b64: kps[0].key_package_b64 }]);
  await add.applyLocalCommit();
  await joinMlsGroupFromWelcomeB64(bob, gid, add.mlsWelcomeB64);

  // Fake server state
  let currentEpoch = 1;
  let groupInfo: { epoch: number; b64: string } | null = null;
  const commits: Array<{ epoch: number; mls_commit_b64: string }> = [];
  let puts = 0;
  const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'content-type': 'application/json' } });
  const orig = globalThis.fetch;
  globalThis.fetch = (async (input: any, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input.url);
    const method = (init?.method || 'GET').toUpperCase();
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    if (url.pathname.endsWith('/group-info') && method === 'GET') {
      return groupInfo ? json({ group_id: gid, epoch: groupInfo.epoch, group_info_b64: groupInfo.b64 }) : json({ detail: 'none' }, 404);
    }
    if (url.pathname.endsWith('/group-info') && method === 'PUT') {
      puts += 1;
      const ok = body.epoch === currentEpoch && (!groupInfo || groupInfo.epoch < body.epoch);
      if (ok) groupInfo = { epoch: body.epoch, b64: body.group_info_b64 };
      return json({ success: true, stored: ok });
    }
    if (url.pathname.endsWith('/external-join')) {
      if (body.expected_epoch !== currentEpoch) return json({ detail: { current_epoch: currentEpoch } }, 409);
      currentEpoch += 1;
      commits.push({ epoch: currentEpoch, mls_commit_b64: body.mls_commit_b64 });
      return json({ success: true, epoch: currentEpoch });
    }
    return json({ detail: 'nope' }, 404);
  }) as typeof fetch;

  const group = (stored: number | null): E2EEGroupRecord => ({
    group_id: gid, mls_group_id_b64: '', name: 'g', creator_user_id: alice, current_epoch: currentEpoch,
    ciphersuite: '', history_sharing_mode: 'none', created_at: '', updated_at: '', group_info_epoch: stored,
    members: [
      { user_id: alice, device_id: 'dev_alice_1', role: 'admin', leaf_index: 0, status: 'active', joined_epoch: 0, removed_epoch: null },
      { user_id: bob, device_id: 'dev_bob_1', role: 'member', leaf_index: 1, status: 'active', joined_epoch: 1, removed_epoch: null },
    ],
  });

  try {
    _resetGroupDeviceSyncForTests();
    // 1. Alice's device sees no stored GroupInfo and publishes one; when it is current, nothing is sent.
    assert.deepEqual(await syncGroupDevices(alice, 'dev_alice_1', [group(null)]), []);
    assert.equal(groupInfo?.epoch, 1);
    assert.equal(puts, 1);
    assert.deepEqual(await syncGroupDevices(alice, 'dev_alice_1', [group(1)]), []);
    assert.equal(puts, 1);

    // 2. Bob signs in on a new device: it has no state for the group (empty browser).
    await deleteMlsGroupVaultState(bob, gid);
    const joined = await syncGroupDevices(bob, 'dev_bob_2', [group(1)]);
    assert.deepEqual(joined, [gid]);
    assert.equal(currentEpoch, 2);
    assert.equal((await loadMlsGroupVaultState(bob, gid))!.epoch, 2);
    assert.equal(groupInfo?.epoch, 2, 'the joining device publishes the new epoch for the next one');

    // 3. Alice processes the join; Bob's new device reads her next message.
    await processIncomingMlsCommits(alice, gid, commits);
    const m = await encryptMlsGroupMessage(alice, gid, { v: 1, text: 'welcome, new phone', sent_at: 'z' });
    assert.equal((await decryptMlsGroupMessage(bob, gid, m.mlsCiphertextB64)).text, 'welcome, new phone');

    // 4. Groups the member is not active in are left alone.
    _resetGroupDeviceSyncForTests();
    const notMine = { ...group(2), members: group(2).members.map((x) => (x.user_id === bob ? { ...x, status: 'left' } : x)) };
    await deleteMlsGroupVaultState(bob, gid);
    assert.deepEqual(await syncGroupDevices(bob, 'dev_bob_3', [notMine]), []);
    assert.equal(currentEpoch, 2);
  } finally {
    globalThis.fetch = orig;
  }
});
