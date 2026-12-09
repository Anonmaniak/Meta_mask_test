import test from 'node:test';
import assert from 'node:assert/strict';
import { deleteMlsGroupVaultState, loadMlsGroupVaultState, saveMlsGroupVaultState } from '../src/services/e2eeVault.ts';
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
  const serverState: { groupInfo: { epoch: number; b64: string } | null } = { groupInfo: null };
  const commits: Array<{ epoch: number; mls_commit_b64: string }> = [];
  let puts = 0;
  const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'content-type': 'application/json' } });
  const orig = globalThis.fetch;
  globalThis.fetch = (async (input: any, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input.url);
    const method = (init?.method || 'GET').toUpperCase();
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    if (url.pathname.endsWith('/group-info') && method === 'GET') {
      return serverState.groupInfo
        ? json({ group_id: gid, epoch: serverState.groupInfo.epoch, group_info_b64: serverState.groupInfo.b64 })
        : json({ detail: 'none' }, 404);
    }
    if (url.pathname.endsWith('/group-info') && method === 'PUT') {
      puts += 1;
      const ok = body.epoch === currentEpoch && (!serverState.groupInfo || serverState.groupInfo.epoch < body.epoch);
      if (ok) serverState.groupInfo = { epoch: body.epoch, b64: body.group_info_b64 };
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
    assert.equal(serverState.groupInfo?.epoch, 1);
    assert.equal(puts, 1);
    assert.deepEqual(await syncGroupDevices(alice, 'dev_alice_1', [group(1)]), []);
    assert.equal(puts, 1);

    // 2. Bob signs in on a new device: it has no state for the group (empty browser).
    await deleteMlsGroupVaultState(bob, gid);
    const joined = await syncGroupDevices(bob, 'dev_bob_2', [group(1)]);
    assert.deepEqual(joined, [gid]);
    assert.equal(currentEpoch, 2);
    assert.equal((await loadMlsGroupVaultState(bob, gid))!.epoch, 2);
    assert.equal(serverState.groupInfo?.epoch, 2, 'the joining device publishes the new epoch for the next one');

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

test('syncGroupDevices: out-of-date join info is refreshed after catching up, revoked devices are removed, account switches stop the run', async () => {
  const alice = 'usr_gds2_alice';
  const bob = 'usr_gds2_bob';
  const gid = 'grp_gds_02';
  _resetGroupDeviceSyncForTests();

  const init = await initializeNewMlsGroupLocal(alice, 'dev_alice_1');
  await init.finalizeWithServerGroupId(gid);
  const kps = await generateMlsKeyPackagesForDevice(bob, 'dev_bob_1', 1);
  const add = await buildMlsAddMembersCommit(alice, gid, [{ user_id: bob, device_id: 'dev_bob_1', key_package_b64: kps[0].key_package_b64 }]);
  await add.applyLocalCommit();
  await joinMlsGroupFromWelcomeB64(bob, gid, add.mlsWelcomeB64);
  const bob1 = await loadMlsGroupVaultState(bob, gid);

  // Fake server
  let currentEpoch = 1;
  let groupInfo: { epoch: number; b64: string } | null = null;
  const commits: Array<{ epoch: number; mls_commit_b64: string; commit_type: string }> = [];
  const removed: Array<{ user_id: string; device_id?: string }> = [];
  let holdGroupInfoGet: Promise<void> | null = null;
  const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'content-type': 'application/json' } });
  const orig = globalThis.fetch;
  globalThis.fetch = (async (input: any, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input.url);
    const method = (init?.method || 'GET').toUpperCase();
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    if (url.pathname.endsWith('/group-info') && method === 'GET') {
      if (holdGroupInfoGet) await holdGroupInfoGet;
      return groupInfo ? json({ group_id: gid, epoch: groupInfo.epoch, group_info_b64: groupInfo.b64 }) : json({}, 404);
    }
    if (url.pathname.endsWith('/group-info') && method === 'PUT') {
      const ok = body.epoch === currentEpoch && (!groupInfo || groupInfo.epoch < body.epoch);
      if (ok) groupInfo = { epoch: body.epoch, b64: body.group_info_b64 };
      return json({ success: true, stored: ok });
    }
    if (url.pathname.endsWith('/external-join')) {
      if (body.expected_epoch !== currentEpoch) return json({ detail: {} }, 409);
      currentEpoch += 1;
      commits.push({ epoch: currentEpoch, mls_commit_b64: body.mls_commit_b64, commit_type: 'external_join' });
      return json({ success: true, epoch: currentEpoch });
    }
    if (url.pathname.endsWith('/commits') && method === 'GET') {
      const after = Number(url.searchParams.get('after_epoch') || 0);
      return json({ commits: commits.filter((c) => c.epoch > after) });
    }
    if (url.pathname.endsWith('/commits') && method === 'POST') {
      if (body.expected_epoch !== currentEpoch) return json({ detail: {} }, 409);
      currentEpoch += 1;
      commits.push({ epoch: currentEpoch, mls_commit_b64: body.mls_commit_b64, commit_type: body.commit_type });
      removed.push(...(body.removed_members || []));
      return json({ success: true, commit: {}, group: {} });
    }
    return json({}, 404);
  }) as typeof fetch;

  const members = (b2Status: string | null) => [
    { user_id: alice, device_id: 'dev_alice_1', role: 'admin', leaf_index: 0, status: 'active', joined_epoch: 0, removed_epoch: null },
    { user_id: bob, device_id: 'dev_bob_1', role: 'member', leaf_index: 1, status: 'active', joined_epoch: 1, removed_epoch: null },
    ...(b2Status ? [{ user_id: bob, device_id: 'dev_bob_2', role: 'member', leaf_index: 2, status: b2Status, joined_epoch: 2, removed_epoch: null }] : []),
  ];
  const group = (stored: number | null, b2Status: string | null = null): E2EEGroupRecord => ({
    group_id: gid, mls_group_id_b64: '', name: 'g', creator_user_id: alice, current_epoch: currentEpoch,
    ciphersuite: '', history_sharing_mode: 'none', created_at: '', updated_at: '', group_info_epoch: stored, members: members(b2Status),
  });

  try {
    // Bob's first device publishes; Bob's new device joins (epoch 2) but its own GroupInfo upload is
    // "lost" (we drop it), leaving the stored GroupInfo behind at epoch 1.
    assert.deepEqual(await syncGroupDevices(bob, 'dev_bob_1', [group(null)]), []);
    await deleteMlsGroupVaultState(bob, gid);
    assert.deepEqual(await syncGroupDevices(bob, 'dev_bob_2', [group(1)]), [gid]);
    const bob2 = await loadMlsGroupVaultState(bob, gid);
    groupInfo = { epoch: 1, b64: groupInfo!.b64 };
    assert.equal(currentEpoch, 2);

    // Alice has not opened the group (her copy is at epoch 1). The sync sees the stored GroupInfo is
    // behind, catches up on the commits, and publishes epoch 2 so the next new device can join.
    _resetGroupDeviceSyncForTests();
    await syncGroupDevices(alice, 'dev_alice_1', [group(1, 'active')]);
    assert.equal((await loadMlsGroupVaultState(alice, gid))!.epoch, 2);
    assert.equal(groupInfo?.epoch, 2);

    // Bob revokes the new device (lost phone). Alice (admin) takes it out of the group's encryption.
    await syncGroupDevices(alice, 'dev_alice_1', [group(2, 'removed')]);
    assert.deepEqual(removed, [{ user_id: bob, device_id: 'dev_bob_2' }]);
    assert.equal(currentEpoch, 3);
    assert.equal(groupInfo?.epoch, 3);
    // Bob's first device follows; the revoked device cannot read what comes next.
    await saveMlsGroupVaultState(bob, bob1!);
    await processIncomingMlsCommits(bob, gid, commits.filter((c) => c.epoch > 1));
    const after = await encryptMlsGroupMessage(alice, gid, { v: 1, text: 'after revoke', sent_at: 'r' });
    assert.equal((await decryptMlsGroupMessage(bob, gid, after.mlsCiphertextB64)).text, 'after revoke');
    await saveMlsGroupVaultState(bob, bob2!);
    await assert.rejects(decryptMlsGroupMessage(bob, gid, after.mlsCiphertextB64));
    // Active devices are never removed: nothing more happens.
    await syncGroupDevices(alice, 'dev_alice_1', [group(3, null)]);
    assert.equal(removed.length, 1);

    // Account switch while a new device is mid-join: the old run is not shared and applies nothing.
    _resetGroupDeviceSyncForTests();
    await deleteMlsGroupVaultState(bob, gid);
    let release!: () => void;
    holdGroupInfoGet = new Promise<void>((r) => (release = r));
    const bobRun = syncGroupDevices(bob, 'dev_bob_3', [group(3)]);
    const otherRun = syncGroupDevices('usr_gds2_carol', 'dev_carol_1', []);
    assert.notEqual(bobRun, otherRun);
    assert.deepEqual(await otherRun, []);
    holdGroupInfoGet = null;
    release();
    assert.deepEqual(await bobRun, []);
    assert.equal(await loadMlsGroupVaultState(bob, gid), null);
    assert.equal(currentEpoch, 3, 'nothing submitted for the old account');
  } finally {
    globalThis.fetch = orig;
  }
});