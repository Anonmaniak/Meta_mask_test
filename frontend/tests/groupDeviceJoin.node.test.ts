import test from 'node:test';
import assert from 'node:assert/strict';
import { loadMlsGroupVaultState, saveMlsGroupVaultState } from '../src/services/e2eeVault.ts';
import {
  generateMlsKeyPackagesForDevice,
  initializeNewMlsGroupLocal,
  buildMlsAddMembersCommit,
  joinMlsGroupFromWelcomeB64,
  processIncomingMlsCommits,
  encryptMlsGroupMessage,
  decryptMlsGroupMessage,
  exportMlsGroupInfoB64,
  buildMlsExternalJoinCommit,
  hasLocalMlsGroupState,
  getMlsCiphersuite,
  encodeMlsCredentialIdentity,
} from '../src/services/mlsGroupService.ts';
import { joinGroupExternal } from 'ts-mls/createCommit.js';
import { decodeGroupInfo } from 'ts-mls/groupInfo.js';
import { generateKeyPackage } from 'ts-mls/keyPackage.js';
import { defaultCapabilities } from 'ts-mls/defaultCapabilities.js';
import { defaultLifetime } from 'ts-mls/lifetime.js';
import { encodeMlsMessage } from 'ts-mls/message.js';
import { base64ToBytes, bytesToBase64 } from '../src/services/e2eeVault.ts';

// Two devices of the same member share one vault key in this single test process, so each device's
// group state is swapped in and out explicitly (in the app each device has its own browser vault).
async function snapshot(uid: string, gid: string) {
  const s = await loadMlsGroupVaultState(uid, gid);
  assert.ok(s);
  return s;
}

test('A member signs in on a NEW device: it joins the group by itself, then reads and sends', async () => {
  const alice = 'usr_gdj_alice';
  const bob = 'usr_gdj_bob';
  const gid = 'grp_gdj_external_join_01';

  // Alice creates the group and adds Bob's first device (as today).
  const init = await initializeNewMlsGroupLocal(alice, 'dev_alice_1');
  await init.finalizeWithServerGroupId(gid);
  const bobKps = await generateMlsKeyPackagesForDevice(bob, 'dev_bob_1', 1);
  const add = await buildMlsAddMembersCommit(alice, gid, [
    { user_id: bob, device_id: 'dev_bob_1', key_package_b64: bobKps[0].key_package_b64 },
  ]);
  await add.applyLocalCommit();
  await joinMlsGroupFromWelcomeB64(bob, gid, add.mlsWelcomeB64);

  // Bob's first device publishes the GroupInfo (in the app: after every epoch change).
  const gi = await exportMlsGroupInfoB64(bob, gid);
  assert.ok(gi);
  assert.equal(gi.epoch, 1);
  const bob1 = await snapshot(bob, gid);

  // Bob's NEW device (empty browser): no group state yet; joins with the GroupInfo alone.
  const join = await buildMlsExternalJoinCommit(bob, 'dev_bob_2', gid, gi.groupInfoB64);
  assert.equal(join.expectedEpoch, 1);
  assert.equal(await join.applyLocalCommit(), 2);
  const bob2 = await snapshot(bob, gid);

  // Everyone else processes the external commit from the commit feed.
  assert.equal((await processIncomingMlsCommits(alice, gid, [{ epoch: 2, mls_commit_b64: join.mlsCommitB64 }])).epoch, 2);
  await saveMlsGroupVaultState(bob, bob1);
  assert.equal((await processIncomingMlsCommits(bob, gid, [{ epoch: 2, mls_commit_b64: join.mlsCommitB64 }])).epoch, 2);
  const bob1After = await snapshot(bob, gid);

  // Alice writes: both of Bob's devices read it.
  const m = await encryptMlsGroupMessage(alice, gid, { v: 1, text: 'hello both devices', sent_at: 'x' });
  assert.equal((await decryptMlsGroupMessage(bob, gid, m.mlsCiphertextB64)).text, 'hello both devices');
  await saveMlsGroupVaultState(bob, bob2);
  assert.equal((await decryptMlsGroupMessage(bob, gid, m.mlsCiphertextB64)).text, 'hello both devices');

  // The new device sends: Alice and Bob's first device read it.
  const reply = await encryptMlsGroupMessage(bob, gid, { v: 1, text: 'sent from my new phone', sent_at: 'y' });
  assert.equal((await decryptMlsGroupMessage(alice, gid, reply.mlsCiphertextB64)).text, 'sent from my new phone');
  const bob2After = await snapshot(bob, gid);
  await saveMlsGroupVaultState(bob, bob1After);
  assert.equal((await decryptMlsGroupMessage(bob, gid, reply.mlsCiphertextB64)).text, 'sent from my new phone');
  await saveMlsGroupVaultState(bob, bob2After);
  assert.equal(await hasLocalMlsGroupState(bob, gid), true);
});

test('Someone who is not in the group cannot join it this way, even with the GroupInfo', async () => {
  const alice = 'usr_gdj2_alice';
  const mallory = 'usr_gdj2_mallory';
  const gid = 'grp_gdj_external_join_02';
  const init = await initializeNewMlsGroupLocal(alice, 'dev_alice_1');
  await init.finalizeWithServerGroupId(gid);
  const gi = await exportMlsGroupInfoB64(alice, gid);
  assert.ok(gi);

  // The app refuses before building anything.
  await assert.rejects(buildMlsExternalJoinCommit(mallory, 'dev_mallory_1', gid, gi.groupInfoB64), /no device in this group/);

  // A hand-made external commit (e.g. injected by a malicious server) is refused by the members.
  const cs = await getMlsCiphersuite();
  const [groupInfo] = decodeGroupInfo(base64ToBytes(gi.groupInfoB64), 0)!;
  const kp = await generateKeyPackage(
    { credentialType: 'basic', identity: encodeMlsCredentialIdentity(mallory, 'dev_mallory_1') },
    defaultCapabilities(),
    defaultLifetime,
    [],
    cs
  );
  const { publicMessage } = await joinGroupExternal(groupInfo, kp.publicPackage, kp.privatePackage, false, cs);
  const forged = bytesToBase64(encodeMlsMessage({ version: 'mls10', wireformat: 'mls_public_message', publicMessage }));
  await assert.rejects(
    processIncomingMlsCommits(alice, gid, [{ epoch: 1, mls_commit_b64: forged }]),
    /not in the group/
  );
  // Alice's state did not move.
  assert.equal((await loadMlsGroupVaultState(alice, gid))!.epoch, 0);
});
