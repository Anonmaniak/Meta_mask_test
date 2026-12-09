/**
 * Groups on every device of a member.
 *
 * MLS (RFC 9420) only lets devices that are in a group's ratchet tree read or send in it. Before, a
 * member who signed in on a new phone or browser was never added to the groups they were already in,
 * so that device could neither read new group messages nor send. Now:
 *
 * 1. Every device that is in a group keeps the group's public GroupInfo on the server current: after
 *    its own commits, and whenever the stored one is behind the group's epoch (catching up on the
 *    group's commits first if this device is behind too). A GroupInfo holds the public ratchet tree
 *    and the `external_pub` key; it cannot decrypt anything.
 * 2. A device that belongs to a member of a group but has no state for it joins by itself with an MLS
 *    external commit built from that GroupInfo. The server allows this only for a new device of a
 *    member who is already active in the group, and the other members check the same thing when they
 *    process the commit (mlsGroupService.processIncomingMlsCommits). Nobody else has to be online.
 * 3. A device its owner revoked (lost phone, signed out) is taken out of the group's encryption by a
 *    member device, so it cannot read new group messages. Preferably by the owner's own other device
 *    or an admin; any other member does it if it is still there two minutes later. The server only
 *    accepts this for devices that really are revoked.
 *
 * Every run belongs to one account and device. Signing out or switching account stops it between
 * groups, and nothing it was doing is applied to the new account.
 *
 * Messages sent before the device joined come from the member's encrypted chat history
 * (services/chatHistory.ts), exactly like private chats.
 */
import {
  fetchGroupInfo,
  fetchServerMlsCommits,
  putGroupInfo,
  submitExternalGroupJoin,
  submitServerMlsCommit,
  type E2EEGroupRecord,
} from './e2eeApi.ts';
import { loadMlsGroupVaultState } from './e2eeVault.ts';
import {
  buildMlsExternalJoinCommit,
  buildMlsRemoveMemberCommit,
  exportMlsGroupInfoB64,
  listMlsGroupLeaves,
  processIncomingMlsCommits,
} from './mlsGroupService.ts';

/** group|epoch already published by this tab */
const published = new Set<string>();
/** group -> time of the last join attempt (one try per 30 s per group) */
const lastJoinTry = new Map<string, number>();
/** group|epoch whose commits this tab already tried to catch up on */
const catchUpTried = new Set<string>();
/** group|user|device -> when this tab first saw a revoked device still in the group */
const revokedSeen = new Map<string, number>();
/** group|user|device the server refused to remove (not revoked): not tried again */
const removeRefused = new Set<string>();
const JOIN_RETRY_MS = 30000;
const OTHERS_REMOVE_AFTER_MS = 120000;

/** one run per account+device */
const runs = new Map<string, Promise<string[]>>();
/** the account+device this tab works for now */
let currentOwner: string | null = null;

const ownerOf = (userId: string, deviceId: string) => `${userId}|${deviceId}`;

/** Sign-out / account switch: running work stops before its next group and applies nothing more. */
export function stopGroupDeviceSync(): void {
  currentOwner = null;
}

function isActiveMember(g: E2EEGroupRecord, userId: string): boolean {
  return (g.members || []).some((m) => m.user_id === userId && m.status === 'active');
}

async function localEpoch(userId: string, groupId: string): Promise<number | null> {
  const st = await loadMlsGroupVaultState(userId, groupId).catch(() => null);
  return st ? Number(st.epoch) : null;
}

/** Publishes this device's GroupInfo for its current epoch (once per epoch per tab). */
export async function publishGroupInfo(userId: string, deviceId: string, groupId: string): Promise<boolean> {
  const gi = await exportMlsGroupInfoB64(userId, groupId).catch(() => null);
  if (!gi) return false;
  const key = `${groupId}|${gi.epoch}`;
  if (published.has(key)) return true;
  try {
    await putGroupInfo(groupId, deviceId, gi.epoch, gi.groupInfoB64);
    published.add(key);
    return true;
  } catch {
    return false;
  }
}

async function joinOne(userId: string, deviceId: string, g: E2EEGroupRecord, isCurrent: () => boolean): Promise<boolean> {
  const now = Date.now();
  if (now - (lastJoinTry.get(g.group_id) || 0) < JOIN_RETRY_MS) return false;
  lastJoinTry.set(g.group_id, now);
  let gi;
  try {
    gi = await fetchGroupInfo(g.group_id);
  } catch {
    return false; // nothing published yet: another device of the group publishes it when online
  }
  if (gi.epoch !== g.current_epoch) return false; // behind: a member catches up and refreshes it
  const built = await buildMlsExternalJoinCommit(userId, deviceId, g.group_id, gi.group_info_b64);
  if (!isCurrent()) return false;
  try {
    await submitExternalGroupJoin(g.group_id, deviceId, built.expectedEpoch, built.mlsCommitB64);
  } catch {
    return false; // 409: the group moved on meanwhile; tried again on a later sync
  }
  // The server accepted it; if the account changed in between, this device simply joins again later.
  if (!isCurrent()) return false;
  await built.applyLocalCommit();
  lastJoinTry.delete(g.group_id);
  // Our commit made a new epoch: publish its GroupInfo so the next new device can join too.
  await publishGroupInfo(userId, deviceId, g.group_id);
  return true;
}

/** Takes ONE revoked device out of the group's encryption. Returns true if it made a commit. */
async function removeOneRevokedDevice(
  userId: string,
  deviceId: string,
  g: E2EEGroupRecord,
  isCurrent: () => boolean
): Promise<boolean> {
  const leaves = await listMlsGroupLeaves(userId, g.group_id).catch(() => null);
  if (!leaves) return false;
  const rowStatus = new Map<string, string>();
  for (const m of g.members || []) rowStatus.set(`${m.user_id}|${m.device_id}`, m.status);
  const iAmAdmin = (g.members || []).some((m) => m.user_id === userId && m.status === 'active' && m.role === 'admin');
  const now = Date.now();
  for (const leaf of leaves) {
    const k = `${leaf.userId}|${leaf.deviceId}`;
    // Only leaves whose device the server lists as removed from the group (revoked); never one
    // that is active or that this device does not know about yet (e.g. a device that just joined).
    if (rowStatus.get(k) !== 'removed') continue;
    const seenKey = `${g.group_id}|${k}`;
    if (removeRefused.has(seenKey)) continue;
    if (!revokedSeen.has(seenKey)) revokedSeen.set(seenKey, now);
    const mine = leaf.userId === userId;
    if (!mine && !iAmAdmin && now - (revokedSeen.get(seenKey) || now) < OTHERS_REMOVE_AFTER_MS) continue;

    const built = await buildMlsRemoveMemberCommit(userId, g.group_id, leaf.userId, leaf.deviceId);
    if (!isCurrent()) return false;
    try {
      await submitServerMlsCommit(g.group_id, {
        committer_device_id: deviceId,
        expected_epoch: built.expectedEpoch,
        commit_type: 'remove',
        mls_commit_b64: built.mlsCommitB64,
        removed_members: [{ user_id: leaf.userId, device_id: leaf.deviceId }],
      });
    } catch (e: any) {
      if (e?.status === 403) removeRefused.add(seenKey);
      return false; // 409: someone else changed the group first (maybe removed it already)
    }
    if (!isCurrent()) return false;
    await built.applyLocalCommit();
    revokedSeen.delete(seenKey);
    await publishGroupInfo(userId, deviceId, g.group_id);
    return true;
  }
  return false;
}

/**
 * For every group the member is in: join it on this device if this device is not in it yet, take
 * revoked devices out of it, and refresh the stored GroupInfo when it is behind. Returns the ids of
 * groups joined just now. Concurrent calls for the same account+device share one run.
 */
export function syncGroupDevices(userId: string, deviceId: string, groups: E2EEGroupRecord[]): Promise<string[]> {
  const owner = ownerOf(userId, deviceId);
  currentOwner = owner;
  const existing = runs.get(owner);
  if (existing) return existing;
  const isCurrent = () => currentOwner === owner;
  const run = (async () => {
    const joined: string[] = [];
    for (const g of groups) {
      if (!isCurrent()) break;
      if (!isActiveMember(g, userId)) continue;
      try {
        let ep = await localEpoch(userId, g.group_id);
        if (ep === null) {
          if (await joinOne(userId, deviceId, g, isCurrent)) joined.push(g.group_id);
          continue;
        }
        const stored = g.group_info_epoch;
        const infoBehind = stored === null || stored === undefined || stored < g.current_epoch;

        // The stored GroupInfo is behind and so is this device: catch up on the group's commits once
        // per epoch, so the join information gets refreshed even in a quiet group.
        const tryKey = `${g.group_id}|${g.current_epoch}`;
        if (infoBehind && ep < g.current_epoch && !catchUpTried.has(tryKey)) {
          catchUpTried.add(tryKey);
          const { commits } = await fetchServerMlsCommits(g.group_id, ep);
          if (!isCurrent()) break;
          if (commits.length) ep = (await processIncomingMlsCommits(userId, g.group_id, commits)).epoch;
        }
        if (!isCurrent()) break;
        if (ep !== g.current_epoch) continue;

        if (await removeOneRevokedDevice(userId, deviceId, g, isCurrent)) continue; // published already
        if (infoBehind) await publishGroupInfo(userId, deviceId, g.group_id);
      } catch (err) {
        console.warn('Group device sync skipped a group:', err);
      }
    }
    return joined;
  })().finally(() => {
    runs.delete(owner);
  });
  runs.set(owner, run);
  return run;
}

/** Test helper */
export function _resetGroupDeviceSyncForTests(): void {
  published.clear();
  lastJoinTry.clear();
  catchUpTried.clear();
  revokedSeen.clear();
  removeRefused.clear();
  runs.clear();
  currentOwner = null;
}