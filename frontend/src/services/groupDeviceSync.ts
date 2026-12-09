/**
 * Groups on every device of a member.
 *
 * MLS (RFC 9420) only lets devices that are in a group's ratchet tree read or send in it. Before, a
 * member who signed in on a new phone or browser was never added to the groups they were already in,
 * so that device could neither read new group messages nor send. Now:
 *
 * 1. Every device that is in a group keeps the group's public GroupInfo on the server current: after
 *    its own commits, and whenever the stored one is behind the group's epoch. A GroupInfo holds the
 *    public ratchet tree and the `external_pub` key; it cannot decrypt anything.
 * 2. A device that belongs to a member of a group but has no state for it joins by itself with an MLS
 *    external commit built from that GroupInfo. The server allows this only for a new device of a
 *    member who is already active in the group, and the other members check the same thing when they
 *    process the commit (mlsGroupService.processIncomingMlsCommits). Nobody else has to be online.
 *
 * Messages sent before the device joined come from the member's encrypted chat history
 * (services/chatHistory.ts), exactly like private chats.
 */
import {
  fetchGroupInfo,
  putGroupInfo,
  submitExternalGroupJoin,
  type E2EEGroupRecord,
} from './e2eeApi.ts';
import { loadMlsGroupVaultState } from './e2eeVault.ts';
import { buildMlsExternalJoinCommit, exportMlsGroupInfoB64 } from './mlsGroupService.ts';

/** group|epoch already published by this tab */
const published = new Set<string>();
/** group -> time of the last join attempt (one try per 30 s per group) */
const lastJoinTry = new Map<string, number>();
const JOIN_RETRY_MS = 30000;
let running: Promise<string[]> | null = null;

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

async function joinOne(userId: string, deviceId: string, g: E2EEGroupRecord): Promise<boolean> {
  const now = Date.now();
  if (now - (lastJoinTry.get(g.group_id) || 0) < JOIN_RETRY_MS) return false;
  lastJoinTry.set(g.group_id, now);
  let gi;
  try {
    gi = await fetchGroupInfo(g.group_id);
  } catch {
    return false; // nothing published yet: another device of the group publishes it when online
  }
  if (gi.epoch !== g.current_epoch) return false; // behind; a member refreshes it shortly
  const built = await buildMlsExternalJoinCommit(userId, deviceId, g.group_id, gi.group_info_b64);
  try {
    await submitExternalGroupJoin(g.group_id, deviceId, built.expectedEpoch, built.mlsCommitB64);
  } catch {
    return false; // 409: the group moved on meanwhile; tried again on a later sync
  }
  await built.applyLocalCommit();
  lastJoinTry.delete(g.group_id);
  // Our commit made a new epoch: publish its GroupInfo so the next new device can join too.
  await publishGroupInfo(userId, deviceId, g.group_id);
  return true;
}

/**
 * For every group the member is in: join it on this device if this device is not in it yet, and
 * refresh the stored GroupInfo when it is behind. Returns the ids of groups joined just now.
 * Concurrent calls share one run.
 */
export function syncGroupDevices(userId: string, deviceId: string, groups: E2EEGroupRecord[]): Promise<string[]> {
  if (running) return running;
  running = (async () => {
    const joined: string[] = [];
    for (const g of groups) {
      if (!isActiveMember(g, userId)) continue;
      try {
        const ep = await localEpoch(userId, g.group_id);
        if (ep === null) {
          if (await joinOne(userId, deviceId, g)) joined.push(g.group_id);
          continue;
        }
        const stored = g.group_info_epoch;
        if (ep === g.current_epoch && (stored === null || stored === undefined || stored < g.current_epoch)) {
          await publishGroupInfo(userId, deviceId, g.group_id);
        }
      } catch (err) {
        console.warn('Group device sync skipped a group:', err);
      }
    }
    return joined;
  })().finally(() => {
    running = null;
  });
  return running;
}

/** Test helper */
export function _resetGroupDeviceSyncForTests(): void {
  published.clear();
  lastJoinTry.clear();
  running = null;
}
