/**
 * Chat Platform REST + Public WebSocket Client (`/api/platform/*` & `/ws/public-chat`).
 *
 * Covers:
 * - Open Public Chat (readable feed, cursor pagination, edit/delete, real-time `/ws/public-chat`)
 * - Username Search Directory, Extended Profile, Identity/Wallet History, User Blocks,
 *   DM Read Receipts & Abuse Reporting
 * - Membership: one admin-set monthly ETH price (a year = 12 x), payments verified on-chain by the server
 * - Group Access Policies (`visibility`, invitation), Public Group Discovery, Join Requests & Leave Group
 * - RBAC Admin Console (`superadmin` / `moderator` / break-glass `X-Admin-Token`) & Audit Logs
 */

import { getBaseApiUrl } from './api.ts';
import type { RpcNetworkStatus } from '../types';
import {
  resilientFetch,
  backoffDelay,
  onWake,
  reconnectJitterMs,
  serverFullDelayMs,
  type ResilientFetchOptions,
} from './resilientFetch.ts';
import {
  getE2EESessionId,
  getE2EESessionToken,
  setE2EESessionToken,
  type E2EEAccountProfile,
  type E2EEGroupAccessPolicy,
} from './e2eeApi.ts';

export interface PublicChatMessageRecord {
  seq: number;
  message_id: string;
  author_user_id: string | null;
  guest_id: string | null;
  display_name: string;
  is_guest: boolean;
  content: string;
  edited_at: string | null;
  deleted_at?: string | null;
  created_at: string;
  /** Files and images posted with the message (Members' room files are not end-to-end encrypted). */
  attachments?: PublicChatAttachmentRecord[];
  /** emoji -> user ids (one reaction per member) */
  reactions?: Record<string, string[]>;
  /** The message this one replies to (id), and the quote the server built from it. */
  reply_to_message_id?: string | null;
  reply_to?: PublicChatReplyQuote | null;
}

/** Quote on top of a Members' room reply. `available` is false when the original was deleted or blocked. */
export interface PublicChatReplyQuote {
  message_id: string;
  author_user_id: string | null;
  display_name: string | null;
  preview: string | null;
  available: boolean;
}

export interface PublicChatAttachmentRecord {
  attachment_id: string;
  file_name: string;
  mime_type: string;
  kind: 'image' | 'video' | 'audio' | 'file';
  size_bytes: number;
}

export interface PublicChatFeedResponse {
  room: string;
  security_notice: string;
  messages: PublicChatMessageRecord[];
  next_before_seq: number | null;
  /** Pinned Members' room messages (newest first, up to 3) */
  pins?: Array<{ message_id: string; pinned_by: string; pinned_at: string | null }>;
  online: {
    watching?: number;
    active_live?: number;
    authenticated_users?: number;
    public_viewers: number;
  };
  policy: {
    guest_read_enabled: boolean;
    guest_posting_enabled: boolean;
    max_length: number;
    edit_window_seconds: number;
    retention_days?: number;
    max_file_bytes?: number;
    max_files_per_message?: number;
  };
}

export interface DirectoryUserRecord {
  user_id: string;
  username: string | null;
  display_name: string | null;
  bio: string | null;
  primary_wallet: string | null;
  online: boolean;
  created_at: string;
}

export interface PaymentRecord {
  payment_id: string;
  user_id: string;
  wallet_address: string | null;
  amount_atomic: string;
  amount_formatted: string;
  currency: string;
  network: string;
  chain_id: number | null;
  status: 'pending' | 'verified' | 'failed' | 'cancelled' | 'reversed';
  transaction_reference: string;
  block_number: number | null;
  verification_source: string;
  verified_at: string | null;
  error_message: string | null;
  retry_count: number;
  metadata: Record<string, any>;
  created_at: string;
  updated_at: string;
  /** Admin payments list only: the member's @username (null if they have none). */
  member_username?: string | null;
}

export interface DiscoverableGroupRecord {
  group_id: string;
  name: string;
  creator_user_id: string;
  current_epoch: number;
  ciphersuite: string;
  description: string;
  visibility: 'public' | 'invite_only';
  require_invitation: boolean;
  eligible?: boolean;
  eligibility_reason?: string;
  active_member_count: number;
  is_member: boolean;
  created_at: string;
}

/** One billing plan: what to pay in ETH and how many days of access it buys. */
export interface BillingPlan {
  eth: string;
  wei: string;
  days: number;
}

export type BillingPeriod = 'monthly' | 'yearly';

export interface BillingPlans {
  monthly: BillingPlan;
  yearly: BillingPlan;
}

/** Membership price: ONE monthly amount in ETH set by the admin; a year costs exactly 12 x. */
export interface PlatformPricing {
  /** False until the admin has set a price: payments are closed (membership is NOT free). */
  price_configured: boolean;
  /** The admin set the price to 0: membership is free for everyone. */
  membership_free: boolean;
  currency: 'ETH';
  /** The monthly plan again (older code reads these). */
  platform_entry_fee_eth: string;
  platform_entry_fee_wei: string;
  plans: BillingPlans;
  quoted_at?: string;
  authorized_payment_destination: string | null;
  allowed_payment_chain_ids: number[];
  /** True for a few minutes after the admin changed the price, payment address or network. */
  payments_updating?: boolean;
  payments_updating_until?: string | null;
}

export interface SubscriptionRecord {
  scope_type: 'platform' | 'group';
  scope_id: string;
  paid_until: string | null;
  last_period: BillingPeriod;
  active: boolean;
}

export interface GroupSubscriptionRecord extends SubscriptionRecord {
  group_id: string;
  group_name: string;
}

export interface PlatformMembershipStatus {
  user_id: string;
  wallet_address: string | null;
  is_platform_paid: boolean;
  platform_paid_at: string | null;
  /** When the current membership period ends (null = never paid). */
  platform_paid_until: string | null;
  platform_period: BillingPeriod | null;
  /** The admin set the monthly price to 0: nothing to pay. */
  membership_is_free: boolean;
  /** The member's most recent payment and where it stands (null = never submitted one). */
  latest_payment?: LatestPaymentSummary | null;
  total_verified_wei?: string;
  total_verified_eth?: string;
  group_subscriptions: GroupSubscriptionRecord[];
  /** Free membership given by an admin (null = none). Absent on older servers. */
  platform_free_access?: FreeAccessPeriod | null;
  /** Groups an admin gave this member free access to. Absent on older servers. */
  group_free_access?: Array<FreeAccessPeriod & { group_id: string; group_name: string }>;
  pricing: PlatformPricing;
}

export interface LatestPaymentSummary {
  payment_id: string;
  status: 'pending' | 'verified' | 'failed' | string;
  purpose: string;
  transaction_reference: string;
  chain_id: number | null;
  amount_eth: string | null;
  billing_period: BillingPeriod | null;
  /** The minimum this payment had to be (ETH), when known. */
  required_eth: string | null;
  error_message: string | null;
  created_at: string | null;
  verified_at: string | null;
}

/** How long a free-access grant lasts: until a date, or with no end date. */
export interface FreeAccessPeriod {
  expires_at: string | null;
  lifetime: boolean;
}

/** One free-access grant, as the admin console sees it. */
export interface AccessGrant extends FreeAccessPeriod {
  user_id: string;
  username: string | null;
  scope_type: 'platform' | 'group';
  /** 'platform' or the group id */
  scope_id: string;
  group_name: string | null;
  granted_by: string;
  note: string;
  created_at: string | null;
  revoked_at: string | null;
  revoked_by: string | null;
  active: boolean;
}

/** "Mar 3, 2027" for a date, or "—". */
export function formatDate(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? '—'
    : d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

/** Whole days left until `iso` (0 when passed). */
export function daysLeft(iso?: string | null): number {
  if (!iso) return 0;
  const ms = new Date(iso).getTime() - Date.now();
  return ms > 0 ? Math.ceil(ms / 86400000) : 0;
}

export interface GroupJoinRequestRecord {
  request_id: string;
  group_id: string;
  user_id: string;
  username: string | null;
  invite_code: string | null;
  status: string;
  created_at: string;
}

function buildPlatformHeaders(adminToken?: string | null): Record<string, string> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  const sessionTok = getE2EESessionToken();
  if (sessionTok) {
    headers['Authorization'] = `Bearer ${sessionTok}`;
  }
  const sessionId = getE2EESessionId();
  if (sessionId) {
    headers['X-Session-Id'] = sessionId;
  }
  if (adminToken && adminToken.trim()) {
    headers['X-Admin-Token'] = adminToken.trim();
  }
  return headers;
}

/** Tells the app that a request was refused because membership is missing or expired. */
export function announcePaymentRequired(message: string): void {
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('zyphra:payment-required', { detail: { message } }));
  }
}

async function platformFetch<T>(
  path: string,
  init?: RequestInit,
  adminToken?: string | null,
  resilientOpts?: ResilientFetchOptions
): Promise<T> {
  const base = getBaseApiUrl();
  const hadToken = Boolean(!adminToken && (getE2EESessionToken() || getE2EESessionId()));
  const res = await resilientFetch(
    `${base}/platform${path}`,
    {
      ...init,
      credentials: 'include',
      headers: {
        ...buildPlatformHeaders(adminToken),
        ...((init?.headers as Record<string, string>) || {}),
      },
    },
    resilientOpts
  );
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('text/html')) {
    throw new Error(
      `Expected JSON response from backend but received HTML (HTTP ${res.status}). Verify API proxy or backend URL.`
    );
  }
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg =
      typeof json.detail === 'string'
        ? json.detail
        : typeof json.detail?.message === 'string'
          ? json.detail.message
          : Array.isArray(json.summary) && json.summary.length > 0
            ? json.summary.join('; ')
            : json.error || `HTTP ${res.status}`;
    const err: any = new Error(msg);
    err.status = res.status;
    err.detail = json.detail;
    if (res.status === 401 && !adminToken && hadToken) {
      setE2EESessionToken(null);
      if (typeof window !== 'undefined') {
        window.dispatchEvent(new CustomEvent('zyphra:session-expired', { detail: { message: msg } }));
      }
    }
    // 402 = membership missing or expired: let the app send the member to Payments to renew.
    if (res.status === 402 && !adminToken) announcePaymentRequired(msg);
    throw err;
  }
  return json as T;
}

let inMemoryGuestToken: string | null = null;

// ----------------------------------------------------------------------------
// Admin Console login (/Admin456). The session token lives in sessionStorage only
// (cleared when the tab closes) and is sent as X-Admin-Token.
// ----------------------------------------------------------------------------
const ADMIN_SESSION_KEY = 'zyphra_admin_session';

export function getStoredAdminSession(): string | null {
  try {
    return sessionStorage.getItem(ADMIN_SESSION_KEY);
  } catch {
    return null;
  }
}

function storeAdminSession(token: string | null): void {
  try {
    if (token) sessionStorage.setItem(ADMIN_SESSION_KEY, token);
    else sessionStorage.removeItem(ADMIN_SESSION_KEY);
  } catch {
    // ignore storage failures
  }
}

export async function adminLogin(loginId: string, password: string): Promise<string> {
  const res = await platformFetch<{ token: string }>('/admin/login', {
    method: 'POST',
    body: JSON.stringify({ login_id: loginId, password }),
  });
  storeAdminSession(res.token);
  return res.token;
}

export async function adminSessionValid(token: string): Promise<boolean> {
  try {
    await platformFetch('/admin/session', undefined, token);
    return true;
  } catch {
    return false;
  }
}

export async function adminLogout(token: string | null): Promise<void> {
  try {
    if (token) await platformFetch('/admin/logout', { method: 'POST' }, token);
  } catch {
    // best effort
  } finally {
    storeAdminSession(null);
  }
}

export function getOrCreateGuestSessionToken(): string {
  if (!inMemoryGuestToken) {
    const rand = new Uint8Array(12);
    crypto.getRandomValues(rand);
    inMemoryGuestToken = Array.from(rand)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return inMemoryGuestToken;
}

// ============================================================================
// 1. OPEN PUBLIC CHAT + REAL-TIME WEBSOCKET
// ============================================================================

export async function fetchPublicChatFeed(
  beforeSeq?: number | null,
  limit = 50,
  walletAddress?: string | null
): Promise<PublicChatFeedResponse> {
  const qs = new URLSearchParams({ limit: String(limit) });
  if (beforeSeq && beforeSeq > 0) {
    qs.set('before_seq', String(beforeSeq));
  }
  const extraHeaders: Record<string, string> = {};
  if (walletAddress && walletAddress.trim()) {
    extraHeaders['X-Wallet-Address'] = walletAddress.trim();
  }
  return platformFetch(`/public-chat/messages?${qs.toString()}`, {
    headers: extraHeaders,
  });
}

export async function postPublicChatMessage(
  content: string,
  forceAuthed = false,
  attachmentIds: string[] = [],
  replyToMessageId: string | null = null
): Promise<{
  success: boolean;
  message: PublicChatMessageRecord;
}> {
  const isAuthed = forceAuthed || Boolean(getE2EESessionToken());
  return platformFetch(
    '/public-chat/messages',
    {
      method: 'POST',
      body: JSON.stringify({
        content,
        guest_token: isAuthed ? undefined : getOrCreateGuestSessionToken(),
        attachment_ids: attachmentIds.length ? attachmentIds : undefined,
        reply_to_message_id: replyToMessageId || undefined,
      }),
    },
    undefined,
    { retryOn503: true }
  );
}

function fileToBase64(file: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => {
      const res = String(r.result || '');
      resolve(res.slice(res.indexOf(',') + 1));
    };
    r.onerror = () => reject(new Error('Could not read the file.'));
    r.readAsDataURL(file);
  });
}

/** Uploads one file for the Members' room; attach the returned id when posting the message. */
export async function uploadPublicChatAttachment(file: File): Promise<{ success: boolean; attachment: PublicChatAttachmentRecord }> {
  const data_b64 = await fileToBase64(file);
  return platformFetch('/public-chat/attachments', {
    method: 'POST',
    body: JSON.stringify({ file_name: file.name || 'file', mime_type: file.type || 'application/octet-stream', data_b64 }),
  });
}

/** Downloads a Members' room file (with the member's session) as a Blob of the right type. */
export async function fetchPublicChatAttachmentBlob(attachmentId: string, mimeType?: string): Promise<Blob> {
  const base = getBaseApiUrl();
  const headers = buildPlatformHeaders();
  delete headers['Content-Type'];
  const res = await resilientFetch(`${base}/platform/public-chat/attachments/${encodeURIComponent(attachmentId)}`, {
    credentials: 'include',
    headers,
  });
  if (!res.ok) {
    const json = await res.json().catch(() => ({}) as any);
    const err: any = new Error(typeof json.detail === 'string' ? json.detail : `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  const buf = await res.arrayBuffer();
  // The server sends non-images as application/octet-stream; restore the real type for playback/saving.
  return new Blob([buf], { type: mimeType || res.headers.get('X-Zyphra-File-Type') || 'application/octet-stream' });
}

export async function editPublicChatMessage(
  messageId: string,
  content: string
): Promise<{ success: boolean; message_id: string; content: string; edited_at: string }> {
  return platformFetch(`/public-chat/messages/${encodeURIComponent(messageId)}`, {
    method: 'PATCH',
    body: JSON.stringify({ content }),
  });
}

export async function deletePublicChatMessage(
  messageId: string,
  reason = '',
  adminToken?: string | null
): Promise<{ success: boolean; message_id: string }> {
  const qs = reason ? `?reason=${encodeURIComponent(reason)}` : '';
  return platformFetch(
    `/public-chat/messages/${encodeURIComponent(messageId)}${qs}`,
    { method: 'DELETE' },
    adminToken
  );
}



function resolveWsBaseUrl(wsPath: string): string {
  const apiBase = getBaseApiUrl().replace(/\/api\/?$/, '');
  if (apiBase.startsWith('https://')) {
    return `wss://${apiBase.slice('https://'.length)}${wsPath}`;
  }
  if (apiBase.startsWith('http://')) {
    return `ws://${apiBase.slice('http://'.length)}${wsPath}`;
  }
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}${wsPath}`;
}

function closeWebSocketSafely(target: WebSocket | null): void {
  if (!target) return;
  target.onmessage = null;
  target.onclose = null;
  target.onerror = null;
  if (target.readyState === WebSocket.CONNECTING) {
    target.onopen = () => {
      try {
        target.close();
      } catch {
        // ignore
      }
    };
    return;
  }
  target.onopen = null;
  if (target.readyState === WebSocket.OPEN) {
    try {
      target.close();
    } catch {
      // ignore
    }
  }
}

export function connectPublicChatWebSocket(
  onEvent: (evt: Record<string, any>) => void,
  initialWalletAddress?: string | null
): { close: () => void; setMemberWallet: (walletAddress: string | null) => void } {
  if (typeof WebSocket === 'undefined') {
    return { close: () => { }, setMemberWallet: () => { } };
  }

  let closed = false;
  let currentWallet: string | null = initialWalletAddress ? initialWalletAddress.trim() : null;
  let ws: WebSocket | null = null;
  let pingTimer: ReturnType<typeof setInterval> | null = null;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let hasConnectedBefore = false;

  let reconnectAttempts = 0;
  const scheduleReconnect = (delayMs?: number) => {
    if (closed) return;
    if (reconnectTimer) clearTimeout(reconnectTimer);
    reconnectTimer = setTimeout(openSocket, delayMs ?? backoffDelay(reconnectAttempts++, 15000) + reconnectJitterMs());
  };
  // Laptop woke up / network is back / tab visible again: reconnect right away.
  const stopWake = onWake(() => {
    if (closed) return;
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
    reconnectAttempts = 0;
    if (reconnectTimer) clearTimeout(reconnectTimer);
    openSocket();
  });

  const getWsUrl = (): string => {
    const connectedFlag = currentWallet ? '1' : '0';
    return `${resolveWsBaseUrl('/ws/public-chat')}?connected=${connectedFlag}`;
  };

  const openSocket = () => {
    if (closed) return;
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
    try {
      ws = new WebSocket(getWsUrl());
      ws.onopen = () => {
        // Members-only stream: the first frame must authenticate a paid session.
        const sessionToken = getE2EESessionToken();
        if (sessionToken && ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'auth', token: sessionToken }));
        }
        reconnectAttempts = 0;
        if (hasConnectedBefore) {
          // Messages may have been missed while offline: tell the UI to re-sync the feed.
          onEvent({ type: 'ws_reconnected' });
        }
        hasConnectedBefore = true;
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(
            JSON.stringify({
              type: 'presence_status',
              wallet_address: currentWallet,
            })
          );
        }
        pingTimer = setInterval(() => {
          if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'ping' }));
          }
        }, 20000);
      };
      ws.onmessage = (ev) => {
        try {
          const parsed = JSON.parse(String(ev.data));
          if (parsed && parsed.type) {
            onEvent(parsed);
          }
        } catch {
          // ignore malformed frames
        }
      };
      ws.onclose = (ev) => {
        if (pingTimer) clearInterval(pingTimer);
        // 4401 = not signed in / session ended, 4402 = membership not paid, 4403 = account suspended:
        // retrying cannot help.
        if (ev.code === 4401 || ev.code === 4402 || ev.code === 4403) {
          onEvent({ type: 'ws_unauthorized', code: ev.code });
          return;
        }
        // 4503 = server full, 4429 = this member already has too many live connections: retry slowly.
        if (ev.code === 4503 || ev.code === 4429) {
          // The server is full right now: tell the page (it falls back to refreshing) and retry slowly.
          onEvent({ type: 'ws_capacity' });
          scheduleReconnect(serverFullDelayMs());
          return;
        }
        scheduleReconnect();
      };
    } catch {
      scheduleReconnect();
    }
  };

  openSocket();

  return {
    setMemberWallet(walletAddress: string | null) {
      const next = walletAddress && walletAddress.trim() ? walletAddress.trim() : null;
      if (next === currentWallet) return;
      currentWallet = next;
      if (ws && ws.readyState === WebSocket.OPEN) {
        try {
          ws.send(
            JSON.stringify({
              type: 'presence_status',
              wallet_address: currentWallet,
            })
          );
        } catch {
          // ignore send errors on closing socket
        }
      }
    },
    close() {
      closed = true;
      stopWake();
      if (pingTimer) clearInterval(pingTimer);
      if (reconnectTimer) clearTimeout(reconnectTimer);
      closeWebSocketSafely(ws);
      ws = null;
    },
  };
}

export function connectMemberPresenceWebSocket(
  walletAddress: string
): { close: () => void; updateWallet: (nextWallet: string) => void } {
  if (typeof WebSocket === 'undefined' || !walletAddress.trim()) {
    return { close: () => { }, updateWallet: () => { } };
  }

  let closed = false;
  let currentWallet = walletAddress.trim();
  let ws: WebSocket | null = null;
  let pingTimer: ReturnType<typeof setInterval> | null = null;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  let reconnectAttempts = 0;
  const scheduleReconnect = (delayMs?: number) => {
    if (closed) return;
    if (reconnectTimer) clearTimeout(reconnectTimer);
    reconnectTimer = setTimeout(openSocket, delayMs ?? backoffDelay(reconnectAttempts++, 15000) + reconnectJitterMs());
  };
  // Laptop woke up / network is back / tab visible again: reconnect right away.
  const stopWake = onWake(() => {
    if (closed) return;
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
    reconnectAttempts = 0;
    if (reconnectTimer) clearTimeout(reconnectTimer);
    openSocket();
  });

  const openSocket = () => {
    if (closed) return;
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
    try {
      ws = new WebSocket(resolveWsBaseUrl('/ws/member-presence'));
      ws.onopen = () => {
        reconnectAttempts = 0;
        if (ws && ws.readyState === WebSocket.OPEN) {
          // The server counts the SIGNED-IN member from this session token (the wallet is informational).
          ws.send(
            JSON.stringify({
              type: 'member_online',
              token: getE2EESessionToken(),
              wallet_address: currentWallet,
            })
          );
        }
        pingTimer = setInterval(() => {
          if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'ping' }));
          }
        }, 20000);
      };
      ws.onclose = (ev) => {
        if (pingTimer) clearInterval(pingTimer);
        // 4401/4402/4403 = not signed in or session ended / not paid / suspended: retrying cannot help
        // (the app opens a new presence socket after the next sign-in). 4503/4429 = full: retry slowly.
        if (ev.code === 4401 || ev.code === 4402 || ev.code === 4403) return;
        if (ev.code === 4503 || ev.code === 4429) scheduleReconnect(serverFullDelayMs());
        else scheduleReconnect();
      };
    } catch {
      scheduleReconnect();
    }
  };

  openSocket();

  return {
    updateWallet(nextWallet: string) {
      const cleaned = nextWallet.trim();
      if (!cleaned) return;
      currentWallet = cleaned;
      if (ws && ws.readyState === WebSocket.OPEN) {
        try {
          ws.send(
            JSON.stringify({
              type: 'member_online',
              wallet_address: currentWallet,
            })
          );
        } catch {
          // ignore
        }
      }
    },
    close() {
      closed = true;
      stopWake();
      if (pingTimer) clearInterval(pingTimer);
      if (reconnectTimer) clearTimeout(reconnectTimer);
      closeWebSocketSafely(ws);
      ws = null;
    },
  };
}

// ============================================================================
// 2. SEARCH, PROFILE, HISTORY, BLOCKS, READ RECEIPTS & ABUSE REPORTS
// ============================================================================

export async function searchUsers(query = '', limit = 25): Promise<{ users: DirectoryUserRecord[] }> {
  const qs = new URLSearchParams({ q: query, limit: String(limit) });
  return platformFetch(`/users/search?${qs.toString()}`);
}

export async function updateMyProfile(payload: {
  display_name?: string | null;
  bio?: string | null;
  show_online_presence?: boolean;
  send_read_receipts?: boolean;
}): Promise<{ success: boolean; user: E2EEAccountProfile }> {
  return platformFetch('/profile', {
    method: 'PATCH',
    body: JSON.stringify(payload),
  });
}

export async function fetchMyIdentityHistory(): Promise<{
  user_id: string;
  username_history: Array<{
    history_id: string;
    old_username: string | null;
    new_username: string;
    reserved_until: string | null;
    changed_at: string;
  }>;
  wallets: Array<{
    wallet_address: string;
    is_primary: boolean;
    status: string;
    linked_at: string;
    revoked_at?: string | null;
  }>;
  wallet_history: Array<{
    history_id: string;
    action: string;
    old_wallet_address: string | null;
    new_wallet_address: string;
    created_at: string;
  }>;
}> {
  return platformFetch('/profile/history');
}

export async function fetchBlockedUsers(): Promise<{
  blocked_users: Array<{
    blocked_user_id: string;
    username: string | null;
    display_name: string | null;
    reason: string;
    created_at: string;
  }>;
}> {
  return platformFetch('/blocks');
}

export async function blockUser(targetUserId: string, reason = ''): Promise<{ success: boolean }> {
  return platformFetch('/blocks', {
    method: 'POST',
    body: JSON.stringify({ target_user_id: targetUserId, reason }),
  });
}

export async function unblockUser(targetUserId: string): Promise<{ success: boolean }> {
  return platformFetch(`/blocks/${encodeURIComponent(targetUserId)}`, {
    method: 'DELETE',
  });
}

export async function sendDmReadReceipt(
  peerUserId: string,
  lastReadSeq: number
): Promise<{ success: boolean; receipt: any }> {
  return platformFetch('/dm/read-receipt', {
    method: 'POST',
    body: JSON.stringify({ peer_user_id: peerUserId, last_read_seq: lastReadSeq }),
  });
}

export async function fetchDmReadReceipts(peerUserId: string): Promise<{
  receipts: Record<string, { last_read_seq: number; updated_at: string }>;
}> {
  return platformFetch(`/dm/read-receipts/${encodeURIComponent(peerUserId)}`);
}

export async function submitAbuseReport(payload: {
  scope_type: 'public_chat' | 'dm' | 'group' | 'user';
  scope_id: string;
  reason: string;
  details?: string;
  target_user_id?: string | null;
  message_id?: string | null;
}): Promise<{ success: boolean; report: any }> {
  return platformFetch('/reports', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

// ============================================================================
// 3. MEMBERSHIP PAYMENTS (verified on-chain by the server)
// ============================================================================

export async function submitPaymentForVerification(
  transactionReference: string,
  chainId?: number,
  purpose: 'platform_entry' | 'group_entry' = 'platform_entry',
  groupId?: string,
  /** 'auto' = the server picks yearly if the amount covers a year, otherwise monthly. */
  billingPeriod: BillingPeriod | 'auto' = 'monthly'
): Promise<{
  success: boolean;
  status: string;
  payment: PaymentRecord;
  already_verified?: boolean;
  user?: E2EEAccountProfile;
  is_platform_paid?: boolean;
  billing_period?: BillingPeriod;
  subscription?: SubscriptionRecord | null;
  reason?: string;
}> {
  return platformFetch('/payments/verify', {
    method: 'POST',
    body: JSON.stringify({
      transaction_reference: transactionReference,
      chain_id: chainId,
      purpose,
      group_id: groupId,
      billing_period: billingPeriod,
    }),
  });
}

export async function fetchPlatformPricing(): Promise<PlatformPricing> {
  return platformFetch('/pricing');
}

export async function fetchMembershipStatus(): Promise<PlatformMembershipStatus> {
  return platformFetch('/membership/status');
}

export async function fetchMyPaymentHistory(limit = 50): Promise<{
  user_id: string;
  total_verified_wei: string;
  total_verified_eth: string;
  payments: PaymentRecord[];
}> {
  return platformFetch(`/payments/history?limit=${encodeURIComponent(limit)}`);
}

// ============================================================================
// 4. GROUP ACCESS POLICIES, DISCOVERY, INVITE LINKS & LEAVE GROUP
// ============================================================================

export async function discoverPublicGroups(): Promise<{ groups: DiscoverableGroupRecord[] }> {
  return platformFetch('/groups/discover');
}

export async function fetchGroupPolicy(groupId: string): Promise<{
  group_id: string;
  name: string;
  policy: E2EEGroupAccessPolicy;
}> {
  return platformFetch(`/groups/${encodeURIComponent(groupId)}/policy`);
}

export async function updateGroupPolicy(
  groupId: string,
  payload: {
    description: string;
    visibility: 'public' | 'invite_only';
    require_invitation: boolean;
  },
  adminToken?: string | null
): Promise<{ success: boolean; policy: E2EEGroupAccessPolicy }> {
  return platformFetch(
    `/groups/${encodeURIComponent(groupId)}/policy`,
    {
      method: 'PUT',
      body: JSON.stringify(payload),
    },
    adminToken
  );
}



export async function requestJoinPublicGroup(groupId: string): Promise<{
  success: boolean;
  request_id: string;
  group_id: string;
  status: string;
}> {
  return platformFetch(`/groups/${encodeURIComponent(groupId)}/join-request`, {
    method: 'POST',
  });
}

export async function fetchGroupJoinRequests(groupId: string): Promise<{
  requests: GroupJoinRequestRecord[];
}> {
  return platformFetch(`/groups/${encodeURIComponent(groupId)}/join-requests`);
}

/** Group admins: turn down a pending join request. */
export async function declineGroupJoinRequest(
  groupId: string,
  requestId: string
): Promise<{ success: boolean; request_id: string; status: 'declined' }> {
  return platformFetch(
    `/groups/${encodeURIComponent(groupId)}/join-requests/${encodeURIComponent(requestId)}/decline`,
    { method: 'POST' }
  );
}

export async function leaveEncryptedGroup(groupId: string): Promise<{
  success: boolean;
  left_group_id: string;
}> {
  return platformFetch(`/groups/${encodeURIComponent(groupId)}/leave`, {
    method: 'POST',
  });
}

/** A group admin deletes their group for good (paid groups: platform admin only). */
export async function deleteGroup(groupId: string): Promise<{
  success: boolean;
  group_id: string;
  name: string;
  removed_messages: number;
  removed_files: number;
}> {
  return platformFetch(`/groups/${encodeURIComponent(groupId)}`, { method: 'DELETE' });
}

/** Admin456: delete any group. */
export async function adminDeleteGroup(
  groupId: string,
  adminToken?: string | null
): Promise<{ success: boolean; group_id: string; name: string; removed_messages: number; removed_files: number }> {
  return platformFetch(`/admin/groups/${encodeURIComponent(groupId)}`, { method: 'DELETE' }, adminToken);
}

export async function setGroupMemberRole(
  groupId: string,
  targetUserId: string,
  role: 'admin' | 'member'
): Promise<{ success: boolean }> {
  return platformFetch(
    `/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(targetUserId)}/role`,
    {
      method: 'POST',
      body: JSON.stringify({ role }),
    }
  );
}

// ============================================================================
// 5. ADMIN CONSOLE, RBAC & AUDIT LOGS
// ============================================================================

export async function fetchAdminOverview(adminToken?: string | null): Promise<{
  role: string;
  actor_user_id: string;
  stats: {
    /** Every wallet that has signed in (registered), paying or not. */
    total_users: number;
    /** People whose platform subscription is active right now. */
    paid_members?: number;
    /** True while the monthly price is $0 (everyone has access). */
    membership_free?: boolean;
    /** DISTINCT people with a valid login (a login lasts 24 h). */
    active_sessions: number;
    /** Groups that exist and still have at least one member. */
    total_groups: number;
    /** Room messages members can still see (inside the retention window). */
    public_messages: number;
    encrypted_dm_messages: number;
    encrypted_group_messages: number;
    open_reports: number;
    generated_at?: string;
  };
  online: { authenticated_users: number; public_viewers: number; admins_online?: number };
  networks: RpcNetworkStatus;
}> {
  return platformFetch('/admin/overview', undefined, adminToken);
}

export async function fetchAdminUsers(
  query = '',
  adminToken?: string | null
): Promise<{ users: any[] }> {
  return platformFetch(
    `/admin/users?q=${encodeURIComponent(query)}&limit=100`,
    undefined,
    adminToken
  );
}



export async function inspectAdminUser(
  targetUserId: string,
  adminToken?: string | null
): Promise<any> {
  return platformFetch(
    `/admin/users/${encodeURIComponent(targetUserId)}/inspect`,
    undefined,
    adminToken
  );
}



export async function moderateAdminUser(
  targetUserId: string,
  payload: {
    action_type: 'suspend' | 'mute' | 'restore';
    reason: string;
    duration_hours?: number;
  },
  adminToken?: string | null
): Promise<{ success: boolean; user: any }> {
  return platformFetch(
    `/admin/users/${encodeURIComponent(targetUserId)}/moderate`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
    adminToken
  );
}



export async function setAdminUserRole(
  targetUserId: string,
  role: 'superadmin' | 'moderator' | null,
  adminToken?: string | null
): Promise<{ success: boolean; user: any }> {
  return platformFetch(
    `/admin/users/${encodeURIComponent(targetUserId)}/role`,
    {
      method: 'POST',
      body: JSON.stringify({ role }),
    },
    adminToken
  );
}





/** Admin456: members who were given free access (no payment needed). */
export async function fetchAdminAccessGrants(
  opts: { includeInactive?: boolean; userId?: string; scopeType?: 'platform' | 'group'; groupId?: string } = {},
  adminToken?: string | null
): Promise<{ grants: AccessGrant[] }> {
  const qs = new URLSearchParams();
  if (opts.includeInactive) qs.set('include_inactive', 'true');
  if (opts.userId) qs.set('user_id', opts.userId);
  if (opts.scopeType) qs.set('scope_type', opts.scopeType);
  if (opts.groupId) qs.set('group_id', opts.groupId);
  const q = qs.toString();
  return platformFetch(`/admin/access-grants${q ? `?${q}` : ''}`, undefined, adminToken);
}

/** Admin456 (superadmin only): let a member in without paying. `days` null = no end date. */
export async function adminGrantAccess(
  body: { user_id: string; scope_type: 'platform' | 'group'; group_id?: string; days: number | null; note?: string },
  adminToken?: string | null
): Promise<{ success: boolean; grant: AccessGrant }> {
  return platformFetch('/admin/access-grants', { method: 'POST', body: JSON.stringify(body) }, adminToken);
}

/** Admin456 (superadmin only): switch a free-access grant off. */
export async function adminRevokeAccess(
  body: { user_id: string; scope_type: 'platform' | 'group'; group_id?: string },
  adminToken?: string | null
): Promise<{ success: boolean }> {
  return platformFetch('/admin/access-grants/revoke', { method: 'POST', body: JSON.stringify(body) }, adminToken);
}

// ============================================================================
// MEMBERS' ROOM REACTIONS / TYPING / PINS, BANNER, RENEWAL REMINDERS
// ============================================================================

/** emoji -> user ids who reacted with it */
export type ReactionMap = Record<string, string[]>;

/** One reaction per member per message; null removes mine. */
export async function reactToRoomMessage(messageId: string, emoji: string | null): Promise<{ success: boolean; reactions: ReactionMap }> {
  return platformFetch(`/public-chat/messages/${encodeURIComponent(messageId)}/reaction`, {
    method: 'POST',
    body: JSON.stringify({ emoji }),
  });
}

export async function sendRoomTyping(): Promise<{ success: boolean; sent: boolean }> {
  return platformFetch('/public-chat/typing', { method: 'POST' });
}

export interface RoomPin {
  message_id: string;
  pinned_by: string;
  pinned_at: string | null;
}

/** Moderators / admins only. */
export async function setRoomMessagePinned(messageId: string, pinned: boolean): Promise<{ success: boolean; pins: RoomPin[] }> {
  return platformFetch('/public-chat/pins', { method: 'POST', body: JSON.stringify({ message_id: messageId, pinned }) });
}

export interface PlatformAnnouncement {
  id: string;
  text: string;
  level: 'info' | 'warning';
  ends_at: string | null;
}

export async function fetchAnnouncement(): Promise<{ announcement: PlatformAnnouncement | null }> {
  return platformFetch('/announcement');
}

export interface RenewalReminder {
  scope_type: 'platform' | 'group';
  scope_id: string;
  name: string;
  expires_at: string;
  /** '7d' = ends within a week, '1d' = within a day, 'expired' = ended in the last 14 days */
  stage: '7d' | '1d' | 'expired';
  free_access: boolean;
  /** Changes per stage, so each stage is announced once. */
  key: string;
}

export async function fetchRenewalReminders(): Promise<{ reminders: RenewalReminder[] }> {
  return platformFetch('/reminders');
}

export async function fetchAdminGroups(adminToken?: string | null): Promise<{ groups: any[] }> {
  return platformFetch('/admin/groups?limit=150', undefined, adminToken);
}

export async function fetchAdminReports(
  statusFilter = '',
  adminToken?: string | null
): Promise<{ reports: any[] }> {
  const qs = statusFilter ? `?status=${encodeURIComponent(statusFilter)}` : '';
  return platformFetch(`/admin/reports${qs}`, undefined, adminToken);
}

export async function resolveAdminReport(
  reportId: string,
  status: 'resolved' | 'dismissed',
  resolutionNote = '',
  adminToken?: string | null
): Promise<{ success: boolean; report: any }> {
  return platformFetch(
    `/admin/reports/${encodeURIComponent(reportId)}/resolve`,
    {
      method: 'POST',
      body: JSON.stringify({ status, resolution_note: resolutionNote }),
    },
    adminToken
  );
}



export async function fetchAdminSettings(
  adminToken?: string | null
): Promise<{ settings: Record<string, any> }> {
  return platformFetch('/admin/settings', undefined, adminToken);
}

/** The payment network is set by the server environment; the server refuses these keys. */
const SERVER_OWNED_SETTING_KEYS = ['default_balance_chain_id', 'allowed_payment_chain_ids'];

export async function updateAdminSettings(
  updates: Record<string, any>,
  adminToken?: string | null
): Promise<{ success: boolean; settings: Record<string, any> }> {
  const body = { ...updates };
  for (const key of SERVER_OWNED_SETTING_KEYS) delete body[key];
  return platformFetch(
    '/admin/settings',
    {
      method: 'PUT',
      body: JSON.stringify(body),
    },
    adminToken
  );
}



export async function fetchAdminAuditLogs(
  adminToken?: string | null
): Promise<{ audit_logs: any[] }> {
  return platformFetch('/admin/audit-logs?limit=150', undefined, adminToken);
}

export async function fetchAdminPayments(
  limit = 100,
  status?: string,
  adminToken?: string | null,
  search?: string
): Promise<{ payments: PaymentRecord[]; count: number }> {
  const query = new URLSearchParams({ limit: String(limit) });
  if (status) query.set('status', status);
  if (search && search.trim()) query.set('q', search.trim());
  return platformFetch(`/admin/payments?${query.toString()}`, undefined, adminToken);
}

export async function retryAdminPayment(
  paymentId: string,
  adminToken?: string | null
): Promise<{ success: boolean; status: string; payment: PaymentRecord }> {
  return platformFetch(
    `/admin/payments/${encodeURIComponent(paymentId)}/retry`,
    { method: 'POST' },
    adminToken
  );
}




// ============================================================================
// TALK TO ADMIN (support conversations)
// ============================================================================

export interface SupportThread {
  thread_id: string;
  subject: string;
  status: 'open' | 'closed';
  created_at: string;
  last_message_at: string;
  last_sender_role: 'user' | 'admin';
  /** Messages the viewer has not read yet. */
  unread: number;
  /** Admin inbox only */
  user_id?: string;
  username?: string | null;
  wallet_address?: string | null;
}

export interface SupportMessage {
  message_id: string;
  thread_id: string;
  sender_role: 'user' | 'admin';
  content: string;
  created_at: string;
}

export async function createSupportThread(
  subject: string,
  message: string
): Promise<{ success: boolean; thread: SupportThread }> {
  return platformFetch('/support/threads', {
    method: 'POST',
    body: JSON.stringify({ subject, message }),
  });
}

export async function fetchMySupportThreads(): Promise<{ threads: SupportThread[]; unread_total: number }> {
  return platformFetch('/support/threads');
}

export async function fetchSupportUnread(): Promise<{ unread_total: number }> {
  return platformFetch('/support/unread');
}

export async function fetchSupportThread(
  threadId: string
): Promise<{ thread: SupportThread; messages: SupportMessage[] }> {
  return platformFetch(`/support/threads/${encodeURIComponent(threadId)}`);
}

export async function sendSupportMessage(threadId: string, content: string): Promise<{ success: boolean }> {
  return platformFetch(`/support/threads/${encodeURIComponent(threadId)}/messages`, {
    method: 'POST',
    body: JSON.stringify({ content }),
  });
}

export async function adminListSupportThreads(
  status: 'open' | 'closed' | null,
  adminToken?: string | null
): Promise<{ threads: SupportThread[]; unread_total: number }> {
  const qs = status ? `?status=${status}` : '';
  return platformFetch(`/admin/support/threads${qs}`, undefined, adminToken);
}

export async function adminGetSupportThread(
  threadId: string,
  adminToken?: string | null
): Promise<{ thread: SupportThread; messages: SupportMessage[] }> {
  return platformFetch(`/admin/support/threads/${encodeURIComponent(threadId)}`, undefined, adminToken);
}

export async function adminReplySupportThread(
  threadId: string,
  content: string,
  adminToken?: string | null
): Promise<{ success: boolean }> {
  return platformFetch(
    `/admin/support/threads/${encodeURIComponent(threadId)}/reply`,
    { method: 'POST', body: JSON.stringify({ content }) },
    adminToken
  );
}

export async function adminSetSupportThreadStatus(
  threadId: string,
  status: 'open' | 'closed',
  adminToken?: string | null
): Promise<{ success: boolean }> {
  return platformFetch(
    `/admin/support/threads/${encodeURIComponent(threadId)}/status`,
    { method: 'POST', body: JSON.stringify({ status }) },
    adminToken
  );
}