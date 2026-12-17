import React, { Suspense, useState, useEffect, useCallback, useRef } from 'react';
import { AppBanners } from './components/AppBanners';
import { friendlyError } from './services/friendlyError';
import { Header, type PlatformSection } from './components/Header';
import { Chat } from './components/Chat';
import {
  MyProfileView,
  SettingsView,
} from './components/PlatformViews';
import { fetchHealth } from './services/api';
import {
  isMetaMaskInstalled,
  requestAccounts,
  getChainId,
  getBalance,
} from './services/web3';
import {
  requestE2EEAuthChallenge,
  verifyE2EEAuthChallenge,
  fetchMyE2EEAccount,
  hasStoredSessionToken,
  setE2EESessionToken,
  logoutE2EESession,
  type E2EEAccountProfile,
} from './services/e2eeApi';
import { subscribeE2EERealtime } from './services/e2eeRealtime';
import { startNotifications } from './services/notificationStore';
import { NotificationToast } from './components/NotificationBell';
import { loadHistoryKeyFromDevice, unlockChatHistory } from './services/chatHistory';
import { ensureLocalDeviceRegistered } from './services/deviceProvisioning';
import {
  connectMemberPresenceWebSocket,
  fetchMembershipStatus,
  fetchSupportUnread,
  formatDate,
  submitPaymentForVerification,
} from './services/platformApi';
import { PlatformAdmissionModal } from './components/PlatformAdmissionModal';
import { UsernamePromptModal } from './components/UsernamePromptModal';
import { AppResumeSkeleton, ListRowsSkeleton } from './components/Skeleton';
import WelcomeGate from './components/WelcomeGate';
import LegalPage from './components/LegalPage';
import { legalKindForPath } from './legal/legalContent';

// Screens most members rarely open are downloaded only when first shown (separate files in the build):
// the admin console (/Admin456) never reaches members' browsers, Payments and Support load on demand.
//
// After a new release, a tab that is still open asks for the OLD file name, which the new deployment no
// longer has. Then the page is reloaded once to pick up the new release, instead of showing an error.
const RELOADED_FOR_UPDATE = 'zyphra_reloaded_for_update';
function lazyScreen<T extends React.ComponentType<any>>(load: () => Promise<{ default: T }>) {
  return React.lazy(async () => {
    try {
      const mod = await load();
      try {
        sessionStorage.removeItem(RELOADED_FOR_UPDATE);
      } catch {
        // storage unavailable: nothing to clear
      }
      return mod;
    } catch (err) {
      let alreadyReloaded = true;
      try {
        alreadyReloaded = sessionStorage.getItem(RELOADED_FOR_UPDATE) === '1';
        if (!alreadyReloaded) sessionStorage.setItem(RELOADED_FOR_UPDATE, '1');
      } catch {
        // storage unavailable: do not risk a reload loop
      }
      if (!alreadyReloaded) {
        window.location.reload();
        return new Promise<{ default: T }>(() => { }); // the page is reloading
      }
      throw err;
    }
  });
}

const AdminPortal = lazyScreen(() => import('./components/AdminPortal').then((m) => ({ default: m.AdminPortal })));
const PaymentsView = lazyScreen(() => import('./components/PaymentsView'));
const SupportView = lazyScreen(() => import('./components/SupportView').then((m) => ({ default: m.SupportView })));

/** If a screen's file cannot be downloaded (offline), only that screen shows a retry, not a blank app. */
class ScreenBoundary extends React.Component<{ children: React.ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div role="alert" style={{ padding: 24, textAlign: 'center' }}>
        <p>This screen could not be loaded. Check your connection and try again.</p>
        <button type="button" className="btn-outline" onClick={() => window.location.reload()}>
          Try again
        </button>
      </div>
    );
  }
}

/** A screen loaded on demand: placeholder while it downloads, retry if it cannot. */
const OnDemand: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <ScreenBoundary>
    <Suspense fallback={<ScreenLoading />}>{children}</Suspense>
  </ScreenBoundary>
);

/** Shown for the moment a screen's file is being downloaded (first visit only; cached afterwards). */
const ScreenLoading: React.FC = () => (
  <div style={{ padding: 24 }}>
    <ListRowsSkeleton count={4} />
  </div>
);

export const MainApp: React.FC = () => {
  const isInitialSettings =
    typeof window !== 'undefined' && window.location.pathname.toLowerCase().startsWith('/settings');
  const isInitialPayments =
    typeof window !== 'undefined' && window.location.pathname.toLowerCase().startsWith('/payments');
  const isInitialSupport =
    typeof window !== 'undefined' && window.location.pathname.toLowerCase().startsWith('/support');
  const isInitialProfile =
    typeof window !== 'undefined' && window.location.pathname.toLowerCase().startsWith('/profile');

  // Invite links were removed (admins add people, who Accept or Reject). An old /?invite=CODE link
  // just opens the app: take the code out of the address bar and forget any code kept from before.
  useEffect(() => {
    try {
      if (new URLSearchParams(window.location.search).has('invite')) {
        window.history.replaceState({}, '', window.location.pathname);
      }
      sessionStorage.removeItem('zyphra_pending_invite');
    } catch {
      // storage unavailable
    }
  }, []);

  const [activeSection, setActiveSection] = useState<PlatformSection>(
    isInitialSettings && isMetaMaskInstalled()
      ? 'settings'
      : isInitialPayments
        ? 'payments'
        : isInitialSupport
          ? 'support'
          : isInitialProfile && isMetaMaskInstalled()
            ? 'profile'
            : 'open_chat'
  );

  // MetaMask Web3 State
  const [account, setAccount] = useState<string | null>(null);
  const accountRef = useRef<string | null>(null);
  useEffect(() => {
    accountRef.current = account;
  }, [account]);
  const [chainId, setChainId] = useState<string | null>(null);
  const [balanceWei, setBalanceWei] = useState<bigint>(0n);
  const [walletCheckDone, setWalletCheckDone] = useState(false);
  const [openVaultModal, setOpenVaultModal] = useState(false);
  const userDisconnectedRef = useRef<boolean>(
    typeof window !== 'undefined' && sessionStorage.getItem('zyphra_user_disconnected') === '1'
  );

  // Keep the URL in sync with the active section (/settings, /payments, /) and handle back/forward.
  useEffect(() => {
    if (!walletCheckDone) return;
    const path =
      account && (activeSection === 'settings' || activeSection === 'wallet_level')
        ? '/settings'
        : activeSection === 'payments'
          ? '/payments'
          : activeSection === 'support'
            ? '/support'
            : account && activeSection === 'profile'
              ? '/profile'
              : '/';
    if (window.location.pathname !== path) {
      window.history.pushState({}, '', path);
    }
  }, [activeSection, account, walletCheckDone]);

  useEffect(() => {
    const onPopState = () => {
      const p = window.location.pathname.toLowerCase();
      if ((p.startsWith('/settings') || p.startsWith('/profile')) && !accountRef.current) {
        window.history.replaceState({}, '', '/');
        setActiveSection('open_chat');
        return;
      }
      setActiveSection((prev) =>
        p.startsWith('/settings')
          ? 'settings'
          : p.startsWith('/payments')
            ? 'payments'
            : p.startsWith('/support')
              ? 'support'
              : p.startsWith('/profile')
                ? 'profile'
                : prev === 'settings' ||
                  prev === 'wallet_level' ||
                  prev === 'payments' ||
                  prev === 'support' ||
                  prev === 'profile'
                  ? 'open_chat'
                  : prev
      );
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const saved = localStorage.getItem('zyphra_theme');
    return saved === 'light' ? 'light' : 'dark';
  });

  // Unified SIWE + Permanent Account State
  const [e2eeProfile, setE2eeProfile] = useState<E2EEAccountProfile | null>(null);
  const e2eeProfileRef = useRef<E2EEAccountProfile | null>(null);
  useEffect(() => {
    e2eeProfileRef.current = e2eeProfile;
  }, [e2eeProfile]);
  const [siweLoading, setSiweLoading] = useState(false);
  const [pendingPeerTarget, setPendingPeerTarget] = useState<string | null>(null);
  // A group to open (from a notification). '' opens the Groups page (e.g. to answer an invitation).
  const [pendingGroupTarget, setPendingGroupTarget] = useState<string | null>(null);
  const autoAuthAttemptedRef = useRef<string | null>(null);
  const userDeclinedAuthRef = useRef<boolean>(false);
  const siweInFlightRef = useRef<boolean>(false);

  // Platform Admission Paywall State (groups are free: membership is the only payment)
  const [isAdmissionModalOpen, setIsAdmissionModalOpen] = useState(false);
  const [isPlatformPaid, setIsPlatformPaid] = useState<boolean | null>(null);
  // Renewal of an existing membership (opened from the Payments tab or after a 402)
  const [isRenewingMembership, setIsRenewingMembership] = useState(false);
  // What the server said about this wallet's membership the last time we asked (null = not checked yet).
  // `paidUntil` set while `active` is false means the membership has lapsed (renewal, not a first payment).
  const [membershipInfo, setMembershipInfo] = useState<{ active: boolean; paidUntil: string | null } | null>(null);
  const [totalPaidWei, setTotalPaidWei] = useState<string | null>(null);

  // Access gate: visitors see only the welcome screen until they are connected AND paid.
  const [accessEntered, setAccessEntered] = useState(false);
  const [usernamePromptDismissed, setUsernamePromptDismissed] = useState(false);
  const [gateBusyText, setGateBusyText] = useState<string | null>(null);
  const [gateError, setGateError] = useState<string | null>(null);
  const [gateNotice, setGateNotice] = useState<string | null>(null);
  const enterAfterAuthRef = useRef(false);

  /**
   * Asks the server whether the signed-in wallet has an active membership. This is the single source
   * of truth: never decide from a value remembered earlier in the tab (the member may have paid on
   * another device, an admin may have credited a payment, or the membership may have lapsed).
   * Throws the server error (e.g. 401 when the session has expired) so the caller can re-verify.
   */
  const checkMembership = useCallback(async (): Promise<{ paid: boolean; paidUntil: string | null }> => {
    const s = await fetchMembershipStatus();
    setIsPlatformPaid(s.is_platform_paid);
    setMembershipInfo({ active: s.is_platform_paid, paidUntil: s.platform_paid_until });
    setTotalPaidWei(s.total_verified_wei ?? '0');
    return { paid: s.is_platform_paid, paidUntil: s.platform_paid_until };
  }, []);

  /** Plain-language result of the membership check, shown on the welcome screen. */
  const describeMembership = (paid: boolean, paidUntil: string | null): string =>
    paid
      ? paidUntil
        ? `Active member until ${formatDate(paidUntil)}. Welcome back.`
        : 'Active member. Welcome back.'
      : paidUntil
        ? `Your membership ended on ${formatDate(paidUntil)}. Renew to enter.`
        : 'Payment required: this wallet does not have an active membership yet.';

  // A request was refused with 402 (membership or group subscription expired): re-verify platform
  // payment status; if unpaid/expired, lock access and pop up the payment modal, otherwise open Payments.
  useEffect(() => {
    const onPaymentRequired = () => {
      checkMembership()
        .then((m) => {
          if (!m.paid) {
            setAccessEntered(false);
            setGateNotice(describeMembership(false, m.paidUntil));
            setIsAdmissionModalOpen(true);
          } else {
            setActiveSection('payments');
          }
        })
        .catch((err: any) => {
          // Only lock access if the server explicitly rejected the session/membership (401/402);
          // transient 503/network errors must never kick a signed-in member out of the app.
          if (err?.status === 401 || err?.status === 402) {
            setAccessEntered(false);
            if (err?.status === 402) setIsAdmissionModalOpen(true);
          }
        });
    };
    const onSessionExpired = () => {
      if (!e2eeProfileRef.current) return;
      setE2eeProfile(null);
      setIsPlatformPaid(null);
      setAccessEntered(false);
      setIsAdmissionModalOpen(false);
      setGateError('Your session expired. Please connect your wallet to sign in again.');
    };
    window.addEventListener('zyphra:payment-required', onPaymentRequired);
    window.addEventListener('zyphra:session-expired', onSessionExpired);
    return () => {
      window.removeEventListener('zyphra:payment-required', onPaymentRequired);
      window.removeEventListener('zyphra:session-expired', onSessionExpired);
    };
  }, [checkMembership]);

  // Hard invariant: never remain inside the app when membership is confirmed unpaid.
  useEffect(() => {
    if (accessEntered && isPlatformPaid === false) {
      setAccessEntered(false);
      setIsAdmissionModalOpen(true);
    }
  }, [accessEntered, isPlatformPaid]);

  /** After the check: members enter (when they pressed Connect), everyone else gets the payment window. */
  const applyMembershipResult = useCallback((paid: boolean, paidUntil: string | null, enter: boolean) => {
    setGateError(null);
    if (paid) {
      setIsAdmissionModalOpen(false);
      setGateNotice(describeMembership(true, paidUntil));
      if (enter) setAccessEntered(true);
    } else {
      setAccessEntered(false);
      setGateNotice(describeMembership(false, paidUntil));
      setIsAdmissionModalOpen(true);
    }
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // "Talk to admin": unread admin replies, shown as a badge on the Support tab
  const [supportUnread, setSupportUnread] = useState(0);
  useEffect(() => {
    if (!accessEntered || !e2eeProfile) {
      setSupportUnread(0);
      return;
    }
    let alive = true;
    const poll = () => {
      if (document.visibilityState !== 'visible') return;
      fetchSupportUnread()
        .then((r) => alive && setSupportUnread(r.unread_total))
        .catch(() => { });
    };
    poll();
    const t = setInterval(poll, 30000);
    // An admin replied: the live socket relays `support_reply` (see Chat.tsx), refresh the badge now.
    const onLiveReply = () => {
      fetchSupportUnread()
        .then((r) => alive && setSupportUnread(r.unread_total))
        .catch(() => { });
    };
    window.addEventListener('zyphra:support-reply', onLiveReply);
    return () => {
      alive = false;
      clearInterval(t);
      window.removeEventListener('zyphra:support-reply', onLiveReply);
    };
  }, [accessEntered, e2eeProfile?.user_id]); // eslint-disable-line react-hooks/exhaustive-deps
  // Automatic "welcome back" entry may only happen once, at page load (never after a later re-check).
  const resumeDoneRef = useRef(false);

  // Backend Health State
  const [serverHealthy, setServerHealthy] = useState<boolean>(true);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('zyphra_theme', theme);
  }, [theme]);

  const toggleTheme = () => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  };

  // Poll Backend Health
  useEffect(() => {
    let mounted = true;
    const poll = async (force = false) => {
      if (!force && document.visibilityState !== 'visible') return; // hidden tabs don't poll
      try {
        const h = await fetchHealth();
        if (mounted) {
          setServerHealthy(h.status === 'healthy');
        }
      } catch {
        if (mounted) setServerHealthy(false);
      }
    };
    void poll(true);
    // Once a minute is plenty (thousands of open tabs polling every 20 s was needless server load).
    const timer = setInterval(() => void poll(), 60000);
    return () => {
      mounted = false;
      clearInterval(timer);
    };
  }, []);

  const refreshWalletData = useCallback(async (addr: string) => {
    try {
      const [cid, bal] = await Promise.all([getChainId(), getBalance(addr)]);
      setChainId(cid);
      setBalanceWei(bal);
    } catch {
      // ignore provider read errors
    }
  }, []);

  // System-wide presence socket for signed-in members ("Active Live"). The server counts the member of
  // the session, so it opens only once signed in and is reopened when a different member signs in.
  const memberPresenceRef = useRef<ReturnType<typeof connectMemberPresenceWebSocket> | null>(null);
  const memberPresenceUserRef = useRef<string | null>(null);
  useEffect(() => {
    const signedInUserId = e2eeProfile?.user_id ?? null;
    if (memberPresenceRef.current && (!account || memberPresenceUserRef.current !== signedInUserId)) {
      memberPresenceRef.current.close();
      memberPresenceRef.current = null;
      memberPresenceUserRef.current = null;
    }
    if (!account || !signedInUserId) return;
    if (!memberPresenceRef.current) {
      memberPresenceRef.current = connectMemberPresenceWebSocket(account);
      memberPresenceUserRef.current = signedInUserId;
    } else {
      memberPresenceRef.current.updateWallet(account);
    }
  }, [account, e2eeProfile?.user_id]);

  useEffect(() => {
    return () => {
      if (memberPresenceRef.current) {
        memberPresenceRef.current.close();
        memberPresenceRef.current = null;
      }
    };
  }, []);

  const triggerSiweAuth = useCallback(
    async (walletAddress: string) => {
      if (siweLoading || siweInFlightRef.current) return;
      siweInFlightRef.current = true;
      setSiweLoading(true);
      try {
        let chainNum = 1;
        try {
          const eth = window.ethereum;
          if (eth?.request) {
            const directChainHex = await eth.request({ method: 'eth_chainId' });
            if (directChainHex) {
              chainNum = parseInt(directChainHex, 16) || 1;
            }
          }
        } catch {
          chainNum = chainId ? parseInt(chainId, 16) || 1 : 1;
        }

        const chal = await requestE2EEAuthChallenge(walletAddress, 'login', chainNum);
        const signature: string = await window.ethereum.request({
          method: 'personal_sign',
          params: [chal.message, walletAddress],
        });
        const verified = await verifyE2EEAuthChallenge(chal.challenge_id, walletAddress, signature);

        // Immediately set the verified user profile so the user is authenticated without delay
        setE2eeProfile(verified.user);
        userDeclinedAuthRef.current = false;

        // Always verify authoritative payment status from the server before granting access;
        // if /membership/status fails transiently right after login, fall back to the fresh
        // membership fields that /auth/verify just queried from the database.
        setGateBusyText('Verifying...');
        let membership: { paid: boolean; paidUntil: string | null };
        try {
          membership = await checkMembership();
        } catch (statusErr: any) {
          if (typeof verified.user.is_platform_paid === 'boolean' && statusErr?.status !== 401) {
            membership = {
              paid: verified.user.is_platform_paid,
              paidUntil: verified.user.platform_paid_until ?? null,
            };
            setIsPlatformPaid(membership.paid);
            setMembershipInfo({ active: membership.paid, paidUntil: membership.paidUntil });
          } else {
            throw statusErr;
          }
        }
        applyMembershipResult(membership.paid, membership.paidUntil, enterAfterAuthRef.current);
        enterAfterAuthRef.current = false;

        // Non-blocking publish of the on-device E2EE bundle + MLS KeyPackages. Shared with Chat.tsx
        // (ensureLocalDeviceRegistered is single-flight per user), so signing in never registers the
        // device twice, and a 403 only wipes the vault when the server confirms this device is revoked.
        try {
          await ensureLocalDeviceRegistered(verified.user.user_id);
          const fresh = await fetchMyE2EEAccount();
          if (fresh?.user) {
            setE2eeProfile(fresh.user);
          }
        } catch (vaultErr) {
          console.warn('E2EE device vault background setup warning (non-fatal):', vaultErr);
        }

        // Chat history on every device: on a browser that does not have the history key yet, ask the
        // wallet for one more (free) signature now, while the member is signing in anyway. Declining
        // is fine: the chat screen offers "Unlock chat history" later.
        if (membership.paid) {
          try {
            const uid = verified.user.user_id;
            if (!(await loadHistoryKeyFromDevice(uid))) {
              await unlockChatHistory(uid, walletAddress, (text) =>
                window.ethereum.request({ method: 'personal_sign', params: [text, walletAddress] })
              );
            }
          } catch (histErr) {
            console.warn('Chat history unlock skipped (non-fatal):', histErr);
          }
        }
      } catch (err: any) {
        enterAfterAuthRef.current = false;
        setAccessEntered(false);
        if (err?.code === 4001) {
          // User explicitly declined/cancelled the signature in MetaMask; avoid loop
          userDeclinedAuthRef.current = true;
          setGateError('Signature cancelled. Press Connect to verify your wallet.');
        } else {
          console.error('SIWE authentication failed:', err);
          setGateError(friendlyError(err, 'Could not verify. Please try again.'));
        }
      } finally {
        siweInFlightRef.current = false;
        setSiweLoading(false);
        setGateBusyText(null);
      }
    },
    [chainId, siweLoading, applyMembershipResult, checkMembership]
  );

  // Unified Session Verification, MetaMask Wallet Discovery & Auto-Signup on Refresh
  useEffect(() => {
    let mounted = true;

    const initAuthAndWallet = async () => {
      if (!isMetaMaskInstalled()) {
        if (mounted) setWalletCheckDone(true);
        return;
      }

      const eth = window.ethereum;

      try {
        const accs: string[] = await eth.request({ method: 'eth_accounts' });
        if (!mounted) return;

        if (accs && accs.length > 0) {
          const activeAddr = accs[0];
          userDisconnectedRef.current = false;
          sessionStorage.removeItem('zyphra_user_disconnected');
          setAccount(activeAddr);
          refreshWalletData(activeAddr);

          if (hasStoredSessionToken()) {
            try {
              const res = await fetchMyE2EEAccount();
              if (!mounted) return;
              const user = res?.user;
              const hasMatchingSession = Boolean(
                user &&
                user.wallets.some(
                  (w) => w.wallet_address.toLowerCase() === activeAddr.toLowerCase()
                )
              );

              if (!hasMatchingSession) {
                // Stored session belongs to a different wallet: drop it and require fresh sign-in.
                logoutE2EESession().catch(() => { });
                setE2EESessionToken(null);
                setE2eeProfile(null);
                setIsPlatformPaid(null);
                setMembershipInfo(null);
                setTotalPaidWei(null);
                setAccessEntered(false);
                setIsAdmissionModalOpen(false);
              } else if (user) {
                setE2eeProfile(user);
                try {
                  const m = await checkMembership();
                  if (!mounted) return;
                  const allowResume = !resumeDoneRef.current;
                  resumeDoneRef.current = true;
                  if (m.paid) {
                    if (allowResume) setAccessEntered(true);
                  } else {
                    setAccessEntered(false);
                    setGateNotice(describeMembership(false, m.paidUntil));
                    setIsAdmissionModalOpen(true);
                  }
                } catch (membershipErr: any) {
                  // Only clear session if the server explicitly rejected it (401); keep session on transient errors.
                  if (mounted) {
                    if (membershipErr?.status === 401) {
                      setE2EESessionToken(null);
                      setE2eeProfile(null);
                    } else {
                      setGateError(friendlyError(membershipErr, 'Could not verify membership status. Please try again.'));
                    }
                    setIsPlatformPaid(null);
                    setAccessEntered(false);
                  }
                }
              }
            } catch (meErr: any) {
              // Only clear stored session when the server confirms it is invalid/expired (401).
              if (meErr?.status === 401) {
                setE2EESessionToken(null);
              } else if (mounted) {
                setGateError(friendlyError(meErr, 'Could not reach the server to resume your session.'));
              }
            }
          }
        } else {
          setAccessEntered(false);
          setIsAdmissionModalOpen(false);
          setActiveSection((prev) =>
            prev === 'settings' || prev === 'wallet_level' || prev === 'profile'
              ? 'open_chat'
              : prev
          );
        }
      } catch (err) {
        console.warn('MetaMask account check error:', err);
      } finally {
        if (mounted) setWalletCheckDone(true);
      }
    };

    initAuthAndWallet();

    const handleAccountsChanged = (accs: string[]) => {
      if (!accs || accs.length === 0) {
        userDisconnectedRef.current = true;
        sessionStorage.setItem('zyphra_user_disconnected', '1');
        setAccount(null);
        setBalanceWei(0n);
        logoutE2EESession().catch(() => { });
        setE2eeProfile(null);
        setIsPlatformPaid(null);
        setMembershipInfo(null);
        setTotalPaidWei(null);
        setIsAdmissionModalOpen(false);
        setAccessEntered(false);
        setUsernamePromptDismissed(false);
        setGateNotice(null);
        setActiveSection((prev) =>
          prev === 'settings' || prev === 'wallet_level' || prev === 'profile'
            ? 'open_chat'
            : prev
        );
      } else {
        const newAddr = accs[0];
        if (accountRef.current && newAddr.toLowerCase() === accountRef.current.toLowerCase()) {
          return;
        }
        userDisconnectedRef.current = false;
        sessionStorage.removeItem('zyphra_user_disconnected');
        setAccount(newAddr);
        refreshWalletData(newAddr);

        const prevProfile = e2eeProfileRef.current;
        const isLinked = Boolean(
          prevProfile?.wallets.some(
            (w) => w.wallet_address.toLowerCase() === newAddr.toLowerCase()
          )
        );
        if (!isLinked) {
          // Switched to a different wallet: drop the old session and send them back to the
          // welcome screen. They verify the new wallet by pressing Connect.
          logoutE2EESession().catch(() => { });
          setE2eeProfile(null);
          setIsPlatformPaid(null);
          setMembershipInfo(null);
          setTotalPaidWei(null);
          setIsAdmissionModalOpen(false);
          setAccessEntered(false);
          setUsernamePromptDismissed(false);
          setGateNotice(null);
        } else {
          // Switched to a wallet linked to the same account: re-verify payment status cleanly.
          checkMembership()
            .then((m) => {
              if (!m.paid) {
                setAccessEntered(false);
                setGateNotice(describeMembership(false, m.paidUntil));
                setIsAdmissionModalOpen(true);
              }
            })
            .catch(() => { });
        }
      }
    };

    const handleChainChanged = (newChainHex: string) => {
      setChainId(newChainHex);
      if (accountRef.current) refreshWalletData(accountRef.current);
    };

    const eth = window.ethereum;
    eth?.on?.('accountsChanged', handleAccountsChanged);
    eth?.on?.('chainChanged', handleChainChanged);

    return () => {
      mounted = false;
      eth?.removeListener?.('accountsChanged', handleAccountsChanged);
      eth?.removeListener?.('chainChanged', handleChainChanged);
    };
  }, [refreshWalletData, checkMembership]);

  // Authoritative Membership Status Sync
  useEffect(() => {
    if (e2eeProfile && isPlatformPaid === null) {
      fetchMembershipStatus()
        .then((status) => {
          setIsPlatformPaid(status.is_platform_paid);
          setMembershipInfo({ active: status.is_platform_paid, paidUntil: status.platform_paid_until });
          setTotalPaidWei(status.total_verified_wei ?? '0');
          if (!status.is_platform_paid) {
            setIsAdmissionModalOpen(true);
          }
        })
        .catch(() => { });
    }
  }, [e2eeProfile, isPlatformPaid]);

  // The moment a membership runs out while the app is open, re-check with the server and, if it has
  // really ended (no renewal or free access in the meantime), lock the app and ask the member to pay.
  const [expiryTick, setExpiryTick] = useState(0);
  useEffect(() => {
    if (!e2eeProfile || !accessEntered || !membershipInfo?.active || !membershipInfo.paidUntil) return;
    const endsAt = new Date(membershipInfo.paidUntil).getTime();
    if (!Number.isFinite(endsAt)) return;
    const MAX_TIMER_MS = 24 * 60 * 60 * 1000; // re-arm daily (browsers cap long timers)
    // A re-check that found the member still active (or failed) waits at least 30 s before trying again.
    const wait = Math.min(Math.max(endsAt - Date.now() + 5000, expiryTick > 0 ? 30000 : 0), MAX_TIMER_MS);
    const t = setTimeout(() => {
      checkMembership()
        .then((m) => {
          if (!m.paid) {
            setAccessEntered(false);
            setGateNotice(describeMembership(false, m.paidUntil));
            setIsAdmissionModalOpen(true);
          } else {
            setExpiryTick((n) => n + 1); // still a member (renewed, free access, or a daily re-arm)
          }
        })
        .catch(() => setExpiryTick((n) => n + 1));
    }, wait);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [e2eeProfile, accessEntered, membershipInfo?.active, membershipInfo?.paidUntil, checkMembership, expiryTick]);

  // Group payments were removed. A group payment that an older version of the app sent but had not
  // finished confirming is checked once here, so the money is recorded in Payment history (the
  // server only accepts it if it was already submitted before; it never starts a new group payment).
  useEffect(() => {
    if (!e2eeProfile || !account) return;
    const prefix = `zyphra_pending_group_tx:${account.toLowerCase()}:`;
    let keys: string[] = [];
    try {
      keys = Object.keys(localStorage).filter((k) => k.startsWith(prefix));
    } catch {
      return;
    }
    keys.forEach((key) => {
      let pending: { hash?: string; chainId?: number; period?: 'monthly' | 'yearly' } | null = null;
      try {
        pending = JSON.parse(localStorage.getItem(key) || 'null');
      } catch {
        pending = null;
      }
      const forget = () => {
        try {
          localStorage.removeItem(key);
        } catch {
          // ignore
        }
      };
      if (!pending?.hash || !pending.chainId) return forget();
      submitPaymentForVerification(pending.hash, pending.chainId, 'group_entry', key.slice(prefix.length), pending.period || 'monthly')
        .then((res) => {
          if (res.status === 'verified' || res.status === 'failed') forget(); // pending: try again next visit
        })
        .catch((err: any) => {
          if (err?.status === 400 || err?.status === 409) forget(); // never submitted / not this account
        });
    });
  }, [e2eeProfile?.user_id, account]); // eslint-disable-line react-hooks/exhaustive-deps

  // Keep topbar paid total in sync whenever a membership payment succeeds elsewhere.
  useEffect(() => {
    if (!e2eeProfile) return;
    const onChanged = () => {
      void checkMembership().catch(() => { });
    };
    window.addEventListener('zyphra:groups-changed', onChanged);
    return () => window.removeEventListener('zyphra:groups-changed', onChanged);
  }, [e2eeProfile, checkMembership]);

  const handleConnectWallet = async () => {
    setGateError(null);
    userDisconnectedRef.current = false;
    sessionStorage.removeItem('zyphra_user_disconnected');
    userDeclinedAuthRef.current = false;
    autoAuthAttemptedRef.current = null;

    // 1. Scan for MetaMask before anything else
    setGateBusyText('Checking for MetaMask...');
    if (!isMetaMaskInstalled()) {
      setGateBusyText(null);
      setGateError('MetaMask wallet not available');
      return;
    }
    try {
      // 2. Ask MetaMask for the current active account
      let addr: string | null = account;
      const eth = (window as any).ethereum;
      if (eth?.request) {
        try {
          const currentAccs: string[] = await eth.request({ method: 'eth_accounts' });
          if (currentAccs && currentAccs.length > 0) {
            addr = currentAccs[0];
            if (addr.toLowerCase() !== (account || '').toLowerCase()) {
              setAccount(addr);
            }
          } else {
            addr = null;
          }
        } catch {
          // fall back to requestAccounts below
        }
      }
      if (!addr) {
        setGateBusyText('Waiting for MetaMask...');
        const accs = await requestAccounts();
        if (accs.length > 0) {
          addr = accs[0];
          setAccount(addr);
        }
      }
      if (!addr) {
        setGateError('No wallet account was selected in MetaMask.');
        return;
      }
      refreshWalletData(addr).catch(() => { });

      const sessionMatchesWallet = Boolean(
        e2eeProfile &&
        e2eeProfile.wallets.some((w) => w.wallet_address.toLowerCase() === addr!.toLowerCase())
      );

      if (sessionMatchesWallet) {
        // Wallet already verified in this session: ask the server again whether it is a paid member
        // (it may have paid on another device, been credited by an admin, or lapsed since).
        setGateBusyText('Verifying...');
        try {
          const m = await checkMembership();
          applyMembershipResult(m.paid, m.paidUntil, true);
          return;
        } catch (statusErr: any) {
          if (statusErr?.status !== 401) {
            setGateError(friendlyError(statusErr, 'Could not check your membership. Please try again.'));
            return;
          }
          // 401: the session expired on the server. Fall through and verify the wallet again.
        }
      }

      // 3. Verify wallet identity (signature) -> new session. Paid wallets enter straight away,
      //    including wallets that paid on another device; unpaid wallets get the payment popup.
      setGateBusyText('Verify the signature in MetaMask...');
      enterAfterAuthRef.current = true;
      if (e2eeProfile) {
        await logoutE2EESession().catch(() => { });
        setE2eeProfile(null);
      }
      await triggerSiweAuth(addr);
    } catch (err: any) {
      if (err?.code === 4001) setGateError('Connection cancelled in MetaMask.');
      else setGateError(friendlyError(err, 'Failed to connect MetaMask'));
    } finally {
      setGateBusyText(null);
    }
  };

  const handleAuthenticateSiwe = async () => {
    if (!account || siweLoading) return;
    userDeclinedAuthRef.current = false;
    autoAuthAttemptedRef.current = null;
    if (
      e2eeProfile &&
      !e2eeProfile.wallets.some(
        (w) => w.wallet_address.toLowerCase() === account.toLowerCase()
      )
    ) {
      await logoutE2EESession().catch(() => { });
      setE2eeProfile(null);
    }
    await triggerSiweAuth(account);
  };

  const handleDisconnect = async () => {
    userDisconnectedRef.current = true;
    sessionStorage.setItem('zyphra_user_disconnected', '1');
    userDeclinedAuthRef.current = true;
    autoAuthAttemptedRef.current = null;
    await logoutE2EESession();
    setE2eeProfile(null);
    setIsPlatformPaid(null);
    setMembershipInfo(null);
    setTotalPaidWei(null);
    setIsAdmissionModalOpen(false);
    setAccessEntered(false);
    setUsernamePromptDismissed(false);
    setGateNotice(null);
    setGateError(null);
    setAccount(null);
    setBalanceWei(0n);
    setActiveSection((prev) =>
      prev === 'settings' || prev === 'wallet_level' || prev === 'profile' ? 'open_chat' : prev
    );
  };

  const handleStartPrivateChat = (identifier: string) => {
    setPendingPeerTarget(identifier);
    setActiveSection('dm');
  };

  const resolvedSection: PlatformSection =
    !account &&
      (activeSection === 'settings' || activeSection === 'wallet_level' || activeSection === 'profile')
      ? 'open_chat'
      : activeSection;

  const isChatSection =
    resolvedSection === 'open_chat' || resolvedSection === 'dm' || resolvedSection === 'groups';

  // Live support replies on the non-chat pages. In the chat views Chat.tsx already holds the encrypted
  // channel socket and relays `support_reply`; elsewhere (Concierge, Membership, Settings) Chat is not
  // mounted, so listen here instead. Only one socket is open at a time.
  useEffect(() => {
    if (!accessEntered || !e2eeProfile || isChatSection) return;
    return subscribeE2EERealtime((evt) => {
      if (evt.type === 'support_reply') {
        window.dispatchEvent(new CustomEvent('zyphra:support-reply', { detail: evt }));
      }
    });
  }, [accessEntered, e2eeProfile?.user_id, isChatSection]); // eslint-disable-line react-hooks/exhaustive-deps

  // Notifications for new messages and group invitations, on every page of the app.
  useEffect(() => {
    if (!accessEntered || !e2eeProfile?.user_id) return;
    return startNotifications(e2eeProfile.user_id);
  }, [accessEntered, e2eeProfile?.user_id]);

  // Tapping a notification opens that conversation.
  useEffect(() => {
    const onOpen = (e: Event) => {
      const d = (e as CustomEvent).detail || {};
      if (d.type === 'dm' && d.id) {
        setPendingPeerTarget(String(d.id));
        setActiveSection('dm');
      } else if (d.type === 'group' && d.id) {
        setPendingGroupTarget(String(d.id));
        setActiveSection('groups');
      } else if (d.type === 'invites') {
        setPendingGroupTarget('');
        setActiveSection('groups');
      } else if (d.type === 'room') {
        setActiveSection('open_chat');
      } else if (d.type === 'payments') {
        setActiveSection('payments');
      }
    };
    window.addEventListener('zyphra:open-conversation', onOpen);
    return () => window.removeEventListener('zyphra:open-conversation', onOpen);
  }, []);

  return (
    <div className="app-root">
      <Header
        activeSection={resolvedSection}
        setActiveSection={(sec) => {
          if (!account && (sec === 'settings' || sec === 'wallet_level' || sec === 'profile')) {
            return;
          }
          setActiveSection(sec);
        }}
        account={account}
        balanceWei={balanceWei}
        e2eeProfile={e2eeProfile}
        siweLoading={siweLoading}
        onConnect={handleConnectWallet}
        onAuthenticateSiwe={handleAuthenticateSiwe}
        onDisconnect={handleDisconnect}
        theme={theme}
        onToggleTheme={toggleTheme}
        serverHealthy={serverHealthy}
        gated={!accessEntered}
        connectLabel="Connect to MetaMask"
        connectBusy={Boolean(gateBusyText) || siweLoading}
        supportUnread={supportUnread}
        totalPaidWei={totalPaidWei}
      />

      {/* Admin banner for everyone + renewal reminders (7 days, 1 day, ended) */}
      <AppBanners signedIn={Boolean(e2eeProfile)} onOpenPayments={() => setActiveSection('payments')} />

      {!accessEntered && !walletCheckDone && hasStoredSessionToken() ? (
        <AppResumeSkeleton />
      ) : !accessEntered ? (
        <main className="console-workspace wg-workspace">
          <WelcomeGate
            onConnect={handleConnectWallet}
            label="Connect to MetaMask"
            busy={Boolean(gateBusyText) || siweLoading}
            busyText={gateBusyText || 'Verifying...'}
            error={gateError}
            notice={gateNotice}
            showInstallLink={gateError === 'MetaMask wallet not available'}
          />
        </main>
      ) : (
        <main
          className={`console-workspace ${isChatSection ? 'chat-workspace-mode' : 'scrollable-workspace-mode'
            }`}
        >
          {(resolvedSection === 'open_chat' ||
            resolvedSection === 'dm' ||
            resolvedSection === 'groups') && (
              <Chat
                account={account}
                chainIdHex={chainId}
                onConnectWallet={handleConnectWallet}
                forcedMode={resolvedSection}
                onModeChange={(mode) => setActiveSection(mode)}
                siweLoading={siweLoading}
                onAuthenticateSiwe={handleAuthenticateSiwe}
                onStartPrivateChat={handleStartPrivateChat}
                initialPeerIdentifier={pendingPeerTarget}
                onConsumedInitialPeer={() => setPendingPeerTarget(null)}
                initialGroupId={pendingGroupTarget}
                onConsumedInitialGroup={() => setPendingGroupTarget(null)}
                externalProfile={e2eeProfile}
                onProfileChange={(newProf) => {
                  setE2eeProfile(newProf);
                  if (newProf) {
                    checkMembership()
                      .then((m) => {
                        if (!m.paid) {
                          setAccessEntered(false);
                          setGateNotice(describeMembership(false, m.paidUntil));
                          setIsAdmissionModalOpen(true);
                        }
                      })
                      .catch(() => { });
                  }
                }}
                initialOpenVault={openVaultModal}
                onVaultClosed={() => setOpenVaultModal(false)}
                isPlatformPaid={isPlatformPaid}
                onOpenAdmissionModal={() => setIsAdmissionModalOpen(true)}
              />
            )}

          {account && resolvedSection === 'profile' && (
            <MyProfileView
              account={account}
              chainIdHex={chainId}
              e2eeProfile={e2eeProfile}
              siweLoading={siweLoading}
              onConnectWallet={handleConnectWallet}
              onAuthenticateSiwe={handleAuthenticateSiwe}
              onProfileUpdated={setE2eeProfile}
            />
          )}

          {account && (resolvedSection === 'settings' || resolvedSection === 'wallet_level') && (
            <SettingsView
              account={account}
              e2eeProfile={e2eeProfile}
              siweLoading={siweLoading}
              onConnectWallet={handleConnectWallet}
              onAuthenticateSiwe={handleAuthenticateSiwe}
              onProfileUpdated={setE2eeProfile}
              onNavigateDmVault={() => {
                setActiveSection('dm');
                setOpenVaultModal(true);
              }}
              initialSubTab={resolvedSection === 'wallet_level' ? 'wallet_level' : undefined}
            />
          )}

          {resolvedSection === 'payments' && (
            <OnDemand>
              <PaymentsView
                account={account}
                username={e2eeProfile?.username}
                signedIn={Boolean(e2eeProfile)}
                onRenewMembership={() => setIsRenewingMembership(true)}
              />
            </OnDemand>
          )}

          {resolvedSection === 'support' && (
            <OnDemand>
              <SupportView onUnreadChange={setSupportUnread} />
            </OnDemand>
          )}
        </main>
      )}

      {/* Membership payment window (fixed ETH price, verified on-chain by the server) */}
      <PlatformAdmissionModal
        isOpen={isAdmissionModalOpen || isRenewingMembership}
        renewing={isRenewingMembership || Boolean(membershipInfo && !membershipInfo.active && membershipInfo.paidUntil)}
        lapsedOn={membershipInfo && !membershipInfo.active ? membershipInfo.paidUntil : null}
        activeUntil={membershipInfo?.active ? membershipInfo.paidUntil : null}
        onClose={() => {
          setIsAdmissionModalOpen(false);
          setIsRenewingMembership(false);
        }}
        walletAddress={account}
        onSuccess={async () => {
          window.dispatchEvent(new Event('zyphra:groups-changed')); // refresh the Payments tab
          try {
            const m = await checkMembership();
            if (e2eeProfile) {
              setE2eeProfile({ ...e2eeProfile, is_platform_paid: m.paid } as any);
            }
            if (m.paid) {
              setGateError(null);
              setGateNotice('Payment verified. Welcome to Zyphra.');
              setAccessEntered(true);
            } else {
              setGateNotice(describeMembership(false, m.paidUntil));
            }
          } catch {
            setGateNotice('Payment submitted. Press Connect to verify and enter.');
          }
        }}
      />

      {/* Prompt user to set a @username when authenticated without one */}
      <UsernamePromptModal
        isOpen={Boolean(
          accessEntered &&
          e2eeProfile &&
          !e2eeProfile.username?.trim() &&
          !usernamePromptDismissed &&
          !isAdmissionModalOpen &&
          !isRenewingMembership
        )}
        onSuccess={(updatedUser) => {
          setE2eeProfile(updatedUser);
          setUsernamePromptDismissed(false);
        }}
        onDismiss={() => setUsernamePromptDismissed(true)}
      />

      {accessEntered && e2eeProfile && <NotificationToast />}
    </div>
  );
};

/** Top-level router: /Admin456 is a fully separate page (login-gated); /terms, /privacy and /refunds are
 * public policy pages (no sign-in); everything else is the chat app. */
export const App: React.FC = () => {
  const path = typeof window !== 'undefined' ? window.location.pathname : '/';
  const isAdminRoute = path.replace(/\/+$/, '').toLowerCase() === '/admin456';
  if (isAdminRoute) {
    return (
      <OnDemand>
        <AdminPortal />
      </OnDemand>
    );
  }
  const legal = legalKindForPath(path);
  if (legal) return <LegalPage kind={legal} />;
  return <MainApp />;
};

export default App;