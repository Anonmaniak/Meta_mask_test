import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  fetchPlatformPricing,
  formatDate,
  submitPaymentForVerification,
  type PlatformPricing,
  type BillingPeriod,
} from '../services/platformApi';
import { isMetaMaskInstalled } from '../services/web3';
import { X, ShieldCheck, Loader2, AlertCircle, CheckCircle2, Wallet } from 'lucide-react';
import { PricingModalSkeleton } from './Skeleton';
import { PasteTxHash } from './PasteTxHash';
import { LEGAL_PATHS } from '../legal/legalContent';

interface PlatformAdmissionModalProps {
  isOpen: boolean;
  onClose: () => void;
  walletAddress: string | null;
  onSuccess: () => void;
  /** Opened from "Renew" instead of the first-time join screen. */
  renewing?: boolean;
  /** Detected on Connect: the wallet's membership ended on this date (lapsed member). */
  lapsedOn?: string | null;
  /** Detected on Connect: the wallet is an active member until this date (shown when renewing early). */
  activeUntil?: string | null;
}

const CHAIN_NAMES: Record<number, string> = {
  1: 'Ethereum Mainnet',
  11155111: 'Sepolia (test network)',
};

const POLL_EVERY_MS = 7000; // under the server's limit of 10 checks a minute per member
const POLL_FOR_MS = 5 * 60 * 1000;
/** The price only changes when the admin changes it; a periodic re-read keeps the window current. */
const QUOTE_REFRESH_MS = 60000;
/** While the admin is changing payment settings, re-check often so the button comes back quickly. */
const UPDATING_REFRESH_MS = 10000;
const UPDATING_MESSAGE = 'Payments are being updated. Please try again in a few minutes.';
const NOT_PRICED_MESSAGE = 'Membership payments are not open yet: the price has not been set. Please check back soon.';

type Phase = 'quote' | 'wallet' | 'confirming' | 'success';

const pendingKey = (addr: string) => `zyphra_pending_entry_tx:${addr.toLowerCase()}`;

type PendingTx = { hash: string; chainId: number; period?: BillingPeriod };

function readPending(addr: string): PendingTx | null {
  try {
    const raw = localStorage.getItem(pendingKey(addr));
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}
function writePending(addr: string, value: PendingTx | null) {
  try {
    if (value) localStorage.setItem(pendingKey(addr), JSON.stringify(value));
    else localStorage.removeItem(pendingKey(addr));
  } catch {
    // storage unavailable: payment still works, it just cannot be resumed after a refresh
  }
}

const shortHash = (h: string) => `${h.slice(0, 10)}...${h.slice(-8)}`;


export const PlatformAdmissionModal: React.FC<PlatformAdmissionModalProps> = ({
  isOpen,
  onClose,
  walletAddress,
  onSuccess,
  renewing = false,
  lapsedOn = null,
  activeUntil = null,
}) => {
  const [period, setPeriod] = useState<BillingPeriod>('monthly');
  const [pricing, setPricing] = useState<PlatformPricing | null>(null);
  const [loading, setLoading] = useState(true);
  const [phase, setPhase] = useState<Phase>('quote');
  const [error, setError] = useState<string | null>(null);
  const [txHash, setTxHash] = useState<string | null>(null);
  const [confirmNote, setConfirmNote] = useState<string | null>(null);
  const aliveRef = useRef(false);
  const busyRef = useRef(false);
  // Bumped to stop a running confirmation loop (e.g. once a pasted transaction hash is confirmed).
  const confirmRunRef = useRef(0);
  const [showPaste, setShowPaste] = useState(false);

  const loadPricing = useCallback(async (): Promise<PlatformPricing | null> => {
    try {
      const p = await fetchPlatformPricing();
      if (aliveRef.current) setPricing(p);
      return p;
    } catch (err) {
      if (aliveRef.current) {
        setError(err instanceof Error ? err.message : 'Could not load the membership price.');
      }
      return null;
    }
  }, []);

  /** Asks the server to verify `hash` until it is confirmed, failed, or we run out of time. */
  const confirmPayment = useCallback(
    async (hash: string, chainId: number, billingPeriod: BillingPeriod = 'monthly') => {
      if (!walletAddress) return;
      setPhase('confirming');
      setTxHash(hash);
      setConfirmNote(null);
      const myRun = ++confirmRunRef.current;
      const startedAt = Date.now();
      let lastReason = '';
      while (aliveRef.current && confirmRunRef.current === myRun && Date.now() - startedAt < POLL_FOR_MS) {
        try {
          const res = await submitPaymentForVerification(hash, chainId, 'platform_entry', undefined, billingPeriod);
          if (res.success && res.status === 'verified') {
            writePending(walletAddress, null);
            if (!aliveRef.current) return;
            setPhase('success');
            setTimeout(() => {
              if (!aliveRef.current) return;
              onSuccess();
              onClose();
            }, 1400);
            return;
          }
          if (res.status === 'failed') {
            writePending(walletAddress, null);
            if (aliveRef.current) {
              setPhase('quote');
              setTxHash(null);
              setError(
                res.reason ||
                'The payment could not be verified. If you were charged, contact the admin with your transaction hash.'
              );
              void loadPricing();
            }
            return;
          }
          lastReason = res.reason || '';
          if (aliveRef.current) setConfirmNote(lastReason || null);
        } catch (err: any) {
          // 409 = hash belongs to another account; other errors: keep trying briefly, then surface
          if (err?.status === 409 || err?.status === 400) {
            writePending(walletAddress, null);
            if (aliveRef.current) {
              setPhase('quote');
              setTxHash(null);
              setError(err.message);
            }
            return;
          }
          lastReason = err?.message || lastReason;
        }
        await new Promise((r) => setTimeout(r, POLL_EVERY_MS));
      }
      if (aliveRef.current && confirmRunRef.current === myRun) {
        setShowPaste(true);
        setError(
          `Still waiting for the network to confirm your payment${lastReason ? ` (${lastReason})` : ''}. ` +
          'You can close this window; it will keep checking next time you connect. ' +
          'If you used Speed up in MetaMask, paste the new transaction hash below.'
        );
      }
    },
    [walletAddress, onSuccess, onClose, loadPricing]
  );

  // Open / close lifecycle: load the price, resume any payment that was still confirming.
  useEffect(() => {
    if (!isOpen) {
      aliveRef.current = false;
      return;
    }
    aliveRef.current = true;
    setError(null);
    setPhase('quote');
    setTxHash(null);
    setLoading(true);
    loadPricing().finally(() => {
      if (aliveRef.current) setLoading(false);
    });
    if (walletAddress) {
      const pending = readPending(walletAddress);
      if (pending) {
        setPeriod(pending.period || 'monthly');
        void confirmPayment(pending.hash, pending.chainId, pending.period || 'monthly');
      }
    }
    const refresh = setInterval(() => {
      if (!busyRef.current && aliveRef.current) void loadPricing();
    }, QUOTE_REFRESH_MS);
    return () => {
      aliveRef.current = false;
      clearInterval(refresh);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isOpen, walletAddress]);

  const updating = Boolean(pricing?.payments_updating);

  /** A pasted transaction hash was confirmed: stop waiting on the old one and let the member in. */
  const handlePasteVerified = () => {
    confirmRunRef.current += 1;
    if (walletAddress) writePending(walletAddress, null);
    setError(null);
    setPhase('success');
    setTimeout(() => {
      if (!aliveRef.current) return;
      onSuccess();
      onClose();
    }, 1400);
  };
  useEffect(() => {
    if (!isOpen || !updating) return;
    const t = setInterval(() => {
      if (!busyRef.current && aliveRef.current) void loadPricing();
    }, UPDATING_REFRESH_MS);
    return () => clearInterval(t);
  }, [isOpen, updating, loadPricing]);

  if (!isOpen) return null;

  const handlePay = async () => {
    setError(null);
    if (!isMetaMaskInstalled()) {
      setError('MetaMask wallet not available');
      return;
    }
    if (!walletAddress) {
      setError('Connect your MetaMask wallet first.');
      return;
    }
    busyRef.current = true;
    try {
      // Always pay the current price (the admin may have changed it since the window opened)
      const fresh = (await loadPricing()) || pricing;
      if (!fresh || !fresh.price_configured) {
        throw new Error(NOT_PRICED_MESSAGE);
      }
      if (!fresh.authorized_payment_destination) {
        throw new Error('The payment address is not configured yet. Please contact the administrator.');
      }
      if (fresh.payments_updating) {
        throw new Error(UPDATING_MESSAGE);
      }
      const plan = fresh.plans?.[period];
      const valueWei = BigInt(plan?.wei || fresh.platform_entry_fee_wei || '0');
      if (valueWei <= 0n) {
        throw new Error('Membership is currently free. Close this window and press Connect.');
      }

      const ethereum = (window as any).ethereum;
      setPhase('wallet');

      // Network must be one the server accepts
      const allowed = fresh.allowed_payment_chain_ids?.length ? fresh.allowed_payment_chain_ids : [1];
      let chainId = parseInt(await ethereum.request({ method: 'eth_chainId' }), 16);
      if (!allowed.includes(chainId)) {
        try {
          await ethereum.request({
            method: 'wallet_switchEthereumChain',
            params: [{ chainId: '0x' + allowed[0].toString(16) }],
          });
          chainId = allowed[0];
        } catch {
          throw new Error(
            `Switch MetaMask to ${allowed.map((c) => CHAIN_NAMES[c] || `chain ${c}`).join(' or ')} and try again.`
          );
        }
      }

      // Friendly balance check before MetaMask opens
      try {
        const balHex: string = await ethereum.request({
          method: 'eth_getBalance',
          params: [walletAddress, 'latest'],
        });
        if (BigInt(balHex) < valueWei) {
          throw new Error(
            `Not enough ETH on ${CHAIN_NAMES[chainId] || `chain ${chainId}`}: you need ${plan?.eth ?? fresh.platform_entry_fee_eth} ETH plus the network fee.`
          );
        }
      } catch (balErr) {
        if (balErr instanceof Error && balErr.message.startsWith('Not enough ETH')) throw balErr;
        // balance lookup failed: let MetaMask decide
      }

      const hash: string = await ethereum.request({
        method: 'eth_sendTransaction',
        params: [
          {
            from: walletAddress,
            to: fresh.authorized_payment_destination,
            value: '0x' + valueWei.toString(16),
          },
        ],
      });
      writePending(walletAddress, { hash, chainId, period });
      await confirmPayment(hash, chainId, period);
    } catch (err: any) {
      setPhase('quote');
      if (err?.code === 4001) setError('You cancelled the payment in MetaMask.');
      else setError(err instanceof Error ? err.message : String(err));
    } finally {
      busyRef.current = false;
    }
  };

  const plan = pricing?.plans?.[period];
  const feeEth = plan?.eth ?? pricing?.platform_entry_fee_eth ?? '';
  const notPriced = Boolean(pricing && !pricing.price_configured);
  const working = phase === 'wallet' || phase === 'confirming';
  const allowedChains = pricing?.allowed_payment_chain_ids?.length ? pricing.allowed_payment_chain_ids : [1];
  const networkLabel = allowedChains.map((c) => CHAIN_NAMES[c] || `Chain ${c}`).join(' / ');
  const isMainnetOnly = allowedChains.every((c) => c === 1);

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="admission-title"
      className="chat-action-modal-backdrop"
      style={{ zIndex: 9999 }}
    >
      <div
        style={{
          width: '100%',
          maxWidth: '500px',
          background: 'var(--bg-card)',
          color: 'var(--text-main)',
          borderRadius: '26px',
          border: '1px solid var(--border-strong)',
          boxShadow: 'var(--shadow-pop)',
          overflow: 'hidden',
          maxHeight: '94dvh',
          overflowY: 'auto',
        }}
      >
        <div
          style={{
            padding: '1.4rem 1.7rem',
            borderBottom: '1px solid var(--border-subtle)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.7rem' }}>
            <ShieldCheck size={24} style={{ color: 'var(--accent)' }} />
            <div>
              <h3 id="admission-title" style={{ margin: 0, fontSize: '1.55rem', fontWeight: 600, letterSpacing: '-0.015em' }}>
                {renewing ? 'Renew your membership' : 'Payment required'}
              </h3>
              <p style={{ margin: '2px 0 0', fontSize: '0.92rem', color: 'var(--text-secondary)' }}>
                {renewing ? 'Membership paid in ETH: monthly or yearly' : 'Complete your membership payment in ETH to enter Zyphra'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={phase === 'wallet'}
            aria-label="Close"
            style={{
              background: 'none',
              border: 'none',
              color: 'var(--text-secondary)',
              cursor: phase === 'wallet' ? 'not-allowed' : 'pointer',
              padding: 4,
            }}
          >
            <X size={18} />
          </button>
        </div>

        <div style={{ padding: '1.7rem', display: 'flex', flexDirection: 'column', gap: '1.3rem' }}>
          {loading && !pricing ? (
            <PricingModalSkeleton />
          ) : phase === 'success' ? (
            <div style={{ textAlign: 'center', padding: '1rem 0' }}>
              <CheckCircle2 size={52} style={{ color: 'var(--ok)' }} />
              <h4 style={{ margin: '0.8rem 0 0.3rem', fontSize: '1.5rem', fontWeight: 500 }}>Payment confirmed</h4>
              <p style={{ margin: 0, fontSize: '0.88rem', color: 'var(--text-secondary)' }}>
                {renewing ? 'Your membership has been extended.' : 'Your wallet is now a verified member.'}
              </p>
            </div>
          ) : (
            <>
              {walletAddress && (
                <div
                  role="status"
                  style={{
                    display: 'flex',
                    gap: 10,
                    alignItems: 'flex-start',
                    border: '1px solid var(--border-subtle)',
                    borderRadius: 14,
                    padding: '0.8rem 1rem',
                    fontSize: '0.92rem',
                    lineHeight: 1.45,
                    color: 'var(--text-secondary)',
                  }}
                >
                  <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2, color: activeUntil ? 'var(--ok)' : 'var(--accent)' }} />
                  <span>
                    <strong style={{ color: 'var(--text-main)' }}>
                      {walletAddress.slice(0, 6)}...{walletAddress.slice(-4)}:
                    </strong>{' '}
                    {activeUntil
                      ? `active member until ${formatDate(activeUntil)}. Renewing adds time on top.`
                      : lapsedOn
                        ? `membership ended on ${formatDate(lapsedOn)}. Renew to get back in.`
                        : 'no membership found for this wallet. Choose a plan to join.'}
                  </span>
                </div>
              )}

              {pricing && !notPriced && (
                <div
                  style={{
                    border: '1px solid var(--border-subtle)',
                    borderRadius: 20,
                    padding: '1.3rem',
                    background: 'var(--bg-input)',
                  }}
                >
                  <div role="radiogroup" aria-label="Billing period" className="plan-grid" style={{ marginBottom: 18 }}>
                    {(['monthly', 'yearly'] as BillingPeriod[]).map((p) => {
                      const selected = period === p;
                      const amount = pricing.plans?.[p]?.eth ?? '0';
                      return (
                        <button
                          key={p}
                          type="button"
                          role="radio"
                          aria-checked={selected}
                          disabled={working}
                          className="plan-card"
                          onClick={() => setPeriod(p)}
                        >
                          <span className="plan-card__name">{p === 'monthly' ? 'Monthly' : 'Yearly (12 months)'}</span>
                          <span className="plan-card__price">
                            {amount} ETH
                            <small>{p === 'monthly' ? 'per month (30 days)' : 'per year (365 days)'}</small>
                          </span>
                        </button>
                      );
                    })}
                  </div>
                  <div style={{ fontSize: '0.9rem', color: 'var(--text-secondary)' }}>
                    You pay now ({period === 'monthly' ? '30 days' : '365 days'} of access)
                  </div>
                  <div style={{ display: 'flex', alignItems: 'baseline', gap: 10, marginTop: 4, flexWrap: 'wrap' }}>
                    <span style={{ fontSize: '2.7rem', fontWeight: 500, fontFamily: 'var(--font-display)', letterSpacing: '-0.02em', lineHeight: 1, fontVariantNumeric: 'tabular-nums' }}>
                      {feeEth} ETH
                    </span>
                  </div>
                  <div style={{ marginTop: 10, fontSize: '0.86rem', color: 'var(--text-muted)' }}>
                    A fixed price in ETH. The yearly plan is exactly 12 monthly payments.
                  </div>
                  <div
                    aria-label="Payment network"
                    style={{
                      marginTop: 12,
                      paddingTop: 10,
                      borderTop: '1px solid var(--border-subtle)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 8,
                      fontSize: '0.88rem',
                      flexWrap: 'wrap',
                    }}
                  >
                    <span style={{ color: 'var(--text-secondary)' }}>Network</span>
                    <span
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 6,
                        fontWeight: 600,
                        color: isMainnetOnly ? 'var(--ok)' : 'var(--accent)',
                      }}
                    >
                      <span
                        aria-hidden="true"
                        style={{
                          width: 7,
                          height: 7,
                          borderRadius: '50%',
                          background: isMainnetOnly ? 'var(--ok)' : 'var(--accent)',
                        }}
                      />
                      {networkLabel}
                    </span>
                  </div>
                </div>
              )}

              {phase === 'confirming' && (
                <div style={{ display: 'flex', gap: 10, alignItems: 'flex-start', fontSize: '0.88rem' }}>
                  <Loader2 size={18} className="wg__spin" style={{ flexShrink: 0, marginTop: 2 }} />
                  <div>
                    Waiting for the network to confirm your payment. This usually takes under a minute.
                    {confirmNote && (
                      <div style={{ marginTop: 4, color: 'var(--text-secondary)' }}>{confirmNote}</div>
                    )}
                    {txHash && (
                      <div
                        style={{
                          marginTop: 4,
                          fontFamily: 'ui-monospace, monospace',
                          fontSize: '0.86rem',
                          color: 'var(--text-secondary)',
                        }}
                      >
                        {shortHash(txHash)}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {error && (
                <div
                  role="alert"
                  style={{
                    display: 'flex',
                    gap: 8,
                    alignItems: 'flex-start',
                    border: '1px solid color-mix(in srgb, var(--danger) 35%, transparent)',
                    background: 'var(--danger-soft)',
                    color: 'var(--danger)',
                    borderRadius: 14,
                    padding: '0.8rem 1rem',
                    fontSize: '0.92rem',
                    lineHeight: 1.45,
                  }}
                >
                  <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
                  <span>{error}</span>
                </div>
              )}

              {updating && phase === 'quote' && (
                <div
                  role="status"
                  style={{
                    display: 'flex',
                    gap: 10,
                    alignItems: 'flex-start',
                    border: '1px solid var(--border-subtle)',
                    borderRadius: 14,
                    padding: '0.8rem 1rem',
                    fontSize: '0.92rem',
                    lineHeight: 1.45,
                    color: 'var(--text-secondary)',
                  }}
                >
                  <Loader2 size={16} className="wg__spin" style={{ flexShrink: 0, marginTop: 2 }} />
                  <span>
                    {UPDATING_MESSAGE}
                    {pricing?.payments_updating_until
                      ? ` Payments reopen by ${new Date(pricing.payments_updating_until).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}.`
                      : ''}
                  </span>
                </div>
              )}

              {notPriced && phase === 'quote' && (
                <div
                  role="status"
                  style={{
                    display: 'flex',
                    gap: 10,
                    alignItems: 'flex-start',
                    border: '1px solid var(--border-subtle)',
                    borderRadius: 14,
                    padding: '0.8rem 1rem',
                    fontSize: '0.92rem',
                    lineHeight: 1.45,
                    color: 'var(--text-secondary)',
                  }}
                >
                  <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
                  <span>{NOT_PRICED_MESSAGE}</span>
                </div>
              )}

              {phase !== 'confirming' && (
                <button
                  type="button"
                  className="btn-solid"
                  onClick={handlePay}
                  disabled={working || !pricing || updating || notPriced}
                  style={{ justifyContent: 'center', padding: '1rem 1.2rem', fontSize: '1.02rem', gap: 10 }}
                >
                  {updating && phase === 'quote' ? (
                    <>
                      <Loader2 size={16} className="wg__spin" /> Payments are updating
                    </>
                  ) : phase === 'wallet' ? (
                    <>
                      <Loader2 size={16} className="wg__spin" /> Confirm in MetaMask...
                    </>
                  ) : (
                    <>
                      <Wallet size={16} /> {notPriced ? 'Payments not open yet' : `Pay ${pricing ? `${feeEth} ETH` : ''}`}
                    </>
                  )}
                </button>
              )}

              {phase !== 'wallet' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <button
                    type="button"
                    onClick={() => setShowPaste((v) => !v)}
                    aria-expanded={showPaste}
                    style={{
                      alignSelf: 'flex-start',
                      background: 'none',
                      border: 'none',
                      padding: 0,
                      color: 'var(--accent)',
                      cursor: 'pointer',
                      fontSize: '0.9rem',
                      textDecoration: 'underline',
                    }}
                  >
                    Already paid? Paste your transaction hash
                  </button>
                  {showPaste && <PasteTxHash walletAddress={walletAddress} onVerified={handlePasteVerified} />}
                </div>
              )}

              <p style={{ margin: 0, fontSize: '0.86rem', color: 'var(--text-muted)', lineHeight: 1.55 }}>
                Your membership is tied to your wallet, so you can connect from any device. It lasts 30 days (monthly) or
                365 days (yearly) and you can renew any time: the time you have left is kept.
              </p>
              <p style={{ margin: 0, fontSize: '0.86rem', color: 'var(--text-muted)', lineHeight: 1.55 }}>
                Blockchain payments are final. Before paying, please read the{' '}
                <a href={LEGAL_PATHS.terms} target="_blank" rel="noopener noreferrer">Terms of Service</a>,{' '}
                <a href={LEGAL_PATHS.refunds} target="_blank" rel="noopener noreferrer">Refund Policy</a> and{' '}
                <a href={LEGAL_PATHS.privacy} target="_blank" rel="noopener noreferrer">Privacy Policy</a>.
              </p>
            </>
          )}
        </div>
      </div>
    </div>
  );
};