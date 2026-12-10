import React, { useEffect, useRef, useState } from 'react';
import { CheckCircle2, Loader2, AlertCircle } from 'lucide-react';
import { fetchPlatformPricing, submitPaymentForVerification } from '../services/platformApi';

/**
 * "Already paid? Paste your transaction hash."
 *
 * For when MetaMask "Speed up" replaced a payment with a new transaction (new hash) and the app is
 * still waiting on the old one, or the app was closed before it could confirm. The member pastes the
 * hash from MetaMask's Activity list; the server checks it exactly like a normal payment (sent from one
 * of the member's linked wallets, to Zyphra's payment address, at least the price) and, if the amount
 * covers a year, gives a year.
 */

const HASH_RE = /^0x[0-9a-fA-F]{64}$/;
const POLL_EVERY_MS = 8000; // the server allows 10 checks a minute per member
const POLL_FOR_MS = 3 * 60 * 1000;

/** Server reasons in plain words. */
function explain(reason: string | undefined): string {
  const r = (reason || '').toLowerCase();
  if (r.includes('sender mismatch')) return 'This payment was sent from a wallet that is not linked to your account.';
  if (r.includes('recipient mismatch')) return "This payment did not go to Zyphra's payment address.";
  if (r.includes('reverted')) return 'This transaction failed on the network, so no ETH was sent.';
  if (r.includes('insufficient')) return `The amount is below the membership price. ${reason}`;
  if (r.includes('unsupported chain') || r.includes('payment network') || r.includes('signed for chain'))
    return 'This transaction is on a different network than the one Zyphra uses.';
  return reason || 'This transaction could not be accepted.';
}

interface Props {
  walletAddress: string | null;
  /** Called once the pasted payment is confirmed. */
  onVerified: () => void;
  compact?: boolean;
}

export const PasteTxHash: React.FC<Props> = ({ walletAddress, onVerified, compact = false }) => {
  const [hash, setHash] = useState('');
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ tone: 'ok' | 'wait' | 'bad'; text: string } | null>(null);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const clean = hash.trim();
  const valid = HASH_RE.test(clean);

  const check = async () => {
    if (!valid || busy) return;
    setBusy(true);
    setNote(null);
    try {
      const pricing = await fetchPlatformPricing();
      const chainId = pricing.allowed_payment_chain_ids?.[0] || 1;
      const started = Date.now();
      while (alive.current && Date.now() - started < POLL_FOR_MS) {
        let res;
        try {
          res = await submitPaymentForVerification(clean, chainId, 'platform_entry', undefined, 'auto');
        } catch (err: any) {
          if (!alive.current) return;
          setNote({ tone: 'bad', text: explain(err?.message) });
          return;
        }
        if (!alive.current) return;
        if (res.success && res.status === 'verified') {
          if (walletAddress) {
            try {
              // Stop waiting on the old (replaced) transaction.
              localStorage.removeItem(`zyphra_pending_entry_tx:${walletAddress.toLowerCase()}`);
            } catch {
              // storage unavailable: nothing to clear
            }
          }
          setNote({
            tone: 'ok',
            text: res.already_verified ? 'This payment was already confirmed.' : 'Payment confirmed. Your membership is active.',
          });
          setHash('');
          onVerified();
          return;
        }
        if (res.status === 'failed') {
          setNote({ tone: 'bad', text: explain(res.reason) });
          return;
        }
        setNote({ tone: 'wait', text: `Found it. ${res.reason || 'Waiting for the network to confirm.'}` });
        await new Promise((r) => setTimeout(r, POLL_EVERY_MS));
      }
      if (alive.current) {
        setNote({ tone: 'wait', text: 'Still waiting for the network. Try again in a few minutes; nothing is lost.' });
      }
    } catch (err: any) {
      if (alive.current) setNote({ tone: 'bad', text: err?.message || 'Could not check this transaction.' });
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  const color = note?.tone === 'ok' ? 'var(--ok)' : note?.tone === 'bad' ? 'var(--danger)' : 'var(--text-secondary)';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      {!compact && (
        <p className="deck-subtitle" style={{ margin: 0 }}>
          Paid, but your membership is not showing? This happens if you used Speed up in MetaMask. Open MetaMask, go to
          Activity, open the payment and copy its transaction hash (it starts with 0x).
        </p>
      )}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <input
          type="text"
          inputMode="text"
          spellCheck={false}
          autoComplete="off"
          aria-label="Transaction hash"
          placeholder="0x..."
          value={hash}
          disabled={busy}
          onChange={(e) => setHash(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void check();
          }}
          style={{
            flex: '1 1 260px',
            minWidth: 0,
            fontFamily: 'ui-monospace, monospace',
            fontSize: '0.88rem',
            background: 'var(--bg-input)',
            border: '1px solid var(--border-strong)',
            color: 'var(--text-main)',
            borderRadius: 10,
            padding: '9px 11px',
          }}
        />
        <button type="button" className="btn-outline" onClick={() => void check()} disabled={!valid || busy}>
          {busy ? <Loader2 size={15} className="wg__spin" /> : null}
          <span>{busy ? 'Checking' : 'Check payment'}</span>
        </button>
      </div>
      {clean && !valid && (
        <div style={{ fontSize: '0.86rem', color: 'var(--text-muted)' }}>
          A transaction hash is 0x followed by 64 letters and numbers.
        </div>
      )}
      {note && (
        <div role="status" style={{ display: 'flex', gap: 8, alignItems: 'flex-start', fontSize: '0.88rem', color }}>
          {note.tone === 'ok' ? (
            <CheckCircle2 size={15} style={{ flexShrink: 0, marginTop: 2 }} />
          ) : note.tone === 'bad' ? (
            <AlertCircle size={15} style={{ flexShrink: 0, marginTop: 2 }} />
          ) : (
            <Loader2 size={15} className="wg__spin" style={{ flexShrink: 0, marginTop: 2 }} />
          )}
          <span>{note.text}</span>
        </div>
      )}
    </div>
  );
};
