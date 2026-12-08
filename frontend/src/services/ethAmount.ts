/**
 * Exact ETH amounts as text, for showing prices (no floating point: 0.1 * 12 must be 1.2, not 1.2000000000000002).
 * The server is the authority on prices; these helpers only display what the admin typed.
 */

const WEI_PER_ETH = 10n ** 18n;
const ETH_AMOUNT = /^[0-9]{1,6}(\.[0-9]{1,18})?$/;

/** "0.05" -> 50000000000000000n; null when it is not a plain ETH amount with at most 18 decimals. */
export function ethToWei(text: string): bigint | null {
  const t = (text || '').trim();
  if (!ETH_AMOUNT.test(t)) return null;
  const [whole, frac = ''] = t.split('.');
  return BigInt(whole) * WEI_PER_ETH + BigInt((frac + '0'.repeat(18)).slice(0, 18));
}

/** 50000000000000000n -> "0.05" (no trailing zeros). */
export function weiToEth(wei: bigint): string {
  const whole = wei / WEI_PER_ETH;
  const frac = (wei % WEI_PER_ETH).toString().padStart(18, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : `${whole}`;
}

/** The yearly price for a monthly ETH price: exactly 12 x. Null when the input is not a valid amount. */
export function yearlyFromMonthlyEth(monthly: string): string | null {
  const wei = ethToWei(monthly);
  return wei === null ? null : weiToEth(wei * 12n);
}
