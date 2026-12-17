/**
 * Long chats put only their latest messages on the page (see services/timelineWindow.ts). A message
 * further back is still in memory, just not drawn: asking for it fires this event, and the timeline
 * that holds it draws it and scrolls to it.
 */
export const REVEAL_MESSAGE_EVENT = 'zyphra:reveal-message';

export interface RevealMessageDetail {
  id: string;
  /** Set to true by the timeline that holds the message (it then scrolls to it itself). */
  claimed: boolean;
}

/** Scrolls to a message that is on the page and briefly highlights it. False when it is not drawn.
 *  `instant`: jump without the smooth glide (used right after older messages were drawn above it). */
export function highlightMessageRow(messageId: string, instant = false): boolean {
  if (!messageId || typeof document === 'undefined') return false;
  const safe = typeof CSS !== 'undefined' && CSS.escape ? CSS.escape(messageId) : messageId.replace(/"/g, '');
  const row = document.querySelector<HTMLElement>(`[data-msg-id="${safe}"]`);
  if (!row) return false;
  const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  row.scrollIntoView({ block: 'center', behavior: instant || reduce ? ('instant' as ScrollBehavior) : 'smooth' });
  row.classList.remove('ig-flash');
  void row.offsetWidth;
  row.classList.add('ig-flash');
  setTimeout(() => row.classList.remove('ig-flash'), 1600);
  return true;
}

/** Scrolls to a message by id and briefly highlights it, drawing it first if it is loaded but further
 *  back than what is on the page. Returns false only when the message is not loaded at all. */
export function jumpToMessage(messageId: string): boolean {
  if (highlightMessageRow(messageId)) return true;
  if (!messageId || typeof window === 'undefined') return false;
  const detail: RevealMessageDetail = { id: messageId, claimed: false };
  window.dispatchEvent(new CustomEvent<RevealMessageDetail>(REVEAL_MESSAGE_EVENT, { detail }));
  return detail.claimed;
}