import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { buildTimeline, formatFullTimestamp, isEmojiOnly, type RunPosition } from '../../services/chatFormat';
import { olderStart, revealStart, shouldReturnToLatest, windowStart } from '../../services/timelineWindow';
import { highlightMessageRow, REVEAL_MESSAGE_EVENT, type RevealMessageDetail } from './jumpToMessage';
import './chatIg.css';
import { MentionText } from './MessageExtras';

/**
 * Instagram-style conversation used by the Members' room, private chats and groups.
 * The caller supplies how to read its message type and what goes inside each row; this component
 * handles the session labels ("Today 4:10 PM"), runs (tight corners, name once, avatar once),
 * alignment (yours right, others left) and the hover / tap actions.
 */
export interface RowContext {
  mine: boolean;
  position: RunPosition;
  /** Last message of a run (where "Seen" / "Sending..." go). */
  isRunEnd: boolean;
  /** Full date and time, for tooltips. */
  fullTime: string;
}

export interface ChatTimelineProps<T> {
  items: readonly T[];
  getKey: (item: T, index: number) => string;
  getTime: (item: T) => string | number | Date;
  getSender: (item: T) => string;
  isMine: (item: T) => boolean;
  /** Show names above other people's runs (groups and the Members' room; not 1-to-1 chats). */
  showNames: boolean;
  getName?: (item: T) => string;
  getInitials?: (item: T) => string;
  /** Click on a name / avatar (e.g. start a private chat). */
  onSenderClick?: (item: T) => void;
  renderBody: (item: T, ctx: RowContext) => React.ReactNode;
  renderFooter?: (item: T, ctx: RowContext) => React.ReactNode;
  renderActions?: (item: T, ctx: RowContext) => React.ReactNode;
  isPending?: (item: T) => boolean;
  /** Message id put on the row (`data-msg-id`), so a reply can jump to the message it quotes. */
  getMessageId?: (item: T) => string | undefined;
  /**
   * Long conversations: draw only the latest `windowSize` messages, and `windowSize` older ones each
   * time the reader scrolls near the top (services/timelineWindow.ts). Unset = draw everything.
   */
  windowSize?: number;
  /** Which conversation this is: opening another one starts again from its latest messages. */
  windowResetKey?: string | null;
}

const NEAR_TOP_PX = 400; // start drawing older messages this far before the reader reaches the top
const NEAR_BOTTOM_PX = 120;

/** The element that scrolls the conversation (the nearest scrollable ancestor). */
function scrollParent(el: HTMLElement | null): HTMLElement | null {
  let node = el?.parentElement || null;
  while (node) {
    const oy = getComputedStyle(node).overflowY;
    if (oy === 'auto' || oy === 'scroll' || oy === 'overlay') return node;
    node = node.parentElement;
  }
  return null;
}

/** Moves the scroll position at once. The chat area has `scroll-behavior: smooth`, which would turn a
 *  correction into a visible glide (and pass through positions that trigger more loading). */
function scrollInstantly(scroller: HTMLElement, top: number): void {
  scroller.scrollTo({ top, behavior: 'instant' as ScrollBehavior });
}

function rowTop(root: HTMLElement | null, key: string, scroller: HTMLElement): number | null {
  if (!root) return null;
  const safe = typeof CSS !== 'undefined' && CSS.escape ? CSS.escape(key) : key.replace(/"/g, '');
  const row = root.querySelector<HTMLElement>(`[data-tl-key="${safe}"]`);
  return row ? row.getBoundingClientRect().top - scroller.getBoundingClientRect().top : null;
}

export function ChatTimeline<T>(props: ChatTimelineProps<T>) {
  const {
    items,
    getKey,
    getTime,
    getSender,
    isMine,
    showNames,
    getName,
    getInitials,
    onSenderClick,
    renderBody,
    renderFooter,
    renderActions,
    isPending,
    getMessageId,
    windowSize,
    windowResetKey,
  } = props;

  // ---- which messages are drawn (long chats: only the latest ones, older ones on scroll-up) ----
  const windowed = Boolean(windowSize && windowSize > 0);
  const size = windowed ? (windowSize as number) : 0;
  const resetKey = windowResetKey ?? null;
  const keys = useMemo(() => items.map((item, i) => getKey(item, i)), [items]); // eslint-disable-line react-hooks/exhaustive-deps
  const [win, setWin] = useState<{ resetKey: string | null; startKey: string | null }>({ resetKey, startKey: null });
  const fromEndRef = useRef<{ resetKey: string | null; fromEnd: number } | null>(null);
  const startKey = win.resetKey === resetKey ? win.startKey : null; // another chat: its latest messages
  const prevFromEnd = fromEndRef.current && fromEndRef.current.resetKey === resetKey ? fromEndRef.current.fromEnd : null;
  const start = windowed ? windowStart(keys, startKey, size, prevFromEnd) : 0;
  fromEndRef.current = { resetKey, fromEnd: keys.length - start };
  const shown = useMemo(() => (start > 0 ? items.slice(start) : items), [items, start]);

  // Recompute labels when the minute changes so "Today" turns into "Yesterday" after midnight.
  const minute = Math.floor(Date.now() / 60_000);
  const entries = useMemo(
    () => buildTimeline(shown, { getKey: (_item, i) => keys[start + i], getTime, getSender }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [shown, keys, start, minute]
  );

  const rootRef = useRef<HTMLDivElement>(null);
  const pendingAnchorRef = useRef<{ key: string; top: number } | null>(null);
  const pendingBottomRef = useRef(false);
  const pendingJumpRef = useRef<string | null>(null);
  // Just after drawing an older message to jump to it, the view is still at the bottom for a moment:
  // do not snap back to the latest messages before the scroll to it has happened.
  const holdWindowUntilRef = useRef(0);
  // Latest values for the scroll and reveal handlers (attached once, not on every render).
  const live = useRef({ keys, start, resetKey, startKey, size, items, getMessageId });
  live.current = { keys, start, resetKey, startKey, size, items, getMessageId };

  const showOlder = useCallback(() => {
    const { keys: k, start: st, resetKey: rk, size: sz } = live.current;
    if (st <= 0) return;
    const scroller = scrollParent(rootRef.current);
    if (scroller) {
      const top = rowTop(rootRef.current, k[st], scroller);
      if (top !== null) pendingAnchorRef.current = { key: k[st], top };
    }
    setWin({ resetKey: rk, startKey: k[olderStart(st, sz)] });
  }, []);

  // After drawing: keep what the reader was looking at in place, or keep them at the bottom.
  useLayoutEffect(() => {
    if (!windowed) return;
    const scroller = scrollParent(rootRef.current);
    if (!scroller) return;
    const anchor = pendingAnchorRef.current;
    if (anchor) {
      pendingAnchorRef.current = null;
      const top = rowTop(rootRef.current, anchor.key, scroller);
      if (top !== null && top !== anchor.top) scrollInstantly(scroller, scroller.scrollTop + top - anchor.top);
    }
    if (pendingBottomRef.current) {
      pendingBottomRef.current = false;
      scrollInstantly(scroller, scroller.scrollHeight);
    }
    if (pendingJumpRef.current) {
      const id = pendingJumpRef.current;
      pendingJumpRef.current = null;
      // After the browser has finished placing the newly drawn rows; instant, so nothing cancels it.
      requestAnimationFrame(() => highlightMessageRow(id, true));
    }
    // A short window that does not fill the screen cannot be scrolled: draw more right away.
    if (start > 0 && scroller.clientHeight > 0 && scroller.scrollHeight <= scroller.clientHeight + 40) showOlder();
  });

  // Scrolling: near the top -> draw older; scrolled up -> pin; back at the bottom -> latest only.
  // Older messages are drawn only when the PERSON scrolls (wheel, touch, keys, scrollbar): the app's own
  // smooth scroll to the newest message starts at the top and must not load the whole chat on the way.
  useEffect(() => {
    if (!windowed) return;
    const scroller = scrollParent(rootRef.current);
    if (!scroller) return;
    let frame = 0;
    let userScrollAt = 0;
    const markUser = () => {
      userScrollAt = Date.now();
    };
    const check = () => {
      frame = 0;
      const { keys: k, start: st, resetKey: rk, startKey: sk, size: sz } = live.current;
      const nearBottom = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < NEAR_BOTTOM_PX;
      const byUser = Date.now() - userScrollAt < 1500;
      if (byUser && st > 0 && scroller.scrollTop < NEAR_TOP_PX) {
        showOlder();
      } else if (Date.now() >= holdWindowUntilRef.current && shouldReturnToLatest(k.length - st, sz, nearBottom)) {
        pendingBottomRef.current = true;
        setWin({ resetKey: rk, startKey: null });
      } else if (byUser && !nearBottom && sk === null && st > 0) {
        setWin({ resetKey: rk, startKey: k[st] }); // reading back: new messages must not move this
      }
    };
    const onScroll = () => {
      // A flick keeps scrolling after the finger lifts (momentum): that is still the person's scroll.
      if (Date.now() - userScrollAt < 1500) userScrollAt = Date.now();
      if (!frame) frame = requestAnimationFrame(check);
    };
    const intents = ['wheel', 'touchstart', 'touchmove', 'pointerdown', 'keydown'] as const;
    for (const t of intents) scroller.addEventListener(t, markUser, { passive: true });
    scroller.addEventListener('scroll', onScroll, { passive: true });
    return () => {
      for (const t of intents) scroller.removeEventListener(t, markUser);
      scroller.removeEventListener('scroll', onScroll);
      if (frame) cancelAnimationFrame(frame);
    };
  }, [windowed, resetKey, showOlder]);

  // A reply, pin or search result points at a message that is loaded but not drawn: draw it, go there.
  useEffect(() => {
    if (!windowed) return;
    const onReveal = (ev: Event) => {
      const detail = (ev as CustomEvent<RevealMessageDetail>).detail;
      const { items: its, keys: k, start: st, resetKey: rk, getMessageId: idOf } = live.current;
      if (!detail || detail.claimed || !idOf) return;
      const idx = its.findIndex((it) => idOf(it) === detail.id);
      if (idx < 0 || idx >= st) return;
      detail.claimed = true;
      pendingJumpRef.current = detail.id;
      holdWindowUntilRef.current = Date.now() + 3000;
      setWin({ resetKey: rk, startKey: k[revealStart(st, idx)] });
    };
    window.addEventListener(REVEAL_MESSAGE_EVENT, onReveal);
    return () => window.removeEventListener(REVEAL_MESSAGE_EVENT, onReveal);
  }, [windowed]);

  return (
    <div className="ig-timeline" role="log" aria-live="polite" aria-relevant="additions" ref={rootRef}>
      {start > 0 && (
        <div className="ig-older">
          <button type="button" className="ig-older-btn" onClick={showOlder}>
            Show earlier messages
          </button>
        </div>
      )}
      {entries.map((entry) => {
        if (entry.kind === 'label') {
          return (
            <div key={entry.key} className="ig-label" title={entry.title}>
              {entry.text}
            </div>
          );
        }
        const item = entry.item;
        const mine = isMine(item);
        const ctx: RowContext = {
          mine,
          position: entry.position,
          isRunEnd: entry.showAvatar,
          fullTime: formatFullTimestamp(getTime(item)),
        };
        const name = getName?.(item) || '';
        const clickable = !mine && Boolean(onSenderClick);
        const actions = renderActions?.(item, ctx);
        return (
          <div
            key={entry.key}
            className={`ig-row ${mine ? 'ig-me' : 'ig-peer'} ig-pos-${entry.position} ${isPending?.(item) ? 'ig-pending' : ''}`}
            tabIndex={actions ? 0 : undefined}
            data-msg-id={getMessageId?.(item) || undefined}
            data-tl-key={entry.key}
          >
            {!mine && (
              <div className="ig-avatar-slot">
                {entry.showAvatar &&
                  (clickable ? (
                    <button type="button" className="ig-avatar" title={name} aria-label={`Message ${name}`} onClick={() => onSenderClick!(item)}>
                      {getInitials?.(item) || '•'}
                    </button>
                  ) : (
                    <div className="ig-avatar" title={name} aria-hidden="true">
                      {getInitials?.(item) || '•'}
                    </div>
                  ))}
              </div>
            )}
            <div className="ig-stack">
              {!mine && showNames && entry.showName && name && (
                clickable ? (
                  <button type="button" className="ig-name" onClick={() => onSenderClick!(item)} title={`Message ${name} privately`}>
                    {name}
                  </button>
                ) : (
                  <div className="ig-name">{name}</div>
                )
              )}
              {renderBody(item, ctx)}
              {renderFooter?.(item, ctx)}
            </div>
            {actions && <div className="ig-actions">{actions}</div>}
          </div>
        );
      })}
    </div>
  );
}

/** A text bubble. 1 to 3 emoji alone are shown large without a bubble. */
export const TextBubble: React.FC<{ text: string; title?: string; edited?: boolean; myUsername?: string | null }> = ({
  text,
  title,
  edited,
  myUsername,
}) => {
  if (!text) return null;
  if (isEmojiOnly(text)) {
    return (
      <div className="ig-emoji-only" title={title}>
        {text.trim()}
      </div>
    );
  }
  return (
    <div className="ig-bubble" title={title}>
      <MentionText text={text} myUsername={myUsername} />
      {edited && <span className="ig-edited">Edited</span>}
    </div>
  );
};

/** Two-letter initials for an avatar from a display name like "@zfire" or "User-575c5b". */
export function initialsFor(name: string | null | undefined): string {
  const clean = (name || '').replace(/^[@~]/, '').trim();
  if (!clean) return '?';
  if (clean.toLowerCase().startsWith('user-')) return clean.slice(5, 7).toUpperCase() || 'U';
  return clean.slice(0, 2).toUpperCase();
}

/** The quoted message shown on top of a reply. Click jumps to the original (when it is loaded). */
export const QuotedReply: React.FC<{
  name: string;
  preview: string;
  onClick?: () => void;
}> = ({ name, preview, onClick }) => (
  <button
    type="button"
    className="ig-quote"
    onClick={onClick}
    title="Show the original message"
    aria-label={`Reply to ${name}: ${preview}. Show the original message`}
  >
    <span className="ig-quote-name">{name}</span>
    <span className="ig-quote-text">{preview}</span>
  </button>
);