import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  LEGAL_DOCS,
  LEGAL_DRAFT_NOTICE,
  LEGAL_PATHS,
  PLACEHOLDER_PATTERN,
  legalKindForPath,
  splitPlaceholders,
  type LegalKind,
} from '../src/legal/legalContent.ts';

const KINDS: LegalKind[] = ['terms', 'privacy', 'refunds'];

function allText(kind: LegalKind): string {
  const d = LEGAL_DOCS[kind];
  return [d.title, d.summary, ...d.sections.flatMap((s) => [s.heading, ...(s.paragraphs ?? []), ...(s.bullets ?? [])])].join('\n');
}

test('the three policy pages exist at /terms, /privacy and /refunds', () => {
  assert.deepEqual(LEGAL_PATHS, { terms: '/terms', privacy: '/privacy', refunds: '/refunds' });
  for (const k of KINDS) {
    assert.equal(legalKindForPath(LEGAL_PATHS[k]), k);
    assert.equal(legalKindForPath(LEGAL_PATHS[k].toUpperCase() + '/'), k);
    assert.equal(LEGAL_DOCS[k].path, LEGAL_PATHS[k]);
  }
  for (const other of ['/', '/settings', '/payments', '/admin456', '/terms/x', '/privacy-policy']) {
    assert.equal(legalKindForPath(other), null, other);
  }
});

test('every page is marked as a draft and has no remaining OWNER TO CONFIRM placeholders', () => {
  assert.match(LEGAL_DRAFT_NOTICE, /draft/i);
  assert.match(LEGAL_DRAFT_NOTICE, /not yet a binding legal document/);
  for (const k of KINDS) {
    const placeholders = allText(k).match(PLACEHOLDER_PATTERN) ?? [];
    assert.equal(placeholders.length, 0, `${k}: unexpected placeholders`);
    assert.match(allText(k), /zyphra@atomicmail\.io/);
  }
});

test('system-accurate policies: operator, infrastructure, retention, and refund rules are populated without invented corporate entities', () => {
  const terms = allText('terms');
  const privacy = allText('privacy');
  const refunds = allText('refunds');
  assert.match(terms, /Zyphra\.in/);
  assert.match(terms, /remain intact when your paid period ends/);
  assert.match(privacy, /90 days/);
  assert.match(privacy, /Vercel.*Render.*Neon/s);
  assert.match(refunds, /original sending wallet address/);
  const everything = KINDS.map(allText).join('\n');
  assert.doesNotMatch(everything, /\b(Ltd|LLC|Inc\.|GmbH|Pvt)\b/);
  assert.doesNotMatch(everything, /full refund|money-back|guarantee/i);
});

test('encryption is described accurately: chats and groups yes, members’ room no, never "all data"', () => {
  const everything = KINDS.map(allText).join('\n');
  assert.doesNotMatch(everything, /all (your )?(data|messages|information) (is|are) (end-to-end )?encrypted/i);
  const privacy = allText('privacy');
  assert.match(privacy, /private chats and group chats.*encrypted on your devices/is);
  assert.match(privacy, /Not end-to-end encrypted:.*members’ room/s);
  assert.match(privacy, /server sees the information it needs to deliver them/);
  assert.match(allText('terms'), /members’ room is not end-to-end encrypted/);
});

test('membership terms match the product: ETH only, 30 / 365 days, yearly = 12 x monthly, no auto-renewal', () => {
  const terms = allText('terms');
  assert.match(terms, /12 times the monthly price/);
  assert.match(terms, /30 days/);
  assert.match(terms, /365 days/);
  assert.match(terms, /Nothing renews automatically/);
  assert.doesNotMatch(KINDS.map(allText).join('\n'), /USD|\$\d|dollar/i);
  assert.doesNotMatch(KINDS.map(allText).join('\n'), /\blevel\b|minimum balance|paid group/i);
});

test('placeholders are split out for highlighting', () => {
  const parts = splitPlaceholders('Run by [OWNER TO CONFIRM: name], in [OWNER TO CONFIRM: place].');
  assert.deepEqual(parts.map((p) => p.placeholder), [false, true, false, true, false]);
  assert.equal(parts.map((p) => p.text).join(''), 'Run by [OWNER TO CONFIRM: name], in [OWNER TO CONFIRM: place].');
});
