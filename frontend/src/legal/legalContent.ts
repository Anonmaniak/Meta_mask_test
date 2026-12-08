/**
 * Terms of Service, Privacy Policy and Refund Policy: DRAFTS for the owner and a lawyer to review.
 *
 * Every statement about how Zyphra works describes the code as it is. Business and legal facts that
 * the code cannot know (operator name, address, jurisdiction, refund decisions, retention periods,
 * legal rights wording) are left as visible "[OWNER TO CONFIRM: ...]" placeholders. Nothing here is
 * legal advice or an approved legal document.
 *
 * Plain data (no JSX) so the content can be tested in Node (tests/legalContent.node.test.ts).
 */

export type LegalKind = 'terms' | 'privacy' | 'refunds';

export interface LegalSection {
  heading: string;
  paragraphs?: string[];
  bullets?: string[];
}

export interface LegalDoc {
  kind: LegalKind;
  path: string;
  title: string;
  /** One sentence shown under the title. */
  summary: string;
  sections: LegalSection[];
}

/** Shown at the top of every page until the owner replaces the drafts with approved text. */
export const LEGAL_DRAFT_NOTICE =
  'Draft for review. This page has not been approved by the owner or a lawyer and is not yet a binding ' +
  'legal document. Text in brackets marked "OWNER TO CONFIRM" must be completed before launch.';

/** Every missing business or legal fact is written as "[OWNER TO CONFIRM: what is needed]". */
export const PLACEHOLDER_PATTERN = /\[OWNER TO CONFIRM:[^\]]+\]/g;

export const LEGAL_PATHS: Record<LegalKind, string> = {
  terms: '/terms',
  privacy: '/privacy',
  refunds: '/refunds',
};

export const LEGAL_LINK_LABELS: Record<LegalKind, string> = {
  terms: 'Terms of Service',
  privacy: 'Privacy Policy',
  refunds: 'Refund Policy',
};

/** '/terms', '/privacy', '/refunds' (any case, trailing slash allowed) -> the page; anything else -> null. */
export function legalKindForPath(pathname: string): LegalKind | null {
  const p = (pathname || '').replace(/\/+$/, '').toLowerCase();
  for (const kind of Object.keys(LEGAL_PATHS) as LegalKind[]) {
    if (LEGAL_PATHS[kind] === p) return kind;
  }
  return null;
}

const OPERATOR = '[OWNER TO CONFIRM: legal name of the person or company that operates Zyphra]';
const CONTACT =
  '[OWNER TO CONFIRM: contact email address]. Signed-in members can also write to us from the Contact Admin page in the app.';

const TERMS: LegalDoc = {
  kind: 'terms',
  path: LEGAL_PATHS.terms,
  title: 'Terms of Service',
  summary: 'The rules for using Zyphra, a members-only chat service you sign in to with an Ethereum wallet.',
  sections: [
    {
      heading: 'Who runs Zyphra',
      paragraphs: [
        `Zyphra (zyphra.in) is operated by ${OPERATOR}, ${'[OWNER TO CONFIRM: registered address]'}.`,
        `Contact: ${CONTACT}`,
      ],
    },
    {
      heading: 'Who may use it',
      paragraphs: [
        '[OWNER TO CONFIRM: minimum age, and any countries or people the service is not offered to].',
      ],
    },
    {
      heading: 'Signing in with your wallet',
      bullets: [
        'You sign in by signing a message with your Ethereum wallet (for example MetaMask), using the "Sign-In with Ethereum" standard. Signing that message does not send any money.',
        'There is no password, email address or phone number. Whoever controls the wallet controls the account, so keep your wallet and its recovery phrase safe. We will never ask for your private key or recovery phrase.',
        'A sign-in lasts up to 24 hours. You can see your devices and sign any of them out in Settings; a signed-out browser needs a new wallet signature to come back.',
      ],
    },
    {
      heading: 'Membership and payment',
      bullets: [
        'Membership is paid in ETH. We set one monthly price; a yearly membership costs exactly 12 times the monthly price. The price in ETH is shown before you pay.',
        'Monthly membership lasts 30 days and yearly membership lasts 365 days, counted from when your payment is confirmed.',
        'You pay from your own wallet to the address shown in the payment window, on the Ethereum network shown there. Membership starts once our server has checked the transaction on the blockchain: the right network, the right recipient, at least the full price, a successful transaction, and enough confirmations. A message from the app or the wallet alone never activates a membership.',
        'Network (gas) fees are paid to the Ethereum network by you. They do not go to us.',
        'Nothing renews automatically and we cannot take money from your wallet. To continue, you pay again; a new payment adds its time after the end of your current period.',
        'A change of price does not shorten a period you have already paid for.',
        'Admin and moderator rights are separate from membership: paying never grants them.',
        '[OWNER TO CONFIRM: taxes, invoices or receipts, if any].',
      ],
    },
    {
      heading: 'When a membership ends',
      paragraphs: [
        'When your paid period ends, member features (chats, groups and the members’ room) are locked until you pay again.',
        '[OWNER TO CONFIRM: what happens to an expired member’s account and stored data, and after how long].',
      ],
    },
    {
      heading: 'Encrypted chats and the members’ room',
      bullets: [
        'Private chats and groups are end-to-end encrypted: messages and files are encrypted on your devices, and we cannot read their content.',
        'The members’ room is not end-to-end encrypted. What you post there (messages, replies, reactions, files) can be read by every paying member and by our moderators.',
        'Your encryption keys exist only on your devices. If you lose all of them (for example by clearing this site’s data on every device), earlier encrypted messages cannot be recovered, by you or by us.',
        'More detail is in the Privacy Policy.',
      ],
    },
    {
      heading: 'Acceptable use',
      paragraphs: ['You must not use Zyphra to:'],
      bullets: [
        'break the law or help someone else do so;',
        'harass, threaten or impersonate anyone, or send spam;',
        'share malware, or try to break into accounts, devices or the service;',
        '[OWNER TO CONFIRM: any further rules].',
      ],
    },
    {
      heading: 'Moderation, suspension and ending access',
      bullets: [
        'Moderators can remove posts in the members’ room and suspend accounts that break these terms. A suspension signs the account out of every device.',
        'We cannot read private chats or groups, so we rely on reports from people in them. If you report a message, the reason and details you write are seen by moderators.',
        '[OWNER TO CONFIRM: notice and appeal process, and what happens to paid time when an account is suspended or closed; see also the Refund Policy].',
      ],
    },
    {
      heading: 'Availability and liability',
      paragraphs: [
        'The service runs on hosted servers and may be unavailable at times, for example during maintenance.',
        '[OWNER TO CONFIRM: warranty disclaimer and limitation of liability, in wording approved by a lawyer].',
      ],
    },
    {
      heading: 'Changes to these terms',
      paragraphs: ['[OWNER TO CONFIRM: how members are told about changes, and from when changes apply].'],
    },
    {
      heading: 'Governing law',
      paragraphs: ['[OWNER TO CONFIRM: governing law and the courts or place for disputes].'],
    },
  ],
};

const PRIVACY: LegalDoc = {
  kind: 'privacy',
  path: LEGAL_PATHS.privacy,
  title: 'Privacy Policy',
  summary: 'What information Zyphra handles, what is end-to-end encrypted and what is not, and why.',
  sections: [
    {
      heading: 'Who is responsible',
      paragraphs: [
        `${OPERATOR}, ${'[OWNER TO CONFIRM: registered address]'}, is responsible for the information described here.`,
        `Contact: ${CONTACT}`,
      ],
    },
    {
      heading: 'What is end-to-end encrypted, and what is not',
      bullets: [
        'End-to-end encrypted: the content of private chats and group chats, and files shared in them. They are encrypted on your devices (Olm for private chats, MLS for groups). The server stores and forwards only the encrypted text and cannot read it.',
        'Not end-to-end encrypted: everything else in this policy, including the members’ room, messages to the admins (Contact Admin), reports, your profile, group names and descriptions, and payment records. The server can read these.',
        'Even for encrypted chats, the server sees the information it needs to deliver them: who sends to whom or to which group, when, message sizes, and message identifiers.',
      ],
    },
    {
      heading: 'Information we process',
      bullets: [
        'Account: the wallet addresses linked to your account, an internal account ID, your username and optional display name and bio, account status, membership status, and any admin or moderator role.',
        'Sign-in: the sign-in messages you sign, and for each sign-in a session record (a hashed session token, your wallet address, the start and end time, and the device it belongs to). A session cookie keeps you signed in.',
        'Devices: for each browser you use, a device name, its public encryption keys and one-time keys, and whether it is active or signed out. Private keys never leave the device.',
        'Encrypted chats: the encrypted messages and files, group membership and roles, invitations, delivery and read information, and settings such as mute and disappearing-message timers.',
        'Members’ room: your posts, replies, reactions, pins and files, readable by members and moderators. [OWNER TO CONFIRM: how long members’ room posts are kept; the admin console has a retention setting].',
        'Messages to the admins, and reports: what you write, and which message or member a report is about.',
        'Payments: the transaction hash, the wallet that paid, amount, network, plan, status and time. Ethereum transactions are public and permanent on the blockchain, independently of Zyphra.',
        'Preferences and safety: online-presence and read-receipt choices, blocked accounts, and a log of admin and moderator actions.',
        'The app’s own database does not record your IP address or browser details. Our hosting providers may log technical data such as IP addresses: [OWNER TO CONFIRM: providers’ logs and how long they keep them].',
      ],
    },
    {
      heading: 'Stored in your browser',
      paragraphs: [
        'Your encryption keys and the encryption state of your chats are kept in this browser’s storage (IndexedDB), encrypted with a key that cannot be exported from the browser. Clearing this site’s data removes them; see the Terms about lost keys. Small display preferences are kept in local storage.',
      ],
    },
    {
      heading: 'Why we use it',
      bullets: [
        'to run the service: sign-in, delivering messages, groups and the members’ room;',
        'to check payments on the blockchain and manage memberships;',
        'to keep the service secure and moderate it: rate limits, suspensions, reports;',
        'to answer messages sent to the admins.',
        '[OWNER TO CONFIRM: legal basis for each purpose, where the law requires one].',
      ],
    },
    {
      heading: 'Who else receives information',
      bullets: [
        'Hosting providers that run the service for us: [OWNER TO CONFIRM: for example Render (server), Neon (database) and Vercel (website), and their regions].',
        'Ethereum RPC providers receive the transaction hashes we check: [OWNER TO CONFIRM: provider names].',
        'Your wallet provider (for example MetaMask) handles signing and payments under its own terms.',
        '[OWNER TO CONFIRM: any other recipients, and whether information is ever sold or shared for advertising].',
      ],
    },
    {
      heading: 'How long information is kept',
      paragraphs: ['[OWNER TO CONFIRM: retention periods for accounts, messages, payment records and logs].'],
    },
    {
      heading: 'Your choices and rights',
      bullets: [
        'You can sign out any device, turn off online presence and read receipts, block members, and delete your own messages.',
        '[OWNER TO CONFIRM: the rights members have under the applicable law (for example access, correction, deletion) and how to use them].',
      ],
    },
    {
      heading: 'Security',
      paragraphs: [
        'Connections use HTTPS. Private chats and groups are end-to-end encrypted. The server holds no wallet private keys and cannot move your funds.',
      ],
    },
    {
      heading: 'Children',
      paragraphs: ['[OWNER TO CONFIRM: minimum age and how accounts of younger users are handled].'],
    },
    {
      heading: 'Changes to this policy',
      paragraphs: ['[OWNER TO CONFIRM: how members are told about changes].'],
    },
  ],
};

const REFUNDS: LegalDoc = {
  kind: 'refunds',
  path: LEGAL_PATHS.refunds,
  title: 'Refund Policy',
  summary: 'How ETH membership payments work, and what to do when something goes wrong.',
  sections: [
    {
      heading: 'How payments work',
      bullets: [
        'You pay in ETH from your own wallet directly to Zyphra’s address. Blockchain transactions are final: we cannot cancel or reverse one.',
        'Network (gas) fees go to the Ethereum network, not to us.',
        'Nothing renews automatically, so there is never a charge you did not send yourself.',
      ],
    },
    {
      heading: 'Refunds',
      paragraphs: [
        '[OWNER TO CONFIRM: whether refunds are offered and in which cases (for example unused time, duplicate or mistaken payments, suspended accounts), any time limit, how much is refunded, and whether network fees are deducted].',
        'Any refund would be a new ETH transaction sent by us. [OWNER TO CONFIRM: which wallet a refund is sent to, and how long it takes].',
      ],
    },
    {
      heading: 'When a payment does not activate membership',
      bullets: [
        'Less than the full price: the payment is recorded but does not activate a membership.',
        'Wrong network (for example a test network): not accepted.',
        'From a wallet that is not linked to your account: not accepted for your account.',
        'To an address other than the one shown in the payment window: we never receive it, and we cannot recover or refund it.',
        'If your membership did not start after a payment, open the Membership page: it shows the status of your latest payment. You can also send us the transaction hash from the Contact Admin page so an admin can check it.',
        '[OWNER TO CONFIRM: what is done with recorded payments that did not activate a membership].',
      ],
    },
    {
      heading: 'Older group payments',
      paragraphs: [
        'Groups are free. ETH that an older version of the app sent for a group is kept in your payment history but unlocks nothing. [OWNER TO CONFIRM: whether such payments are refunded].',
      ],
    },
    {
      heading: 'Contact',
      paragraphs: [`${CONTACT} Please include the transaction hash.`],
    },
  ],
};

export const LEGAL_DOCS: Record<LegalKind, LegalDoc> = { terms: TERMS, privacy: PRIVACY, refunds: REFUNDS };

/** Splits text into plain parts and placeholder parts, so the page can highlight what is missing. */
export function splitPlaceholders(text: string): Array<{ text: string; placeholder: boolean }> {
  const out: Array<{ text: string; placeholder: boolean }> = [];
  let last = 0;
  for (const m of text.matchAll(PLACEHOLDER_PATTERN)) {
    const at = m.index ?? 0;
    if (at > last) out.push({ text: text.slice(last, at), placeholder: false });
    out.push({ text: m[0], placeholder: true });
    last = at + m[0].length;
  }
  if (last < text.length) out.push({ text: text.slice(last), placeholder: false });
  return out;
}
