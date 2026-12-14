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
  'legal document. Please review and update any business or legal details before launch.';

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

export const CONTACT_EMAIL = 'Zyphrain@gmail.com';

const OPERATOR = 'Zyphra.in';
const CONTACT =
  `${CONTACT_EMAIL}. Signed-in members can also write to us from the Contact Admin page in the app.`;

const TERMS: LegalDoc = {
  kind: 'terms',
  path: LEGAL_PATHS.terms,
  title: 'Terms of Service',
  summary: 'The rules for using Zyphra, a members-only chat service you sign in to with an Ethereum wallet.',
  sections: [
    {
      heading: 'Who runs Zyphra',
      paragraphs: [
        `Zyphra (zyphra.in) is operated by the ${OPERATOR} team.`,
        `Contact: ${CONTACT}`,
      ],
    },
    {
      heading: 'Who may use it',
      paragraphs: [
        'You must be at least 18 years old (or the age of legal majority where you live) and legally permitted to use Ethereum wallets and encrypted messaging services under applicable law. Access is restricted to wallets with an active membership (or admin-granted access) whose accounts are not suspended.',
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
        'Payments are made peer-to-peer in ETH on the Ethereum blockchain; your Membership page records each transaction hash, ETH amount, plan period, date, and verification status as your payment record (we do not issue separate tax invoices automatically, and any local taxes are your responsibility).',
      ],
    },
    {
      heading: 'When a membership ends',
      paragraphs: [
        'When your paid period ends, member features (chats, groups and the members’ room) are locked until you pay again.',
        'Your account, username, linked wallets, group memberships, and stored encrypted history remain intact when your paid period ends—we do not delete your account on expiry. Renewing later unlocks access again and starts a new 30-day or 365-day period from the renewal payment.',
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
        'post illegal content, automated spam, phishing links, or unsafe scripts/links in the members’ room, or abuse rate limits and reporting tools.',
      ],
    },
    {
      heading: 'Moderation, suspension and ending access',
      bullets: [
        'Moderators can remove posts in the members’ room and suspend accounts that break these terms. A suspension signs the account out of every device.',
        'We cannot read private chats or groups, so we rely on reports from people in them. If you report a message, the reason and details you write are seen by moderators.',
        'A suspension ends all active sessions and disconnects your devices while keeping your account record; remaining paid time is not refunded during a suspension (see also the Refund Policy). If you believe an action was made in error, you can appeal by emailing Zyphrain@gmail.com with your wallet address.',
      ],
    },
    {
      heading: 'Availability and liability',
      paragraphs: [
        'The service runs on hosted servers and may be unavailable at times, for example during maintenance.',
        'The service is provided "as is" and "as available" without warranties of any kind. Because private chats and groups are end-to-end encrypted on your devices and blockchain payments are irreversible, we cannot recover lost local encryption keys, reverse Ethereum transactions, or be liable for network congestion, wallet errors, or third-party infrastructure outages.',
      ],
    },
    {
      heading: 'Changes to these terms',
      paragraphs: [
        'We may update these terms from time to time and post the updated version on this page (and, for material changes, notify active members via the in-app announcement banner). Continuing to use Zyphra.in after updates are posted means you accept the updated terms.',
      ],
    },
    {
      heading: 'Governing law',
      paragraphs: [
        'These terms are governed by applicable laws at the operator’s place of business, and any disputes that cannot be resolved directly with us via Contact Admin or Zyphrain@gmail.com will be handled in the competent courts of that jurisdiction.',
      ],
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
        `${OPERATOR} (zyphra.in) is responsible for the information described here.`,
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
        'Members’ room: your posts, replies, reactions, pins and files, readable by members and moderators. By default, members’ room posts and their attachments are retained for 90 days (configurable by administrators between 1 and 3,650 days, with the active retention window shown in the room banner) and then purged.',
        'Messages to the admins, and reports: what you write, and which message or member a report is about.',
        'Payments: the transaction hash, the wallet that paid, amount, network, plan, status and time. Ethereum transactions are public and permanent on the blockchain, independently of Zyphra.',
        'Preferences and safety: online-presence and read-receipt choices, blocked accounts, and a log of admin and moderator actions.',
        'The app’s own database does not record your IP address or browser details (our server also strips client IP addresses from application logs). Our hosting providers (Vercel, Render, and Neon) may process standard network metadata as part of hosting and DDoS protection under their own privacy policies.',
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
        'to perform the membership service you requested, comply with legal obligations, and protect the security and integrity of the platform.',
      ],
    },
    {
      heading: 'Who else receives information',
      bullets: [
        'Hosting providers that run the service for us: Vercel (website frontend), Render (backend API and WebSocket server, Singapore region), and Neon (PostgreSQL database, AWS Asia Pacific Singapore region).',
        'Read-only Ethereum JSON-RPC providers receive the transaction hashes we verify on-chain (such as Alchemy and PublicNode).',
        'Your wallet provider (for example MetaMask) handles signing and payments under its own terms.',
        'We never sell your information, and we do not use third-party advertising trackers or share data with advertisers.',
      ],
    },
    {
      heading: 'How long information is kept',
      paragraphs: [
        'Account profiles, linked wallets, encrypted message and group records, and verified payment records are kept while your account exists (or as needed for anti-replay payment integrity and audit trails). Members’ room posts are retained for the active retention period (90 days by default), disappearing private/group messages expire after 24 hours, 7 days, or 90 days when enabled, sign-in sessions expire after 24 hours (and expired/revoked session rows are purged 7 days later), and old usernames remain reserved for 30 days by default.',
      ],
    },
    {
      heading: 'Your choices and rights',
      bullets: [
        'You can sign out any device, turn off online presence and read receipts, block members, and delete your own messages.',
        'Depending on your local law, you may request access to, correction of, or deletion of non-encrypted account information held by the server by contacting us through Contact Admin or emailing Zyphrain@gmail.com. Note that on-chain Ethereum transactions are public and immutable, and server-side audit/payment-replay records may be retained where required for security and integrity.',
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
      paragraphs: [
        'Zyphra.in is intended only for individuals aged 18 and over (or the legal age of majority in their jurisdiction). We do not knowingly collect information from minors; if we learn an account belongs to an underage user, we will suspend access and remove non-essential account data upon request at Zyphrain@gmail.com.',
      ],
    },
    {
      heading: 'Changes to this policy',
      paragraphs: [
        'We update this page whenever our privacy practices change and notify active members of significant updates through the in-app announcement banner.',
      ],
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
        'Because membership payments are direct on-chain ETH transfers, all confirmed blockchain payments are generally final and non-refundable once membership time is activated (including unused time or accounts suspended for breaking the Terms of Service). If you accidentally sent a duplicate payment or experienced a technical verification error, contact us within 7 days via Contact Admin or Zyphrain@gmail.com with your transaction hash so an administrator can review the record; any approved manual reimbursement would exclude Ethereum gas fees paid to the network.',
        'Any refund would be a new ETH transaction sent by us back to the original sending wallet address recorded on-chain (typically processed within 7–14 business days after review).',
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
        'Recorded payments that did not activate a membership (for example pending confirmation or underpayments) remain visible in your Membership payment history and in the admin Payments log so you can check the reason, paste a replacement transaction hash if you used Speed up in MetaMask, or ask an administrator to review it.',
      ],
    },
    {
      heading: 'Older group payments',
      paragraphs: [
        'Groups are free. ETH that an older version of the app sent for a group is kept in your payment history for record-keeping and unlocks nothing; if you have a legacy group payment you believe was sent in error, contact us at Zyphrain@gmail.com with the transaction hash for review.',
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
