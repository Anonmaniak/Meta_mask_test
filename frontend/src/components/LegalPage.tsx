import { useEffect } from 'react';
import { FileText } from 'lucide-react';
import {
  LEGAL_DOCS,
  LEGAL_DRAFT_NOTICE,
  LEGAL_LINK_LABELS,
  LEGAL_PATHS,
  splitPlaceholders,
  type LegalKind,
} from '../legal/legalContent';
import './LegalPage.css';

/** Text with every "[OWNER TO CONFIRM: ...]" highlighted, so missing facts are impossible to miss. */
function WithPlaceholders({ text }: { text: string }) {
  return (
    <>
      {splitPlaceholders(text).map((part, i) =>
        part.placeholder ? (
          <mark key={i} className="legal-placeholder">
            {part.text}
          </mark>
        ) : (
          <span key={i}>{part.text}</span>
        ),
      )}
    </>
  );
}

/** Links to the three policy pages. They open in a new tab so a payment or sign-in in progress is kept. */
export function LegalLinks({ className = '', label = 'Legal' }: { className?: string; label?: string }) {
  return (
    <nav className={`legal-links ${className}`.trim()} aria-label={label}>
      {(Object.keys(LEGAL_PATHS) as LegalKind[]).map((kind) => (
        <a key={kind} href={LEGAL_PATHS[kind]} target="_blank" rel="noopener noreferrer">
          {LEGAL_LINK_LABELS[kind]}
        </a>
      ))}
    </nav>
  );
}

/** A standalone policy page (/terms, /privacy, /refunds): readable without signing in. */
export default function LegalPage({ kind }: { kind: LegalKind }) {
  const doc = LEGAL_DOCS[kind];
  useEffect(() => {
    const before = document.title;
    document.title = `${doc.title} (draft) | Zyphra.in`;
    return () => {
      document.title = before;
    };
  }, [doc.title]);
  return (
    <div className="legal-page">
      <header className="legal-page__top">
        <a className="legal-page__brand" href="/" aria-label="Zyphra.in home">
          <span className="legal-page__seal" aria-hidden="true">Z</span> Zyphra.in
        </a>
        <LegalLinks className="legal-page__nav" label="Policies" />
      </header>

      <main className="legal-page__main" aria-labelledby="legal-title">
        <p className="legal-page__draft" role="note">
          <FileText size={16} aria-hidden="true" />
          <span>{LEGAL_DRAFT_NOTICE}</span>
        </p>
        <h1 id="legal-title" className="legal-page__title">
          {doc.title}
        </h1>
        <p className="legal-page__summary">{doc.summary}</p>

        {doc.sections.map((section) => (
          <section key={section.heading} className="legal-page__section">
            <h2>{section.heading}</h2>
            {section.paragraphs?.map((p, i) => (
              <p key={i}>
                <WithPlaceholders text={p} />
              </p>
            ))}
            {section.bullets && (
              <ul>
                {section.bullets.map((b, i) => (
                  <li key={i}>
                    <WithPlaceholders text={b} />
                  </li>
                ))}
              </ul>
            )}
          </section>
        ))}

        <p className="legal-page__back">
          <a href="/">Back to Zyphra.in</a>
        </p>
      </main>
    </div>
  );
}
