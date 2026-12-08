import { useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { CopyButton } from './CopyButton';

// A blocked request's URI is often an attack payload kilobytes long, so a
// long one shows its start and unfolds on request (#360).
const FOLD_AT = 200;

export function RequestURIBlock({ uri, action }: { uri?: string; action?: ReactNode }) {
  const { t } = useTranslation('logs');
  const [open, setOpen] = useState(false);
  const long = !!uri && uri.length > FOLD_AT;

  return (
    <div className="min-w-0">
      <div className="flex items-center justify-between gap-2">
        <span className="text-caption text-fg-subtle">{t('detail.requestURI')}</span>
        {action}
      </div>
      <div className="mt-1 flex items-start gap-1 rounded-control bg-well px-3 py-2">
        <p className="min-w-0 flex-1 wrap-anywhere font-mono text-sm text-fg">
          {!uri ? '-' : long && !open ? `${uri.slice(0, FOLD_AT)}…` : uri}
          {long && (
            <button
              type="button"
              onClick={() => setOpen(!open)}
              aria-expanded={open}
              className="ms-2 font-sans text-caption font-medium text-accent hover:underline"
            >
              {open ? t('detail.showLess') : t('detail.showAll')}
            </button>
          )}
        </p>
        {uri && <CopyButton value={uri} />}
      </div>
    </div>
  );
}
