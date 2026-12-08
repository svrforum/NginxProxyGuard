import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  ACCESS_COLUMN_ORDER,
  REQUIRED_ACCESS_COLUMNS,
  type AccessColumnKey,
} from './hooks/useColumnVisibility';
import { Badge, Button, Checkbox } from '../ui';

interface ColumnChooserProps {
  visible: Set<AccessColumnKey>;
  onToggle: (key: AccessColumnKey) => void;
  onReset: () => void;
}

function ColumnsIcon() {
  return (
    <svg fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" viewBox="0 0 24 24">
      <path d="M4 6h16M4 12h10M4 18h6" />
    </svg>
  );
}

export function ColumnChooser({ visible, onToggle, onReset }: ColumnChooserProps) {
  const { t } = useTranslation('logs');
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);

  // Click outside or Esc closes; Esc hands focus back to the button.
  useEffect(() => {
    if (!open) return;
    function handleClickOutside(e: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    function handleKey(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        setOpen(false);
        buttonRef.current?.focus();
      }
    }
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKey);
    };
  }, [open]);

  const hiddenCount = ACCESS_COLUMN_ORDER.length - visible.size;

  return (
    <div ref={containerRef} className="relative">
      <Button
        ref={buttonRef}
        leadingIcon={<ColumnsIcon />}
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        aria-haspopup="dialog"
      >
        {t('table.columnChooser.button')}
        {hiddenCount > 0 && (
          <Badge tone="accent" className="tabular-nums">
            {visible.size}/{ACCESS_COLUMN_ORDER.length}
          </Badge>
        )}
      </Button>

      {open && (
        <div
          className="surface absolute end-0 z-30 mt-2 w-64 rounded-card bg-raised shadow-raised"
          role="dialog"
          aria-label={t('table.columnChooser.title')}
        >
          <div className="flex items-center justify-between gap-2 border-b border-subtle px-4 py-2.5">
            <span className="text-caption font-semibold text-fg-muted">{t('table.columnChooser.title')}</span>
            <button
              type="button"
              onClick={onReset}
              className="rounded-control-sm text-caption font-medium text-accent hover:underline"
            >
              {t('table.columnChooser.reset')}
            </button>
          </div>
          <ul className="max-h-80 overflow-y-auto py-1">
            {ACCESS_COLUMN_ORDER.map((key) => {
              const required = REQUIRED_ACCESS_COLUMNS.has(key);
              return (
                <li key={key} className="flex items-center gap-2 px-4 py-1.5">
                  <Checkbox
                    checked={visible.has(key)}
                    disabled={required}
                    onChange={() => onToggle(key)}
                    label={t(`table.columns.${key === 'uri' ? 'path' : key}`)}
                    className="flex-1"
                  />
                  {required && (
                    <span className="text-caption text-fg-subtle">{t('table.columnChooser.required')}</span>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </div>
  );
}
