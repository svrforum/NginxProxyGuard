import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Chip, IconX, Input } from '../../ui';

const STATUS_CLASSES = ['1xx', '2xx', '3xx', '4xx', '5xx'] as const;
// Mirrors maxStatusCodeTokens in api/internal/model/log_status_filter.go.
const MAX_CODES = 100;

interface StatusCodeFilterProps {
  /** Explicit codes the operator typed or picked. */
  codes: number[];
  /** Class tokens ('4xx'); the server expands these. */
  classes: string[];
  onChange: (codes: number[], classes: string[]) => void;
  /** Common codes offered as one-click chips. */
  quickCodes: number[];
  /** Exclusion variant: the picked codes are shown in the danger tone. */
  variant?: 'include' | 'exclude';
  /** id of the typed-code input. */
  inputId?: string;
}

/**
 * Status-code filter that accepts a whole class ("4xx"), a one-click common
 * code, or any code typed by hand — 499, 444 and 52x are real and were not
 * reachable from the old fixed chip list.
 *
 * Classes travel as tokens and are expanded on the server: expanding "4xx"
 * in the browser would put 100 repeated query parameters on the URL for one
 * chip, and all four classes would run past nginx's default header buffer.
 */
export function StatusCodeFilter({ codes, classes, onChange, quickCodes, variant = 'include', inputId }: StatusCodeFilterProps) {
  const { t } = useTranslation('logs');
  const [draft, setDraft] = useState('');
  const [error, setError] = useState<string | null>(null);

  const pickedTag = variant === 'exclude' ? 'bg-danger-subtle text-danger' : 'bg-control text-fg';

  const toggleClass = (cls: string) => {
    onChange(codes, classes.includes(cls) ? classes.filter(c => c !== cls) : [...classes, cls]);
  };

  const toggleCode = (code: number) => {
    onChange(codes.includes(code) ? codes.filter(c => c !== code) : [...codes, code], classes);
  };

  // Accepts "404", "404,499", "4xx" and any mix, so a pasted list works.
  const commitDraft = () => {
    const tokens = draft.split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
    if (tokens.length === 0) {
      setDraft('');
      setError(null);
      return;
    }
    const nextCodes = [...codes];
    const nextClasses = [...classes];
    for (const token of tokens) {
      // The server accepts at most 100 explicit code tokens; stopping here
      // means a long paste is reported in place instead of coming back as a
      // 400 the log table has no way to display.
      if (nextCodes.length >= MAX_CODES) {
        setError(t('filters.statusCodeTooMany', { max: MAX_CODES }));
        return;
      }
      if (/^[1-5]xx$/i.test(token)) {
        const cls = token.toLowerCase();
        if (!nextClasses.includes(cls)) nextClasses.push(cls);
        continue;
      }
      const code = Number(token);
      if (!Number.isInteger(code) || code < 100 || code > 599) {
        setError(t('filters.statusCodeInvalid', { value: token }));
        return;
      }
      if (!nextCodes.includes(code)) nextCodes.push(code);
    }
    onChange(nextCodes, nextClasses);
    setDraft('');
    setError(null);
  };

  const tag = (key: string, label: string | number, onRemove: () => void) => (
    <span
      key={key}
      className={`inline-flex h-6 items-center gap-0.5 rounded-badge ps-2 pe-0.5 text-caption font-medium tabular-nums ${pickedTag}`}
    >
      {label}
      <button
        type="button"
        onClick={onRemove}
        className="grid size-5 place-items-center rounded-badge hover:bg-control-hover"
        aria-label={`${t('filters.remove')}: ${label}`}
      >
        <IconX size={12} />
      </button>
    </span>
  );

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="me-1 text-caption text-fg-subtle">{t('filters.statusClass')}</span>
        {STATUS_CLASSES.map(cls => (
          <Chip key={cls} selected={classes.includes(cls)} onClick={() => toggleClass(cls)} className="tabular-nums">
            {cls}
          </Chip>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <span className="me-1 text-caption text-fg-subtle">{t('filters.statusCommon')}</span>
        {quickCodes.map(code => (
          <Chip key={code} selected={codes.includes(code)} onClick={() => toggleCode(code)} className="tabular-nums">
            {code}
          </Chip>
        ))}
      </div>

      <Input
        id={inputId}
        size="sm"
        value={draft}
        onChange={(e) => { setDraft(e.target.value); setError(null); }}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            e.preventDefault();
            commitDraft();
          }
        }}
        onBlur={commitDraft}
        placeholder={t('filters.statusCodePlaceholder')}
        aria-label={inputId ? undefined : t('filters.statusCodePlaceholder')}
        invalid={!!error}
      />

      {error && (
        <p role="alert" className="text-caption text-danger">{error}</p>
      )}

      {(codes.length > 0 || classes.length > 0) && (
        <div className="flex flex-wrap gap-1">
          {classes.map(cls => tag(`c-${cls}`, cls, () => toggleClass(cls)))}
          {codes.map(code => tag(`n-${code}`, code, () => toggleCode(code)))}
        </div>
      )}
    </div>
  );
}
