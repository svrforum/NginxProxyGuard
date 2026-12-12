import { useEffect, useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button, IconCheckCircle, IconCopy, Notice } from '../ui';

interface CreatedTokenPanelProps {
  token: string;
  onClose: () => void;
}

/**
 * Shown once, in place of the create form, right after a token is created:
 * the plaintext value with a copy button and the warning that it will not be
 * shown again. Not a dialog on top of the account dialog, so Esc cannot lose it.
 */
export function CreatedTokenPanel({ token, onClose }: CreatedTokenPanelProps) {
  const { t } = useTranslation(['settings', 'common']);
  const titleId = useId();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [copy, setCopy] = useState<'idle' | 'copied' | 'failed'>('idle');

  useEffect(() => {
    headingRef.current?.focus();
  }, []);

  // The clipboard API exists only in a secure context; over plain http the
  // value stays selectable.
  const copyToClipboard = async () => {
    try {
      await navigator.clipboard.writeText(token);
      setCopy('copied');
    } catch {
      setCopy('failed');
    }
  };

  return (
    <section
      aria-labelledby={titleId}
      data-testid="api-token-created"
      className="flex flex-col gap-4 rounded-card border border-subtle p-5"
    >
      <h3
        id={titleId}
        ref={headingRef}
        tabIndex={-1}
        className="flex items-center gap-2 text-title-2 font-semibold text-fg outline-none"
      >
        <IconCheckCircle size={22} className="text-success" />
        {t('apiTokens.modal.created')}
      </h3>
      <Notice tone="warning">{t('apiTokens.modal.tokenWarning')}</Notice>
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
        <code
          data-testid="api-token-created-value"
          className="min-w-0 flex-1 rounded-control bg-well px-3 py-2.5 font-mono text-sm break-all text-fg select-all"
        >
          {token}
        </code>
        <Button leadingIcon={<IconCopy />} onClick={copyToClipboard}>
          {t('apiTokens.buttons.copy')}
        </Button>
      </div>
      <div className="flex items-center justify-between gap-3">
        <p role="status" className="min-w-0 text-caption">
          {copy === 'copied' && <span className="text-success">{t('common:messages.copySuccess')}</span>}
          {copy === 'failed' && <span className="text-danger">{t('apiTokens.messages.copyFailed')}</span>}
        </p>
        <Button variant="primary" onClick={onClose}>
          {t('apiTokens.buttons.close')}
        </Button>
      </div>
    </section>
  );
}

// Footer block describing how to use the token in an HTTP header.
export function TokenUsageNote() {
  const { t } = useTranslation('settings');
  return (
    <Notice>
      <p className="font-semibold">{t('apiTokens.usage.title')}</p>
      <p className="mt-1 text-fg-muted">{t('apiTokens.usage.description')}</p>
      <code className="mt-2 block rounded-control bg-surface px-3 py-2 font-mono text-sm text-fg">
        Authorization: Bearer ng_your_token_here
      </code>
    </Notice>
  );
}
