import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { IconCheck, IconCopy, cx } from '../../ui';

// The clipboard API exists only in a secure context: over plain http the
// button says the copy failed, and the text beside it stays selectable.
export function CopyButton({ value }: { value: string }) {
  const { t } = useTranslation('common');
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setState('copied');
    } catch {
      setState('failed');
    }
    setTimeout(() => setState('idle'), 1500);
  };

  const label =
    state === 'copied' ? t('messages.copySuccess') : state === 'failed' ? t('messages.copyFailed') : t('buttons.copy');
  const tone = state === 'copied' ? 'text-success' : state === 'failed' ? 'text-danger' : 'text-fg-subtle hover:bg-hover hover:text-fg';

  return (
    <button
      type="button"
      onClick={copy}
      title={label}
      aria-label={label}
      className={cx(
        'inline-flex h-7 shrink-0 items-center gap-1 rounded-control-sm px-1.5 text-caption font-medium transition-[background-color,color] duration-150',
        tone,
      )}
    >
      {state === 'copied' ? <IconCheck size={16} /> : <IconCopy size={16} />}
      {state !== 'idle' && <span>{label}</span>}
    </button>
  );
}
