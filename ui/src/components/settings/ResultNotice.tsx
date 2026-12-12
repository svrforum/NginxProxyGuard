import { useTranslation } from 'react-i18next';
import { IconButton, IconX, Notice } from '../ui';
import type { ActionResult } from './useActionResult';

/** The result of the last action, under the page header or inside the section it belongs to. */
export function ResultNotice({ result, onDismiss, className }: { result: ActionResult | null; onDismiss?: () => void; className?: string }) {
  const { t } = useTranslation('common');
  if (!result) return null;
  const ok = result.type === 'success';
  return (
    <Notice
      tone={ok ? 'success' : 'danger'}
      role={ok ? 'status' : 'alert'}
      className={className}
      action={
        onDismiss && (
          <IconButton
            variant="ghost"
            size="sm"
            icon={<IconX />}
            aria-label={t('buttons.close')}
            title={t('buttons.close')}
            onClick={onDismiss}
          />
        )
      }
    >
      <p>{result.text}</p>
      {result.details && <p className="mt-1 font-mono text-caption whitespace-pre-wrap break-all">{result.details}</p>}
    </Notice>
  );
}
