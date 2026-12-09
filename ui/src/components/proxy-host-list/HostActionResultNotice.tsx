import { useTranslation } from 'react-i18next'
import type { ActionResult } from '../settings/useActionResult'
import { IconButton, IconX, Notice } from '../ui'

/**
 * The last host action in words. The status line is always in the page, so
 * screen readers hear the change (a live region inserted together with its
 * text is often not read); the visible notice can be dismissed.
 */
export function HostActionResultNotice({ result, onDismiss }: { result: ActionResult | null; onDismiss: () => void }) {
  const { t } = useTranslation('common')
  return (
    <>
      <p role="status" className="sr-only">{result?.text ?? ''}</p>
      {result && (
        <Notice
          tone="success"
          data-testid="host-action-result"
          action={
            <IconButton
              variant="ghost"
              size="sm"
              icon={<IconX />}
              aria-label={t('buttons.close')}
              title={t('buttons.close')}
              onClick={onDismiss}
            />
          }
        >
          {result.text}
        </Notice>
      )}
    </>
  )
}
