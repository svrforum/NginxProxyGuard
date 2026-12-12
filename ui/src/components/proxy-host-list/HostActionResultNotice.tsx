import { useTranslation } from 'react-i18next'
import { Toast } from '../ui'
import type { HostActionResult } from './useHostActionResult'

/**
 * The last host action in words. The status line is always in the page, so a
 * screen reader hears the change once (a live region inserted together with
 * its text is often not read); the toast shows the same sentence where it
 * stays in sight, since the list may scroll to a new row.
 */
export function HostActionResultNotice({ result, onDismiss }: { result: HostActionResult | null; onDismiss: () => void }) {
  const { t } = useTranslation('common')
  return (
    <>
      <p role="status" className="sr-only">{result?.text ?? ''}</p>
      {result && (
        <Toast id={result.id} onDismiss={onDismiss} dismissLabel={t('buttons.close')} data-testid="host-action-result">
          {result.text}
        </Toast>
      )}
    </>
  )
}
