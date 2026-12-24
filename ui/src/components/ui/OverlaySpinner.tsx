import { useTranslation } from 'react-i18next'
import { Spinner } from './Spinner'

/** Dimmed screen while a dialog's code or data loads; keeps the overlay classes tests wait on. */
export function OverlaySpinner() {
  const { t } = useTranslation('navigation')
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-scrim text-on-accent">
      <Spinner size={28} label={t('loading')} />
    </div>
  )
}
