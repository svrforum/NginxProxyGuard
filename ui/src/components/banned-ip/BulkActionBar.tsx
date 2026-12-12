import { useTranslation } from 'react-i18next'
import { Button } from '../ui'

interface BulkActionBarProps {
  selectedCount: number
  isPending: boolean
  onClear: () => void
  onUnban: () => void
}

/** Replaces the filter row while rows are ticked: how many, clear, and the one thing to do with them. */
export function BulkActionBar({ selectedCount, isPending, onClear, onUnban }: BulkActionBarProps) {
  const { t } = useTranslation('waf')

  if (selectedCount === 0) return null

  return (
    <div role="status" className="flex flex-wrap items-center gap-2">
      <span className="me-auto text-sm font-semibold text-fg">
        {t('bannedIp.bulk.selected', { count: selectedCount })}
      </span>
      <Button size="sm" variant="ghost" onClick={onClear}>
        {t('bannedIp.bulk.clear')}
      </Button>
      <Button size="sm" variant="danger" loading={isPending} onClick={onUnban}>
        {isPending ? t('bannedIp.bulk.unbanning') : t('bannedIp.bulk.unban')}
      </Button>
    </div>
  )
}
