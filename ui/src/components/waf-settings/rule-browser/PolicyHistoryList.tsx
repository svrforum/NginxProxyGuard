import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { formatDateTime } from '../../../utils/dateTime'
import { Badge, SearchInput, Spinner } from '../../ui'
import { ErrorBanner } from '../../proxy-host-list/ErrorBanner'
import { PaneMessage, RuleIdBadge } from './RuleParts'

export interface PolicyHistoryItem {
  id: string
  action: string
  rule_id: number | string
  rule_category?: string
  rule_description?: string
  reason?: string
  changed_by?: string
  created_at: string
}

interface PolicyHistoryListProps {
  items: PolicyHistoryItem[]
  isLoading: boolean
  error: Error | null
  onRetry: () => void
  /** Key prefix of the strings: `policyManager.history` or `global.history`. */
  keys: 'policyManager.history' | 'global.history'
  /** The global history marks each change as global. */
  globalBadge?: string
  /** `page`: a fixed-height pane in a card. `fill`: fills a dialog body. */
  height?: 'page' | 'fill'
}

/** Who switched which rule on or off, newest first, with a search over id and category. */
export function PolicyHistoryList({ items, isLoading, error, onRetry, keys, globalBadge, height = 'page' }: PolicyHistoryListProps) {
  const { t, i18n } = useTranslation('waf')
  const [search, setSearch] = useState('')

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    if (!q) return items
    return items.filter(
      (item) =>
        item.rule_id.toString().includes(q) ||
        item.rule_category?.toLowerCase().includes(q) ||
        item.rule_description?.toLowerCase().includes(q),
    )
  }, [items, search])

  const pane = height === 'page' ? 'max-h-[600px]' : 'min-h-0 flex-1'

  if (isLoading) {
    return (
      <PaneMessage>
        <Spinner size={20} />
      </PaneMessage>
    )
  }
  if (error) {
    return (
      <div className="p-5">
        <ErrorBanner title={t(`${keys}.loadError`)} detail={error.message} onRetry={onRetry} />
      </div>
    )
  }

  return (
    <div className={`flex flex-col ${height === 'fill' ? 'min-h-0 flex-1' : ''}`}>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-subtle px-5 py-3">
        <SearchInput
          size="sm"
          className="w-full max-w-xs"
          aria-label={t(`${keys}.searchPlaceholder`)}
          placeholder={t(`${keys}.searchPlaceholder`)}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          onClear={() => setSearch('')}
          clearLabel={t('common:buttons.clear')}
        />
        <p className="text-sm text-fg-subtle tabular-nums">
          {t(`${keys}.count`, { count: filtered.length })}
          {search && items.length !== filtered.length && (
            <span className="ms-1">
              {keys === 'global.history'
                ? `(${t(`${keys}.total`, { count: items.length })})`
                : t(`${keys}.total`, { count: items.length })}
            </span>
          )}
        </p>
      </div>
      <div className={`overflow-y-auto ${pane}`}>
        {filtered.length === 0 ? (
          <PaneMessage>
            <p className="text-[0.9375rem] font-semibold text-fg">{t(`${keys}.empty`)}</p>
            <p className="text-caption">{t(`${keys}.emptyDescription`)}</p>
          </PaneMessage>
        ) : (
          <ul>
            {filtered.map((item) => (
              <li key={item.id} className="flex flex-col gap-1 border-b border-subtle px-5 py-3 last:border-b-0">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={item.action === 'disabled' ? 'warning' : 'success'} dot>
                    {item.action === 'disabled' ? t(`${keys}.disabled`) : t(`${keys}.enabled`)}
                  </Badge>
                  <RuleIdBadge>#{item.rule_id}</RuleIdBadge>
                  {item.rule_category && <Badge>{item.rule_category}</Badge>}
                  {globalBadge && <Badge>{globalBadge}</Badge>}
                </div>
                {item.rule_description && <p className="text-sm text-fg">{item.rule_description}</p>}
                {item.reason && (
                  <p className="text-sm text-fg-muted">
                    <span className="font-medium">{t(`${keys}.reason`)}:</span> {item.reason}
                  </p>
                )}
                <p className="flex flex-wrap gap-x-4 text-caption text-fg-subtle">
                  <span>
                    {formatDateTime(
                      item.created_at,
                      { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' },
                      i18n.language,
                    )}
                  </span>
                  {item.changed_by && <span>{item.changed_by}</span>}
                </p>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}
