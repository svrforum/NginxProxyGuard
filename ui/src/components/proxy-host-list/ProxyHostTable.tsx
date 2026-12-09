import { useTranslation } from 'react-i18next'
import type { ProxyHost } from '../../types/proxy-host'
import { ProxyHostRow } from './ProxyHostRow'
import type { HealthDot } from './ProxyHostRowParts'
import type { TabType } from '../proxy-host/types'
import { Button, Card, EmptyState, IconPlus, IconSearch, IconServer, List, ListRow, Skeleton, cx } from '../ui'

interface HealthStatus {
  [hostId: string]: HealthDot
}

interface ProxyHostTableProps {
  hosts: ProxyHost[]
  healthStatus: HealthStatus
  onEdit: (host: ProxyHost, tab?: TabType) => void
  onDelete: (id: string) => void
  onToggle: (host: ProxyHost) => void
  onClone: (host: ProxyHost) => void
  onTestConfig: (host: ProxyHost) => void
  onCheckHealth: (hostId: string) => void
  onFavorite: (hostId: string) => void
  onTagClick: (tag: string) => void
  togglePending: boolean
  /** The rows are the previous query's while the next one loads. */
  stale?: boolean
  /** A host just created or cloned: its row is marked for a moment. */
  highlightId?: string | null
  /** Access list names by id, for the row's access list badge. */
  accessListNames?: Record<string, string>
}

// The host list: one white card, one row per host, no table lines.
export function ProxyHostTable({
  hosts,
  healthStatus,
  onEdit,
  onDelete,
  onToggle,
  onClone,
  onTestConfig,
  onCheckHealth,
  onFavorite,
  onTagClick,
  togglePending,
  stale = false,
  highlightId = null,
  accessListNames,
}: ProxyHostTableProps) {
  const { t } = useTranslation('proxyHost')

  return (
    <List
      as="ul"
      aria-label={t('list.title')}
      aria-busy={stale || undefined}
      className={cx('transition-opacity duration-150 ease-out', stale && 'opacity-60')}
    >
      {hosts.map((host) => (
        <ProxyHostRow
          key={host.id}
          host={host}
          healthStatus={healthStatus[host.id] ?? 'unknown'}
          togglePending={togglePending}
          highlighted={host.id === highlightId}
          accessListName={host.access_list_id ? accessListNames?.[host.access_list_id] : undefined}
          onEdit={onEdit}
          onDelete={onDelete}
          onToggle={onToggle}
          onClone={onClone}
          onTestConfig={onTestConfig}
          onCheckHealth={onCheckHealth}
          onFavorite={onFavorite}
          onTagClick={onTagClick}
        />
      ))}
    </List>
  )
}

/** Placeholder rows with the real row's shape, so the page does not jump when the list arrives. */
export function ProxyHostTableSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <List as="ul" aria-hidden="true">
      {Array.from({ length: rows }, (_, i) => (
        <ListRow
          key={i}
          as="li"
          interactive={false}
          className="grid grid-cols-[32px_minmax(0,1fr)_auto] gap-x-3 py-3 ps-2.5 pe-3 @3xl:grid-cols-[32px_minmax(0,1.5fr)_minmax(0,1.1fr)_96px_auto] @3xl:gap-x-4"
        >
          <Skeleton className="size-5 justify-self-center rounded-full" />
          <div className="flex min-w-0 flex-col gap-2">
            <Skeleton className="h-4 w-3/5" />
            <Skeleton className="h-3 w-2/5" />
          </div>
          <div className="hidden gap-1.5 @3xl:flex">
            <Skeleton className="h-[22px] w-14" />
            <Skeleton className="h-[22px] w-10" />
          </div>
          <Skeleton className="hidden h-3 w-12 @3xl:block" />
          <Skeleton className="h-6 w-24" />
        </ListRow>
      ))}
    </List>
  )
}

interface ProxyHostListEmptyProps {
  /** Search text as typed. */
  query: string
  hasFilter: boolean
  canAdd: boolean
  onClearSearch: () => void
  onClearFilter: () => void
  onAdd: () => void
}

/** Nothing to list: says why (no hosts, no search match, no filter match) and offers the way out. */
export function ProxyHostListEmpty({ query, hasFilter, canAdd, onClearSearch, onClearFilter, onAdd }: ProxyHostListEmptyProps) {
  const { t } = useTranslation(['proxyHost', 'common'])
  const searching = query !== ''
  return (
    <Card padding="none">
      <EmptyState
        icon={searching || hasFilter ? <IconSearch /> : <IconServer />}
        title={searching ? t('list.noResults') : hasFilter ? t('list.groups.noMatch') : t('list.empty')}
        description={
          searching
            ? t('list.noResultsDescription', { query })
            : hasFilter
              ? t('list.groups.noMatchDescription')
              : t('list.emptyDescription')
        }
        action={
          searching ? (
            <Button onClick={onClearSearch}>{t('list.clearSearch')}</Button>
          ) : hasFilter ? (
            <Button onClick={onClearFilter}>{t('list.groups.clear')}</Button>
          ) : (
            <Button
              leadingIcon={<IconPlus />}
              onClick={onAdd}
              disabled={!canAdd}
              title={canAdd ? undefined : t('common:noPermission')}
            >
              {t('list.addNew')}
            </Button>
          )
        }
      />
    </Card>
  )
}
