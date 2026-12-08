import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import type { BannedIP } from '../../api/banned-ips'
import { Badge, Button, Checkbox, DataTable, Skeleton, cx } from '../ui'
import { DATE_TIME, formatDateTime } from '../../utils/dateTime'

type TFn = TFunction<'waf'>

/** Columns shown only on a wide card; a narrow one lists their values under the address. */
const WIDE = 'hidden @4xl:table-cell'

/** "3시간 전" for a past time. */
function formatRelativeTime(dateStr: string, t: TFn): string {
  const diffSec = Math.floor((Date.now() - new Date(dateStr).getTime()) / 1000)
  const diffMin = Math.floor(diffSec / 60)
  const diffHour = Math.floor(diffMin / 60)
  const diffDay = Math.floor(diffHour / 24)

  if (diffSec < 60) return t('bannedIp.time.justNow')
  if (diffMin < 60) return t('bannedIp.time.minutesAgo', { count: diffMin })
  if (diffHour < 24) return t('bannedIp.time.hoursAgo', { count: diffHour })
  return t('bannedIp.time.daysAgo', { count: diffDay })
}

/** "2시간 남음", or null once the ban has run out (the API drops those anyway). */
function timeRemaining(expiresAt: string | undefined, t: TFn): string | null {
  if (!expiresAt) return null
  const diffMs = new Date(expiresAt).getTime() - Date.now()
  if (diffMs <= 0) return null

  const diffMin = Math.floor(diffMs / 60000)
  const diffHour = Math.floor(diffMin / 60)
  const diffDay = Math.floor(diffHour / 24)

  if (diffDay > 0) return t('bannedIp.status.daysRemaining', { count: diffDay })
  if (diffHour > 0) return t('bannedIp.status.hoursRemaining', { count: diffHour })
  if (diffMin > 0) return t('bannedIp.status.minutesRemaining', { count: diffMin })
  return t('bannedIp.status.expiringSoon')
}

interface BanTableProps {
  bans: BannedIP[]
  hostMap: Record<string, string>
  selectedIds: Set<string>
  /** id of the ban being lifted right now. */
  unbanningId: string | null
  /** The rows are the previous query's while the next one loads. */
  stale?: boolean
  onToggleSelect: (id: string) => void
  onToggleAll: () => void
  onView: (ban: BannedIP) => void
  onUnban: (ban: BannedIP) => void
  /** False for a role without waf:write: selecting and unbanning are disabled. */
  canWrite?: boolean
}

// One line per ban, so 40+ of them stay scannable: address, reason, where it
// applies, how it got there, when, and how long it has left.
export function BanTable({
  bans,
  hostMap,
  selectedIds,
  unbanningId,
  stale = false,
  onToggleSelect,
  onToggleAll,
  onView,
  onUnban,
  canWrite = true,
}: BanTableProps) {
  const { t, i18n } = useTranslation('waf')
  const noPermission = canWrite ? undefined : t('common:noPermission')
  const allSelected = bans.length > 0 && selectedIds.size === bans.length

  return (
    <DataTable
      // relative: the sr-only header text is absolutely positioned and would
      // otherwise escape the scroll box and widen the page on a phone.
      // @container: on a narrow card reason, host, type and times move under
      // the address instead of off the right edge.
      wrapperClassName="relative @container"
      className={cx('transition-opacity duration-150 ease-out', stale && 'opacity-60')}
      aria-busy={stale || undefined}
      aria-label={t('navigation:sidebar.items.bannedIps')}
    >
      <thead>
        <tr className="whitespace-nowrap">
          <th className="w-10 align-middle">
            <Checkbox
              checked={allSelected}
              onChange={onToggleAll}
              disabled={!canWrite}
              title={noPermission}
              aria-label={t('bannedIp.bulk.selectAll')}
              className="align-middle"
            />
          </th>
          <th className="w-full @4xl:w-auto">{t('bannedIp.table.ip')}</th>
          <th className={`w-full ${WIDE}`}>{t('bannedIp.table.reason')}</th>
          <th className={WIDE}>{t('bannedIp.table.host')}</th>
          <th className={WIDE}>{t('bannedIp.table.type')}</th>
          <th className={WIDE}>{t('bannedIp.table.banTime')}</th>
          <th className={WIDE}>{t('bannedIp.table.expires')}</th>
          <th>
            <span className="sr-only">{t('bannedIp.table.actions')}</span>
          </th>
        </tr>
      </thead>
      <tbody>
        {bans.map((ban) => {
          const hostName = ban.proxy_host_id ? hostMap[ban.proxy_host_id] || ban.proxy_host_id : null
          const remaining = ban.is_permanent ? null : timeRemaining(ban.expires_at, t)
          const selected = selectedIds.has(ban.id)
          const hostCell = hostName ? (
            <span className="block max-w-[14rem] truncate" title={hostName}>
              {hostName}
            </span>
          ) : (
            <Badge>{t('bannedIp.global')}</Badge>
          )
          const typeBadge = <Badge>{ban.is_auto_banned ? t('bannedIp.type.auto') : t('bannedIp.type.manual')}</Badge>
          const bannedAt = (
            <span title={formatDateTime(ban.banned_at, DATE_TIME, i18n.language)}>{formatRelativeTime(ban.banned_at, t)}</span>
          )
          const expiry = ban.is_permanent ? (
            <Badge tone="danger">{t('bannedIp.status.permanent')}</Badge>
          ) : (
            <span
              className="text-fg-muted tabular-nums"
              title={ban.expires_at ? formatDateTime(ban.expires_at, DATE_TIME, i18n.language) : undefined}
            >
              {remaining ?? '-'}
            </span>
          )
          return (
            <tr key={ban.id} className={cx(selected && 'bg-accent-subtle')}>
              <td>
                <Checkbox
                  checked={selected}
                  onChange={() => onToggleSelect(ban.id)}
                  disabled={!canWrite}
                  title={noPermission}
                  aria-label={ban.ip_address}
                  className="align-middle"
                />
              </td>
              {/* Narrow: max-w-0 lets this cell take the free width and truncate inside it. */}
              <td className="max-w-0 @4xl:max-w-none @4xl:whitespace-nowrap">
                <div className="flex min-w-0 items-baseline gap-2">
                  <button
                    type="button"
                    onClick={() => onView(ban)}
                    title={t('bannedIp.history.viewActivity')}
                    className="min-w-0 truncate font-mono text-[0.8125rem] font-semibold text-accent hover:underline"
                  >
                    {ban.ip_address}
                  </button>
                  {ban.country_code && (
                    <span className="shrink-0 text-caption text-fg-subtle" title={ban.country}>
                      {ban.country_code.toUpperCase()}
                    </span>
                  )}
                </div>
                <div className="mt-0.5 flex flex-col gap-1 @4xl:hidden">
                  <span className="block truncate text-caption text-fg-muted" title={ban.reason}>
                    {ban.reason || '-'}
                  </span>
                  <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-caption text-fg-muted tabular-nums">
                    <span className="min-w-0 max-w-full">{hostCell}</span>
                    {typeBadge}
                    {/* The two times wrap together, so neither is left beside a dangling dot. */}
                    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                      {bannedAt}
                      <span aria-hidden="true">·</span>
                      {expiry}
                    </span>
                  </div>
                </div>
              </td>
              <td className={`max-w-0 ${WIDE}`}>
                <span className="block truncate text-fg-muted" title={ban.reason}>
                  {ban.reason || '-'}
                </span>
              </td>
              <td className={WIDE}>{hostCell}</td>
              <td className={WIDE}>{typeBadge}</td>
              <td className={`whitespace-nowrap text-fg-muted tabular-nums ${WIDE}`}>{bannedAt}</td>
              <td className={`whitespace-nowrap ${WIDE}`}>{expiry}</td>
              <td className="text-end">
                <Button
                  size="sm"
                  loading={unbanningId === ban.id}
                  onClick={() => onUnban(ban)}
                  disabled={!canWrite}
                  title={noPermission}
                >
                  {t('bannedIp.actions.unban')}
                </Button>
              </td>
            </tr>
          )
        })}
      </tbody>
    </DataTable>
  )
}

/** Placeholder rows with the table's shape, so the page does not jump when the bans arrive. */
export function BanTableSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div aria-hidden="true" className="flex flex-col gap-3 px-3 py-2">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="flex items-center gap-4 py-1.5">
          <Skeleton className="size-5" />
          <Skeleton className="h-4 w-28" />
          <Skeleton className="h-4 flex-1" />
          <Skeleton className="h-[22px] w-12" />
          <Skeleton className="h-4 w-16" />
          <Skeleton className="h-8 w-20" />
        </div>
      ))}
    </div>
  )
}
