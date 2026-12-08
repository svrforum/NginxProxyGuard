import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { getIPBanHistory, getIPBanHistoryStats } from '../../api/security'
import { IPLogsModal } from './IPLogsModal'
import type { BanEventType, BanSource } from '../../types/security'
import { DATE_TIME, formatDateTime } from '../../utils/dateTime'
import { ErrorBanner } from '../proxy-host-list/ErrorBanner'
import { BanTableSkeleton } from './BanTable'
import { Badge, Card, CardHeader, DataTable, EmptyState, IconLogs, Pagination, Select, StatCard, cx } from '../ui'

/** Columns shown only on a wide card; a narrow one puts their values in the reason cell. */
const WIDE = 'hidden @4xl:table-cell'

const PER_PAGE = 30

export function BanHistoryTab({ hostMap }: { hostMap: Record<string, string> }) {
  const { t, i18n } = useTranslation(['waf', 'common'])
  const eventId = useId()
  const sourceId = useId()
  const [page, setPage] = useState(1)
  const [eventTypeFilter, setEventTypeFilter] = useState<string>('all')
  const [sourceFilter, setSourceFilter] = useState<string>('all')
  // Clicking an address opens the same activity view the ban list offers, minus
  // the live-ban band: a history row is a past event. (#250)
  const [selectedIP, setSelectedIP] = useState<string | null>(null)

  const { data, isLoading, error, refetch, isPlaceholderData } = useQuery({
    queryKey: ['ip-ban-history', page, eventTypeFilter, sourceFilter],
    queryFn: () => getIPBanHistory({
      event_type: eventTypeFilter !== 'all' ? eventTypeFilter as BanEventType : undefined,
      source: sourceFilter !== 'all' ? sourceFilter as BanSource : undefined,
      page, per_page: PER_PAGE,
    }),
    placeholderData: keepPreviousData,
    refetchInterval: 60000,
  })

  const { data: stats } = useQuery({
    queryKey: ['ip-ban-history-stats'],
    queryFn: getIPBanHistoryStats,
    refetchInterval: 120000,
  })

  const history = data?.data || []
  const total = data?.total || 0
  const totalPages = data?.total_pages || 1

  const getSourceLabel = (source: string) => {
    const labels: Record<string, string> = {
      fail2ban: t('bannedIp.filter.fail2ban'),
      waf_auto_ban: t('bannedIp.history.source.wafAutoBan'),
      fail2ban_global: t('bannedIp.history.source.fail2banGlobal'),
      manual: t('bannedIp.history.source.manual'),
      api: 'API',
      expired: t('bannedIp.history.source.expired'),
    }
    return labels[source] || source
  }

  let body
  if (isLoading) {
    body = <BanTableSkeleton />
  } else if (error) {
    body = (
      <div className="px-3 pb-3">
        <ErrorBanner title={t('bannedIp.history.fetchError')} detail={(error as Error).message} onRetry={() => refetch()} />
      </div>
    )
  } else if (history.length === 0) {
    body = <EmptyState icon={<IconLogs />} title={t('bannedIp.history.noHistory')} />
  } else {
    body = (
      <DataTable
        // @container: a narrow card shows one cell per event with every value in it.
        wrapperClassName="@container"
        className={cx('transition-opacity duration-150 ease-out', isPlaceholderData && 'opacity-60')}
        aria-busy={isPlaceholderData || undefined}
      >
        <thead className="hidden @4xl:table-header-group">
          <tr className="whitespace-nowrap">
            <th>{t('bannedIp.history.table.time')}</th>
            <th>{t('bannedIp.history.table.event')}</th>
            <th>{t('bannedIp.history.table.ip')}</th>
            <th>{t('bannedIp.history.table.source')}</th>
            <th>{t('bannedIp.history.table.host')}</th>
            <th className="w-full">{t('bannedIp.history.table.reason')}</th>
            <th>{t('bannedIp.history.table.user')}</th>
          </tr>
        </thead>
        <tbody>
          {history.map((item) => {
            const hostName = item.proxy_host_id ? hostMap[item.proxy_host_id] : item.domain_name
            const time = formatDateTime(item.created_at, DATE_TIME, i18n.language)
            const user = item.user_email || (item.is_auto ? t('bannedIp.history.system') : '-')
            const event = (
              <Badge tone={item.event_type === 'ban' ? 'danger' : 'success'}>
                {item.event_type === 'ban' ? t('bannedIp.history.event.ban') : t('bannedIp.history.event.unban')}
              </Badge>
            )
            const ipButton = (
              <button
                type="button"
                onClick={() => setSelectedIP(item.ip_address)}
                className="min-w-0 truncate font-mono text-[0.8125rem] font-semibold text-accent hover:underline"
                title={t('bannedIp.history.viewActivity')}
              >
                {item.ip_address}
              </button>
            )
            const source = <Badge>{getSourceLabel(item.source)}</Badge>
            const host = hostName ? (
              <span className="block max-w-[14rem] truncate" title={hostName}>
                {hostName}
              </span>
            ) : (
              <Badge>{t('bannedIp.global')}</Badge>
            )
            return (
              <tr key={item.id}>
                <td className={`whitespace-nowrap text-fg-muted tabular-nums ${WIDE}`}>{time}</td>
                <td className={WIDE}>{event}</td>
                <td className={`whitespace-nowrap ${WIDE}`}>{ipButton}</td>
                <td className={WIDE}>{source}</td>
                <td className={WIDE}>{host}</td>
                <td className="max-w-0">
                  <div className="flex flex-col gap-1 @4xl:hidden">
                    <div className="flex min-w-0 items-center gap-2">
                      {event}
                      {ipButton}
                      {source}
                    </div>
                    <div className="flex min-w-0 items-center gap-2 text-caption">
                      <span className="min-w-0 shrink-0 max-w-[60%]">{host}</span>
                      <span className="min-w-0 truncate text-fg-muted" title={item.reason}>
                        {item.reason || '-'}
                      </span>
                    </div>
                    <span className="truncate text-caption text-fg-muted tabular-nums">
                      {time} · {user}
                    </span>
                  </div>
                  <span className="hidden truncate text-fg-muted @4xl:block" title={item.reason}>
                    {item.reason || '-'}
                  </span>
                </td>
                <td className={`whitespace-nowrap text-fg-muted ${WIDE}`}>{user}</td>
              </tr>
            )
          })}
        </tbody>
      </DataTable>
    )
  }

  return (
    <div className="flex flex-col gap-4">
      {stats && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <StatCard label={t('bannedIp.history.stats.totalBans')} value={stats.total_bans.toLocaleString()} />
          <StatCard label={t('bannedIp.history.stats.totalUnbans')} value={stats.total_unbans.toLocaleString()} />
          <StatCard label={t('bannedIp.history.stats.activeBans')} value={stats.active_bans.toLocaleString()} />
          <StatCard label={t('bannedIp.history.stats.fail2ban')} value={(stats.bans_by_source?.fail2ban || 0).toLocaleString()} />
        </div>
      )}

      <Card padding="none" className="flex flex-col gap-2 pt-4 pb-2">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-3 px-4">
          <div className="flex items-center gap-2">
            <label htmlFor={eventId} className="text-label whitespace-nowrap text-fg-muted">
              {t('bannedIp.history.filter.eventType')}
            </label>
            <span className="inline-block w-32">
              <Select id={eventId} size="sm" value={eventTypeFilter} onChange={(e) => { setEventTypeFilter(e.target.value); setPage(1) }}>
                <option value="all">{t('bannedIp.history.filter.all')}</option>
                <option value="ban">{t('bannedIp.history.filter.ban')}</option>
                <option value="unban">{t('bannedIp.history.filter.unban')}</option>
              </Select>
            </span>
          </div>
          <div className="flex items-center gap-2">
            <label htmlFor={sourceId} className="text-label whitespace-nowrap text-fg-muted">
              {t('bannedIp.history.filter.source')}
            </label>
            <span className="inline-block w-40">
              <Select id={sourceId} size="sm" value={sourceFilter} onChange={(e) => { setSourceFilter(e.target.value); setPage(1) }}>
                <option value="all">{t('bannedIp.history.filter.all')}</option>
                <option value="fail2ban">{t('bannedIp.filter.fail2ban')}</option>
                <option value="waf_auto_ban">{t('bannedIp.history.source.wafAutoBan')}</option>
                <option value="manual">{t('bannedIp.history.filter.manual')}</option>
                <option value="expired">{t('bannedIp.history.filter.expired')}</option>
              </Select>
            </span>
          </div>
        </div>
        <div className="px-1">{body}</div>
      </Card>

      {!isLoading && !error && total > 0 && (
        <Pagination
          page={page}
          totalPages={totalPages}
          onPageChange={setPage}
          labels={{
            nav: t('common:pagination.page'),
            previous: t('common:buttons.previous'),
            next: t('common:buttons.next'),
          }}
          summary={t('common:pagination.showing', {
            from: (page - 1) * PER_PAGE + 1,
            to: Math.min(page * PER_PAGE, total),
            total,
          })}
        />
      )}

      {stats?.top_banned_ips && stats.top_banned_ips.length > 0 && (
        <Card className="flex flex-col gap-3">
          <CardHeader title={t('bannedIp.history.topBanned')} level={3} />
          <ol className="flex flex-col">
            {stats.top_banned_ips.slice(0, 5).map((item, index) => (
              <li key={item.ip_address} className="flex items-center gap-3 border-t border-subtle py-2.5 first:border-t-0">
                <span className="w-5 shrink-0 text-end text-sm font-semibold text-fg-subtle tabular-nums">{index + 1}</span>
                <button
                  type="button"
                  onClick={() => setSelectedIP(item.ip_address)}
                  className="min-w-0 truncate font-mono text-[0.8125rem] font-semibold text-accent hover:underline"
                  title={t('bannedIp.history.viewActivity')}
                >
                  {item.ip_address}
                </button>
                <span className="ms-auto shrink-0 text-sm text-fg-muted tabular-nums">
                  {item.ban_count} {t('bannedIp.history.times')}
                </span>
              </li>
            ))}
          </ol>
        </Card>
      )}

      {selectedIP && <IPLogsModal ipAddress={selectedIP} onClose={() => setSelectedIP(null)} />}
    </div>
  )
}
