import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { fetchBannedIPStats, BANNED_IP_STATS_WINDOWS } from '../../api/banned-ips'
import type { BannedIPStatsWindow, BannedIPTarget } from '../../api/banned-ips'
import { Badge, SegmentedControl, Skeleton } from '../ui'

/** Whole days since `iso`, or null when the field is absent. */
function daysSince(iso?: string): number | null {
  if (!iso) return null
  return Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 86_400_000))
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0">
      <div className="text-caption text-fg-subtle">{label}</div>
      <div className="text-lg font-bold text-fg tabular-nums">{value}</div>
    </div>
  )
}

/**
 * Top targets are user-controlled strings of unbounded length, so each is
 * clipped and the row is capped — an attacker's 2KB URI must not be able to
 * push the rest of the band off screen.
 */
function Targets({ label, items }: { label: string; items: BannedIPTarget[] }) {
  if (items.length === 0) return null
  return (
    <div className="flex gap-2 text-caption">
      <span className="shrink-0 text-fg-subtle">{label}</span>
      <span className="flex min-w-0 flex-wrap gap-x-2 gap-y-1">
        {items.map((item) => (
          <span key={item.name} className="font-mono text-fg-muted">
            <span className="inline-block max-w-[16rem] truncate align-bottom" title={item.name}>
              {item.name}
            </span>
            <span className="text-fg-subtle"> ({item.count.toLocaleString()})</span>
          </span>
        ))}
      </span>
    </div>
  )
}

/**
 * The summary above the log list: where this address is, what it asked for
 * inside the chosen window, and how often it has been banned before. (#242)
 *
 * The window is a closed set because a per-IP scan cannot use the client_ip
 * index inside compressed chunks — an open-ended range would walk the whole
 * hypertable.
 */
export function IPStatsBand({ ip }: { ip: string }) {
  const { t } = useTranslation(['waf', 'common'])
  const [days, setDays] = useState<BannedIPStatsWindow>(7)

  const { data, isLoading, error } = useQuery({
    queryKey: ['banned-ip-stats', ip, days],
    queryFn: () => fetchBannedIPStats(ip, days),
  })

  const firstSeenLabel = (iso?: string): string => {
    const days = daysSince(iso)
    if (days === null) return '—'
    return days === 0 ? t('bannedIp.ipStats.today') : t('bannedIp.ipStats.daysAgo', { days })
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2 text-sm">
          {data?.country_code && <Badge className="font-mono">{data.country_code.toUpperCase()}</Badge>}
          <span className="font-semibold text-fg">{data?.country || t('bannedIp.ipStats.unknownCountry')}</span>
        </div>
        <SegmentedControl
          size="sm"
          aria-label={t('bannedIp.ipStats.windowLabel')}
          options={BANNED_IP_STATS_WINDOWS.map((w) => ({
            value: String(w),
            label: t('bannedIp.ipStats.window', { days: w }),
          }))}
          value={String(days)}
          onChange={(v) => setDays(Number(v) as BannedIPStatsWindow)}
        />
      </div>

      {isLoading ? (
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4" aria-busy="true">
          {Array.from({ length: 4 }, (_, i) => (
            <div key={i} className="flex flex-col gap-1.5">
              <Skeleton className="h-3 w-16" />
              <Skeleton className="h-5 w-12" />
            </div>
          ))}
        </div>
      ) : error ? (
        <p className="text-sm text-fg-subtle">{t('bannedIp.ipStats.fetchError')}</p>
      ) : data ? (
        <>
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            <Metric label={t('bannedIp.ipStats.totalRequests')} value={data.total_requests.toLocaleString()} />
            <Metric label={t('bannedIp.ipStats.blockedRequests')} value={data.blocked_requests.toLocaleString()} />
            <Metric label={t('bannedIp.ipStats.banCount')} value={t('bannedIp.ipStats.times', { n: data.ban_count })} />
            <Metric label={t('bannedIp.ipStats.firstSeen')} value={firstSeenLabel(data.first_seen)} />
          </div>
          {data.total_requests === 0 ? (
            <p className="text-caption text-fg-subtle">{t('bannedIp.ipStats.noTrafficInWindow')}</p>
          ) : (
            <div className="flex flex-col gap-1">
              <Targets label={t('bannedIp.ipStats.topHosts')} items={data.top_hosts} />
              <Targets label={t('bannedIp.ipStats.topURIs')} items={data.top_uris} />
            </div>
          )}
        </>
      ) : null}
    </div>
  )
}
