import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { fetchIPLogs } from '../../api/banned-ips'
import type { BannedIP } from '../../api/banned-ips'
import { IPStatsBand } from './IPStatsBand'
import { BanDurationEditor } from './BanDurationEditor'
import { DATE_TIME, formatDateTime } from '../../utils/dateTime'
import { Badge, Button, ErrorBanner, ModalBody, ModalFooter, ModalHeader, ModalShell, Section, Skeleton, type BadgeTone } from '../ui'
import { OfferedLink } from '../common/OfferedLink'

/** Status code keeps a tone because it is state: 2xx success, 3xx neutral, 4xx warning, 5xx danger. */
function statusTone(statusCode: number): BadgeTone {
  if (statusCode >= 500) return 'danger'
  if (statusCode >= 400) return 'warning'
  if (statusCode >= 300) return 'neutral'
  return 'success'
}

function severityTone(severity: string): BadgeTone {
  if (severity === 'CRITICAL') return 'danger'
  if (severity === 'WARNING') return 'warning'
  return 'neutral'
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
      <dt className="text-fg-subtle">{label}</dt>
      <dd className="flex min-w-0 flex-wrap items-center gap-2 text-fg">{children}</dd>
    </div>
  )
}

/**
 * Activity for one address: the ban that is in force (when there is one), the
 * traffic summary, and the recent log lines.
 *
 * `ban` is optional so the same modal serves the ban HISTORY tab, where a row
 * describes a past event rather than a live ban and there is no expiry or fail
 * count to show. (#250)
 */
export function IPLogsModal({ ipAddress, ban, hostName, onClose }: { ipAddress: string; ban?: BannedIP; hostName?: string; onClose: () => void }) {
  const { t, i18n } = useTranslation(['waf', 'common'])
  const titleId = useId()
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['ip-logs', ipAddress],
    queryFn: () => fetchIPLogs(ipAddress),
  })

  const logs = data?.data || []
  const when = (iso: string) => formatDateTime(iso, DATE_TIME, i18n.language)

  return (
    <ModalShell isOpen onClose={onClose} labelledById={titleId} panelClassName="max-w-4xl" bodyScroll>
      <ModalHeader
        titleId={titleId}
        title={
          <span className="flex flex-wrap items-baseline gap-x-2">
            <span className="font-mono">{ipAddress}</span>
            <span>{t('bannedIp.logs.title')}</span>
          </span>
        }
        subtitle={ban?.reason ? `${t('bannedIp.logs.reasonPrefix')}${ban.reason}` : t('bannedIp.logs.subtitle')}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      />

      <ModalBody>
        {/* The ban in force. Absent from the history tab, where a row is a past
            event and there is no expiry or fail count to report. (#250) */}
        {ban && (
          <Section>
            <dl className="flex flex-col gap-2.5 text-sm">
              <div className="flex flex-wrap gap-x-6 gap-y-2.5">
                <Fact label={t('bannedIp.logs.banTime')}>
                  <span className="tabular-nums">{when(ban.banned_at)}</span>
                </Fact>
                <Fact label={t('bannedIp.logs.failCount')}>
                  <span className="tabular-nums">{ban.fail_count}</span>
                </Fact>
                {hostName && (
                  <Fact label={t('bannedIp.logs.host')}>
                    <span className="truncate" title={hostName}>
                      {hostName}
                    </span>
                  </Fact>
                )}
                {ban.is_auto_banned && <Badge>{t('bannedIp.type.auto')}</Badge>}
              </div>
              <Fact label={t('bannedIp.logs.expires')}>
                {ban.is_permanent ? (
                  <Badge tone="danger">{t('bannedIp.status.permanent')}</Badge>
                ) : (
                  <span className="tabular-nums">{ban.expires_at ? when(ban.expires_at) : '-'}</span>
                )}
                <BanDurationEditor banId={ban.id} isPermanent={ban.is_permanent} />
              </Fact>
            </dl>
            {/* The lookup is for one visitor, not a banned range. */}
            {!ipAddress?.includes('/') && (
              <OfferedLink to={`/waf/block-check?${new URLSearchParams({ ...(hostName ? { host: hostName } : {}), ip: ipAddress })}`} className="self-start text-sm">
                {t('bannedIp.logs.checkBlocks')}
              </OfferedLink>
            )}
          </Section>
        )}

        <Section>
          <IPStatsBand ip={ipAddress} />
        </Section>

        <Section>
          {isLoading ? (
            <div className="flex flex-col gap-3" aria-busy="true">
              {Array.from({ length: 3 }, (_, i) => (
                <div key={i} className="flex flex-col gap-2">
                  <Skeleton className="h-[22px] w-40" />
                  <Skeleton className="h-4 w-3/4" />
                </div>
              ))}
            </div>
          ) : error ? (
            <ErrorBanner title={t('bannedIp.logs.fetchError')} detail={(error as Error).message} onRetry={() => refetch()} />
          ) : logs.length === 0 ? (
            <p className="py-6 text-center text-sm text-fg-subtle">{t('bannedIp.logs.noLogs')}</p>
          ) : (
            <ul className="flex flex-col divide-y divide-subtle">
              {logs.map((log) => (
                <li key={log.id} className="flex flex-col gap-1.5 py-3 first:pt-0 last:pb-0">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge>{log.log_type === 'modsec' ? 'WAF' : t(log.log_type === 'error' ? 'bannedIp.logs.typeError' : 'bannedIp.logs.typeAccess')}</Badge>
                      {log.status_code && (
                        <Badge tone={statusTone(log.status_code)} className="tabular-nums">
                          {log.status_code}
                        </Badge>
                      )}
                      {log.severity && <Badge tone={severityTone(log.severity)}>{log.severity}</Badge>}
                    </div>
                    <span className="text-caption text-fg-subtle tabular-nums">{when(log.timestamp)}</span>
                  </div>
                  {log.request_uri && (
                    <div className="font-mono text-[0.8125rem] break-all text-fg">
                      <span className="text-fg-subtle">{log.request_method}</span> {log.request_uri}
                    </div>
                  )}
                  {log.rule_message && (
                    <div className="text-sm text-danger">
                      <span className="font-semibold">
                        {t('events.columns.rule')} {log.rule_id}:
                      </span>{' '}
                      {log.rule_message}
                    </div>
                  )}
                  {log.host && (
                    <div className="text-caption text-fg-subtle">
                      {t('bannedIp.logs.host')} {log.host}
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}
        </Section>
      </ModalBody>

      <ModalFooter>
        <Button onClick={onClose}>{t('bannedIp.logs.close')}</Button>
      </ModalFooter>
    </ModalShell>
  )
}
