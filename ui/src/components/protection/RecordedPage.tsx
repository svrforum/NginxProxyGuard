import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { ApiError } from '../../api/client'
import { allowGroup, fetchHostObservation, fetchObservations, hostObservationKey, observationsKey } from '../../api/observation'
import { changeProtection } from '../../api/protection'
import { usePermissions } from '../../hooks/usePermissions'
import { useProtection } from '../../hooks/useProtection'
import type { ObservationGroup, ObservationVerdict } from '../../types/observation'
import { formatDateTime } from '../../utils/dateTime'
import { Badge, Button, EmptyState, ErrorBanner, IconChevronDown, IconShield, Notice, PageHeader, Section, Select, Skeleton, buttonClasses, cx, useConfirm } from '../ui'
import { ChangeProtectionDialog } from './ChangeProtectionDialog'
import { ProtectionBadge } from './ProtectionBadge'
import { StartBlockingDialog } from './StartBlockingDialog'
import { familyName } from '../waf-settings/ruleFamilies'

const VERDICTS: ObservationVerdict[] = ['normal', 'unsure', 'attack']
const DAY = 24 * 60 * 60 * 1000

/**
 * What a site whose WAF only logs would have blocked: enough to allow what is
 * ordinary use, and then to switch to blocking. NPG never switches by itself.
 */
export function RecordedPage() {
  const { t, i18n } = useTranslation(['protection', 'common'])
  const queryClient = useQueryClient()
  const { can } = usePermissions()
  const confirm = useConfirm()
  const [params, setParams] = useSearchParams()
  const [asking, setAsking] = useState<'block' | 'level' | null>(null)
  const [started, setStarted] = useState(false)

  const { data: overview, error: overviewError, refetch: readOverview } = useProtection()
  const { data: counts } = useQuery({ queryKey: observationsKey, queryFn: fetchObservations })
  const hosts = (overview?.hosts ?? []).filter((h) => h.protection && h.protection.waf !== 'off')
  const logging = hosts.filter((h) => h.protection?.waf === 'log_only')
  const id = params.get('host') ?? logging[0]?.id ?? hosts[0]?.id ?? ''
  const host = hosts.find((h) => h.id === id)
  const { data, error, refetch, isLoading } = useQuery({
    queryKey: hostObservationKey(id),
    queryFn: () => fetchHostObservation(id),
    enabled: !!host,
  })

  const since = data?.since ?? host?.protection?.since
  const days = since ? Math.floor((Date.now() - new Date(since).getTime()) / DAY) : 0
  const open = (data?.groups ?? []).filter((g) => !g.allowed)
  const ordinary = open.filter((g) => g.verdict !== 'attack')
  const blocks = host?.protection?.waf === 'blocking'
  // A host named in the address that has no WAF, or is gone.
  const other = overview && !host && id ? overview.hosts.find((h) => h.id === id)?.name ?? t('recorded.pick') : undefined
  const backToLog = useMutation({
    mutationFn: () => changeProtection({ host_ids: [id], waf: 'log_only' }),
    onSettled: () => void queryClient.invalidateQueries(), // many pages show it
  })
  const askBack = async () => {
    if (!host) return
    if (await confirm({
      title: t('recorded.backTitle', { name: host.name }),
      description: t(host.protection?.source === 'default' ? 'recorded.backHintDefault' : 'recorded.backHint'),
      confirmLabel: t('recorded.backToLog'),
    })) backToLog.mutate()
  }

  return (
    <div className="space-y-6">
      <PageHeader title={t('recorded.title')} description={t('recorded.description')} />
      {overviewError && <ErrorBanner title={t('common:messages.loadingError')} detail={(overviewError as Error).message} onRetry={() => void readOverview()} />}
      {overview && hosts.length === 0 && (
        <EmptyState
          icon={<IconShield />}
          title={t('recorded.none')}
          description={t('recorded.noneHint')}
          action={<Link to="/waf/protection" className="font-semibold text-accent hover:underline">{t('recorded.toProtection')}</Link>}
        />
      )}
      {hosts.length > 0 && (
        <Select value={id} onChange={(e) => { setStarted(false); setParams({ host: e.target.value }, { replace: true }) }} aria-label={t('page.host')} className="max-w-md">
          {other && <option value={id} disabled>{other}</option>}
          {hosts.map((h) => (
            <option key={h.id} value={h.id}>
              {h.name}{h.protection?.waf === 'log_only' && counts?.[h.id]?.would_block ? ` (${counts[h.id].would_block.toLocaleString()})` : ''}
            </option>
          ))}
        </Select>
      )}
      {other && hosts.length > 0 && (
        <Notice tone="info" action={<Link to="/waf/protection" className={buttonClasses({ size: 'sm' })}>{t('recorded.toProtection')}</Link>}>{t('recorded.notHere')}</Notice>
      )}
      {started && host && <Notice tone="success">{t('recorded.started', { name: host.name })}</Notice>}
      {error && <ErrorBanner title={t('common:messages.loadingError')} detail={(error as Error).message} onRetry={() => void refetch()} />}

      {host?.protection && (
        <Section>
          <div className="flex flex-col gap-4">
            <div className="flex flex-wrap items-center gap-2">
              <ProtectionBadge protection={host.protection} />
              {since && <span className="text-caption text-fg-subtle">{t(blocks ? 'recorded.blockingSince' : 'recorded.since', { date: formatDateTime(since, { year: 'numeric', month: 'long', day: 'numeric' }, i18n.language) })}</span>}
            </div>
            {isLoading ? <Skeleton className="h-12" /> : data && (
              <div className="flex flex-col gap-1">
                <p className="text-lg font-semibold text-fg">
                  {blocks ? t('recorded.isBlocking')
                    : data.would_block > 0 ? t('recorded.count', { count: data.would_block, formatted: data.would_block.toLocaleString() })
                      : data.matched > 0 || days >= 1 ? t('recorded.zero') : t('recorded.tooEarly')}
                </p>
                {!blocks && data.would_block > 0 && (
                  <p className="text-sm text-fg-muted">
                    {[data.refused_anyway > 0 && t('recorded.refusedAnyway', { count: data.refused_anyway }), ordinary.length > 0 ? t('recorded.look', { count: ordinary.reduce((n, g) => n + g.requests, 0) }) : data.groups.length > 0 && !data.more_groups && t('recorded.nothingOrdinary')].filter(Boolean).join(' ')}
                  </p>
                )}
                {!blocks && days < 7 && <p className="text-caption text-fg-subtle">{t('recorded.days', { count: days })}</p>}
                <p className="text-caption text-fg-subtle">{t('recorded.onlyWaf')}</p>
              </div>
            )}
            {can('proxy:write') && (
              <div className="flex flex-wrap gap-2">
                {!blocks && <Button variant="primary" onClick={() => setAsking('block')}>{t('block.start')}</Button>}
                <Button loading={backToLog.isPending} onClick={() => (blocks ? void askBack() : setAsking('level'))}>{t(blocks ? 'recorded.backToLog' : 'page.change')}</Button>
              </div>
            )}
            {host.enabled && host.config_status === 'error' && <Notice tone="warning">{t('page.notApplied')}</Notice>}
            {backToLog.error && (
              <ErrorBanner
                title={backToLog.error instanceof ApiError && backToLog.error.code === 'nginx_refused' ? t('change.refused') : t('change.failed')}
                detail={(backToLog.error instanceof ApiError && backToLog.error.details) || backToLog.error.message}
                onDismiss={() => backToLog.reset()}
              />
            )}
          </div>
        </Section>
      )}

      {host && data?.too_many && <Notice tone="info">{t('recorded.tooMany')}</Notice>}
      {host && !blocks && !!data?.more_groups && <Notice tone="info">{t('recorded.moreGroups', { count: data.more_groups })}</Notice>}
      {host && data && !blocks && data.would_block > 0 && !can('logs:read') && <Notice tone="info">{t('recorded.needsLogs')}</Notice>}
      {host && !blocks && VERDICTS.map((verdict) => {
        const list = (data?.groups ?? []).filter((g) => g.verdict === verdict)
        return list.length === 0 ? null : (
          <GroupSection key={verdict} verdict={verdict} groups={list} hostId={id} onAllowed={() => void queryClient.invalidateQueries({ queryKey: hostObservationKey(id) })} onMinimal={() => setAsking('level')} />
        )
      })}

      {asking === 'block' && host?.protection && (
        <StartBlockingDialog
          host={{ id: host.id, name: host.name, protection: host.protection }}
          observation={data}
          followers={(overview?.hosts ?? []).filter((h) => h.protection?.source === 'default').length}
          onClose={() => setAsking(null)}
          onStarted={() => { setAsking(null); setStarted(true) }}
        />
      )}
      {asking === 'level' && host?.protection && overview && (
        <ChangeProtectionDialog
          hosts={[{ id: host.id, name: host.name, protection: host.protection }]}
          forAll={overview.default}
          onClose={() => setAsking(null)}
          onChanged={() => { setAsking(null); void refetch() }}
        />
      )}
    </div>
  )
}

function GroupSection({ verdict, groups, hostId, onAllowed, onMinimal }: { verdict: ObservationVerdict; groups: ObservationGroup[]; hostId: string; onAllowed: () => void; onMinimal: () => void }) {
  const { t } = useTranslation('protection')
  // What looks like an attack is there to be checked, not in the way.
  const [open, setOpen] = useState(verdict !== 'attack')
  const total = groups.reduce((n, g) => n + g.requests, 0)
  return (
    <Section
      title={t(`recorded.verdict.${verdict}`)}
      description={t(`recorded.verdictHint.${verdict}`)}
      action={
        <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="inline-flex items-center gap-1 rounded-control-sm px-2 py-1 text-sm font-semibold text-fg-muted hover:bg-hover">
          {t('recorded.requests', { count: total, formatted: total.toLocaleString() })}
          <IconChevronDown size={16} className={cx('transition-transform', open && 'rotate-180')} />
        </button>
      }
    >
      {open && (
        <ul className="flex flex-col divide-y divide-subtle">
          {groups.map((g) => <GroupRow key={`${g.log_id}`} group={g} hostId={hostId} onAllowed={onAllowed} onMinimal={onMinimal} />)}
        </ul>
      )}
    </Section>
  )
}

function GroupRow({ group: g, hostId, onAllowed, onMinimal }: { group: ObservationGroup; hostId: string; onAllowed: () => void; onMinimal: () => void }) {
  const { t } = useTranslation(['protection', 'common', 'waf'])
  const { can } = usePermissions()
  const allow = useMutation({ mutationFn: () => allowGroup(hostId, g.offer!, t('recorded.reasonStored')), onSuccess: onAllowed })
  const scope = g.offer && t(`recorded.scope.${g.offer.scope_type}`, { value: g.offer.scope_value })

  return (
    <li className={cx('flex flex-col gap-2 py-4 first:pt-0 last:pb-0', g.allowed && 'opacity-60')}>
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-center gap-1.5">
            {g.methods.slice(0, 3).map((m) => <Badge key={m} className="font-mono">{m}</Badge>)}
            <span className="min-w-0 font-mono text-sm break-all text-fg">{g.path || '/'}</span>
            {g.paths > 1 && <span className="text-caption text-fg-subtle">{t('recorded.morePaths', { count: g.paths - 1 })}</span>}
          </p>
          <p className="mt-1 text-sm text-fg-muted">
            {g.unreadable_body ? t('recorded.body') : g.rules.length > 0 && (
              <span title={g.rules.map((r) => `${r.rule_id} ${r.message}`).join('\n')}>
                {familyName(t, String(Math.floor(g.rules[0].rule_id / 1000)), g.rules[0].message)}
              </span>
            )}
            {g.target && <span className="text-fg-subtle"> ({g.target.replace(/^ARGS:/, '')})</span>}
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Link to={`/logs/waf-events?log=${g.log_id}&at=${encodeURIComponent(g.log_created_at)}`} className="rounded-control-sm px-2 py-1 text-sm font-semibold text-fg-muted hover:bg-hover">{t('recorded.example')}</Link>
          {g.allowed ? <Badge tone="success">{t('recorded.allowed')}</Badge>
            : g.unreadable_body ? <Button size="sm" onClick={onMinimal}>{t('recorded.toMinimal')}</Button>
              : g.offer && can('waf:write') && <Button size="sm" loading={allow.isPending} onClick={() => allow.mutate()} title={scope}>{t('recorded.allow')}</Button>}
        </div>
      </div>
      <p className="text-caption text-fg-subtle">
        {[
          t('recorded.requests', { count: g.requests, formatted: g.requests.toLocaleString() }),
          t('recorded.visitors', { count: g.clients }),
          t('recorded.onDays', { count: g.days }),
        ].join(' · ')}
        {g.reasons.length > 0 && <> — {g.reasons.map((r) => t(`recorded.reason.${r}`)).join(', ')}</>}
      </p>
      {!g.allowed && g.offer && g.verdict !== 'attack' && <p className="text-caption text-fg-subtle">{t('recorded.allowDoes', { count: g.offer.rule_ids.length, scope })}</p>}
      {g.unreadable_body && !g.allowed && <p className="text-caption text-fg-subtle">{t('recorded.bodyHint')}</p>}
      {allow.error && <ErrorBanner title={t('recorded.allowFailed')} detail={(allow.error as Error).message} onDismiss={() => allow.reset()} />}
    </li>
  )
}
