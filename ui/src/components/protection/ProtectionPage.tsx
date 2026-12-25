import { useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { changeProtection } from '../../api/protection'
import { usePermissions } from '../../hooks/usePermissions'
import { useProtection } from '../../hooks/useProtection'
import { PROTECTION_FILTERS, type ChangeProtectionResponse, type HostProtection, type ProtectionKind, type ProtectionOverviewHost, type ProtectionState } from '../../types/protection'
import { Button, Checkbox, DataTable, EmptyState, ErrorBanner, IconChevronRight, IconShield, Notice, PageHeader, SearchInput, Section, Select, Skeleton, buttonClasses, cx } from '../ui'
import { ChangeProtectionDialog } from './ChangeProtectionDialog'
import { ProtectionBadge } from './ProtectionBadge'
import { customValues, protectionFilterText } from './protectionText'

/** Set once the offer to log on all hosts was closed: it is made once. */
const OFFER_DECLINED = 'npg_protection_offer_declined'

/** The protections with a default for all hosts, and where it is set. */
const DEFAULTS = [
  { kind: 'country', to: '/waf/global-geo' },
  { kind: 'cloud', to: '/waf/global-cloud' },
  { kind: 'bots', to: '/waf/global-bot-filter' },
  { kind: 'rate_limit', to: '/waf/global-rate-limit' },
  { kind: 'headers', to: '/waf/global-security-headers' },
] as const

const COLUMNS: { kind: ProtectionKind; tab: 'security' | 'protection' }[] = [
  { kind: 'country', tab: 'security' },
  { kind: 'cloud', tab: 'security' },
  { kind: 'bots', tab: 'security' },
  { kind: 'rate_limit', tab: 'protection' },
  { kind: 'headers', tab: 'protection' },
  { kind: 'fail2ban', tab: 'protection' },
  { kind: 'sign_in', tab: 'security' },
  { kind: 'access_list', tab: 'security' },
]

const matches = (p: HostProtection | undefined, filter: string) => !filter || (!!p && (p.level === filter || (filter !== 'off' && p.waf === filter)))

/**
 * What every site is protected with, on one page: which sites follow the
 * defaults, which do not, and one change for as many as are ticked.
 */
export function ProtectionPage() {
  const { t } = useTranslation(['protection', 'common'])
  const queryClient = useQueryClient()
  const { can } = usePermissions()
  const mayChange = can('proxy:write')
  const [params, setParams] = useSearchParams()
  const filter = params.get('protection') ?? ''
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set())
  const [changing, setChanging] = useState<ProtectionOverviewHost[] | null>(null)
  const [last, setLast] = useState<ChangeProtectionResponse | null>(null)
  /** Hosts an undo left alone, because somebody has changed them since. */
  const [kept, setKept] = useState<ChangeProtectionResponse['skipped']>([])
  const [declined, setDeclined] = useState(() => localStorage.getItem(OFFER_DECLINED) === '1')

  const { data, error, refetch } = useProtection(60_000)
  const undo = useMutation({
    mutationFn: (result: ChangeProtectionResponse) =>
      changeProtection({
        values: Object.fromEntries(result.changes.map((c) => [c.id, c.stored])),
        expected: Object.fromEntries(result.changes.map((c) => [c.id, c.written])),
      }),
    onSuccess: (result) => {
      setLast(null)
      setKept(result.skipped.filter((s) => s.reason === 'changed'))
    },
    onSettled: () => void queryClient.invalidateQueries(), // many pages show it
  })

  const hosts = useMemo(() => data?.hosts ?? [], [data])
  const web = hosts.filter((h) => h.protection)
  const shown = hosts.filter((h) => matches(h.protection, filter) && h.name.toLowerCase().includes(search.trim().toLowerCase()))
  const tickable = shown.filter((h) => h.protection)
  const ticked = web.filter((h) => selected.has(h.id))
  const allTicked = tickable.length > 0 && tickable.every((h) => selected.has(h.id))

  const tick = (list: ProtectionOverviewHost[], on: boolean) => {
    const next = new Set(selected)
    for (const h of list) {
      if (on) next.add(h.id)
      else next.delete(h.id)
    }
    setSelected(next)
  }
  const setFilter = (value: string) => {
    const next = new URLSearchParams(params)
    if (value) next.set('protection', value)
    else next.delete('protection')
    setParams(next, { replace: true })
  }

  return (
    <div className="space-y-6">
      <PageHeader title={t('page.title')} description={t('page.description')} />
      {error && <ErrorBanner title={t('common:messages.loadingError')} detail={(error as Error).message} onRetry={() => void refetch()} />}
      {last && (
        <Notice
          tone="success"
          action={
            <span className="flex gap-2">
              <Button size="sm" loading={undo.isPending} onClick={() => undo.mutate(last)}>{t('page.undo')}</Button>
              <Button size="sm" variant="ghost" onClick={() => setLast(null)}>{t('common:buttons.close')}</Button>
            </span>
          }
        >
          {t('page.changed', { count: last.changes.length })}
          {last.skipped.some((s) => s.reason === 'changed') && <> {t('page.skippedChanged', { count: last.skipped.filter((s) => s.reason === 'changed').length })}</>}
        </Notice>
      )}
      {kept.length > 0 && (
        <Notice tone="warning" action={<Button size="sm" variant="ghost" onClick={() => setKept([])}>{t('common:buttons.close')}</Button>}>
          {t('page.skippedChanged', { count: kept.length })} {kept.map((s) => s.name).join(', ')}
        </Notice>
      )}
      {undo.error && <ErrorBanner title={t('page.undoFailed')} detail={(undo.error as Error).message} onDismiss={() => undo.reset()} />}

      {data?.default?.waf === 'off' && web.length > 0 && can('waf:write') && !declined && (
        <Notice
          tone="info"
          action={
            <span className="flex gap-2">
              <Link to="/waf/global-waf" className={buttonClasses({ size: 'sm' })}>{t('page.offerOpen')}</Link>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  localStorage.setItem(OFFER_DECLINED, '1')
                  setDeclined(true)
                }}
              >
                {t('common:buttons.close')}
              </Button>
            </span>
          }
        >
          {t('page.offer')}
        </Notice>
      )}

      {!error && !data && <Skeleton className="h-40" />}
      {data?.default && data.defaults && (
        <Section title={t('page.defaults')} description={t('page.defaultsHint')} variant="rows">
          <ul className="flex flex-col divide-y divide-subtle">
            <DefaultRow to="/waf/global-waf" label={t('kind.attacks')} value={<ProtectionBadge protection={data.default} />} usage={wafUsage(web, t)} />
            {DEFAULTS.map(({ kind, to }) => (
              <DefaultRow key={kind} to={to} label={t(`kind.${kind}`)} value={t(data.defaults?.[kind] ? 'common:status.on' : 'common:status.off')} on={data.defaults?.[kind]} usage={usage(web, kind, t)} />
            ))}
          </ul>
        </Section>
      )}

      <Section title={t('page.hosts')} description={t('page.hostsHint')}>
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <SearchInput value={search} onChange={(e) => setSearch(e.target.value)} placeholder={t('page.search')} aria-label={t('page.search')} className="min-w-48 flex-1" />
          <div className="w-40 max-sm:w-full"><Select value={filter} onChange={(e) => setFilter(e.target.value)} aria-label={t('page.filter')}>
            <option value="">{t('page.all')}</option>
            {PROTECTION_FILTERS.map((f) => <option key={f} value={f}>{protectionFilterText(t, f)}</option>)}
          </Select></div>
        </div>
        {data && hosts.length === 0 && <EmptyState icon={<IconShield />} title={t('page.noHosts')} />}
        {data && hosts.length > 0 && shown.length === 0 && <p className="py-6 text-center text-sm text-fg-subtle">{t('page.noMatch')}</p>}
        {shown.length > 0 && (
          <DataTable>
            <thead>
              <tr>
                {mayChange && (
                  <th className="w-8">
                    <Checkbox checked={allTicked} onChange={() => tick(tickable, !allTicked)} aria-label={t('page.tickAll')} />
                  </th>
                )}
                <th>{t('page.host')}</th>
                <th>{t('kind.attacks')}</th>
                {COLUMNS.map(({ kind }) => <th key={kind} className="whitespace-nowrap max-lg:hidden">{t(`short.${kind}`)}</th>)}
              </tr>
            </thead>
            <tbody>
              {shown.map((h) => (
                <tr key={h.id} className={cx(!h.enabled && 'text-fg-subtle')}>
                  {mayChange && (
                    <td>
                      {h.protection && <Checkbox checked={selected.has(h.id)} onChange={(e) => tick([h], e.target.checked)} aria-label={t('page.tick', { name: h.name })} />}
                    </td>
                  )}
                  <td className="max-w-64">
                    <Link to={`/proxy-hosts/${h.id}?tab=${h.protection ? 'security' : 'basic'}`} className="block truncate font-medium hover:underline" title={h.name}>{h.name}</Link>
                    {!h.enabled && <span className="text-caption">{t('page.hostOff')}</span>}
                    {h.states && <span className="block text-caption text-fg-subtle lg:hidden">{COLUMNS.filter(({ kind }) => isOn(h.states?.[kind])).map(({ kind }) => t(`short.${kind}`)).join(' · ')}</span>}
                  </td>
                  <td>
                    {h.protection ? (
                      <span className="flex flex-col items-start gap-0.5">
                        <ProtectionBadge protection={h.protection} />
                        <span className="text-caption text-fg-subtle">{[t(h.protection.source === 'default' ? 'page.follows' : 'page.own'), customValues(t, h.protection)].filter(Boolean).join(' · ')}</span>
                        {h.enabled && h.config_status === 'error' && <span className="text-caption font-medium text-danger" title={t('page.notApplied')}>{t('page.notAppliedShort')}</span>}
                      </span>
                    ) : (
                      <span className="text-caption text-fg-subtle">{t('page.bansOnly')}</span>
                    )}
                  </td>
                  {COLUMNS.map(({ kind, tab }) => (
                    <td key={kind} className="text-caption max-lg:hidden">
                      {h.states && <Link to={`/proxy-hosts/${h.id}?tab=${tab}`} title={t(`state.${h.states[kind]}`)} className="hover:underline"><State value={h.states[kind]} /></Link>}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </DataTable>
        )}
      </Section>

      {ticked.length > 0 && (
        <div className="surface-raised sticky bottom-4 z-10 flex flex-wrap items-center justify-between gap-3 rounded-section bg-surface px-5 py-3">
          <p className="text-sm font-semibold text-fg">{t('page.ticked', { count: ticked.length })}</p>
          <div className="flex gap-2">
            <Button variant="ghost" onClick={() => setSelected(new Set())}>{t('page.untick')}</Button>
            <Button variant="primary" onClick={() => setChanging(ticked)}>{t('page.change')}</Button>
          </div>
        </div>
      )}

      {changing && data && (
        <ChangeProtectionDialog
          hosts={changing.flatMap((h) => (h.protection ? [{ id: h.id, name: h.name, protection: h.protection }] : []))}
          forAll={data.default}
          onClose={() => setChanging(null)}
          onChanged={(result) => {
            setChanging(null)
            setSelected(new Set())
            setLast(result)
            setKept([])
          }}
        />
      )}
    </div>
  )
}

type T = TFunction<readonly ['protection', 'common']>

const isOn = (state?: ProtectionState) => state === 'on' || state === 'default_on'

function State({ value }: { value: ProtectionState }) {
  const { t } = useTranslation(['protection', 'common'])
  if (value === 'default') return <span className="text-fg-subtle">{t('state.default')}</span>
  if (value === 'default_off') return <span aria-label={t('state.default_off')} className="text-fg-subtle">–</span>
  if (value === 'off') return <span className="text-fg-subtle">{t('common:status.off')}</span>
  return <span className={value === 'on' ? 'font-semibold text-fg' : 'text-fg-muted'}>{t('common:status.on')}</span>
}

function DefaultRow({ to, label, value, usage: count, on }: { to: string; label: string; value: React.ReactNode; usage: string; on?: boolean }) {
  return (
    <li>
      <Link to={to} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-5 py-3 transition-[background-color] hover:bg-hover">
        <span className="min-w-36 flex-1 text-sm font-semibold text-fg">{label}</span>
        <span className={cx('text-sm', on ? 'font-semibold text-fg' : 'text-fg-muted')}>{value}</span>
        <span className="w-full text-caption text-fg-subtle tabular-nums sm:w-56 sm:text-end">{count}</span>
        <IconChevronRight size={16} className="text-fg-subtle max-sm:hidden" />
      </Link>
    </li>
  )
}

/** "57 follow · 2 on their own · 1 off" */
function usage(hosts: ProtectionOverviewHost[], kind: ProtectionKind, t: T): string {
  const count = (test: (s: ProtectionState) => boolean) => hosts.filter((h) => h.states && test(h.states[kind])).length
  return counts(count((s) => s === 'default_on' || s === 'default_off'), count((s) => s === 'on'), count((s) => s === 'off'), t)
}

function wafUsage(hosts: ProtectionOverviewHost[], t: T): string {
  const follow = hosts.filter((h) => h.protection?.source === 'default').length
  return counts(follow, hosts.length - follow, 0, t)
}

function counts(follow: number, own: number, off: number, t: T): string {
  return [t('page.usage.follow', { count: follow }), own > 0 && t('page.usage.own', { count: own }), off > 0 && t('page.usage.off', { count: off })].filter(Boolean).join(' · ')
}
