import { Fragment } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { exceptionsKey, isRemovable, removeException } from '../../api/exceptions'
import { usePermissions } from '../../hooks/usePermissions'
import type { Exception, ExceptionList } from '../../types/exception'
import { formatDateTime } from '../../utils/dateTime'
import { Badge, Button, buttonClasses, useConfirm } from '../ui'
import { exceptionKey } from './exceptionGroups'

const DATE = { year: 'numeric', month: 'short', day: 'numeric' } as const

/** One exception: what it lets past, where, why it was made, and the way to take it out. */
export function ExceptionRow({ exception: e, page, onFailed }: {
  exception: Exception
  page: string
  /** Shown by the page: a refused change may still be stored, and then this row is gone. */
  onFailed: (message: string) => void
}) {
  const { t, i18n } = useTranslation(['exceptions', 'common'])
  const { can, canArea } = usePermissions()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const rule = e.kind === 'waf_rule' || e.kind === 'exploit_rule'
  const remove = useMutation({
    mutationFn: () => removeException(e),
    onMutate: () => onFailed(''),
    onError: (err) => onFailed(err.message),
    onSuccess: () => {
      queryClient.setQueryData<ExceptionList>(exceptionsKey, (old) => old && { ...old, items: old.items.filter((x) => exceptionKey(x) !== exceptionKey(e)) })
    },
    onSettled: () => void queryClient.invalidateQueries(), // its own page shows it too
  })
  const mayRemove = isRemovable(e) && can(e.kind === 'trusted' ? 'settings:write' : e.kind === 'priority' ? 'proxy:write' : 'waf:write')
  const ask = async () => {
    if (await confirm(rule
      ? { title: t('confirm.rule', { id: e.rule_id ?? e.ref_name }), description: t('confirm.ruleHint'), confirmLabel: t('turnOn') }
      : { title: t('confirm.address', { value: e.value }), description: t('confirm.addressHint'), confirmLabel: t('remove'), tone: 'danger' })) remove.mutate()
  }
  const where = e.host_id || e.kind === 'trusted' ? undefined
    : e.kind === 'access_list' || e.kind === 'waf_rule' || e.kind === 'exploit_rule' || e.kind === 'exploit_paths' ? (e.hosts ? t('usedBy', { count: e.hosts }) : undefined)
      : e.hosts !== undefined ? t('follows', { count: e.hosts }) : t('allHosts')
  const scope = e.kind === 'waf_rule' && e.scope_type && e.scope_type !== 'host' ? t(`scope.${e.scope_type}`, { value: e.scope_value }) : e.kind === 'exploit_rule' && e.value ? t('scope.uri', { value: e.value }) : ''
  const who = e.by === 'system' ? t('byNPG') : e.by && e.at ? t('by', { name: e.by, date: formatDateTime(e.at, DATE, i18n.language) }) : e.at ? formatDateTime(e.at, DATE, i18n.language) : ''

  const notes = [
    e.host_id && (can('proxy:read') ? <Link to={`/proxy-hosts/${e.host_id}?tab=security`} className="hover:underline">{e.host}</Link> : e.host),
    where, e.reason, who,
  ].filter(Boolean)

  return (
    <li className="flex flex-col gap-2 py-3 first:pt-0 last:pb-0">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
            <span className={rule ? 'font-semibold text-fg' : 'font-mono font-semibold break-all text-fg'}>
              {e.kind === 'waf_rule' ? e.rule_id : e.kind === 'exploit_rule' ? e.ref_name : e.value}
            </span>
            {e.kind === 'waf_rule' && e.value && <span className="min-w-0 text-fg-muted">{e.value}</span>}
            {scope && <span className="break-all text-fg-muted">{scope}</span>}
            {!rule && e.ref_name && <span className="text-fg-muted">{e.ref_name}</span>}
            {e.unused && <Badge tone="warning" title={t(`unusedHint.${e.unused}`)}>{t(`unused.${e.unused}`)}</Badge>}
          </p>
          {notes.length > 0 && (
            <p className="mt-0.5 text-caption text-fg-subtle">
              {notes.map((note, i) => <Fragment key={i}>{i > 0 && ' · '}{note}</Fragment>)}
            </p>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {e.is_name && canArea('settings') && <Link to="/settings/dns-entries" className={buttonClasses({ variant: 'ghost', size: 'sm' })}>{t('state')}</Link>}
          {mayRemove
            ? <Button size="sm" loading={remove.isPending} onClick={() => void ask()}>{t(rule ? 'turnOn' : 'remove')}</Button>
            : page && <Link to={page} className={buttonClasses({ size: 'sm' })}>{t('open')}</Link>}
        </div>
      </div>
    </li>
  )
}
