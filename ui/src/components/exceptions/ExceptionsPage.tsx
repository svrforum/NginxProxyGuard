import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { exceptionsKey, fetchExceptions } from '../../api/exceptions'
import { usePermissions } from '../../hooks/usePermissions'
import { Button, Checkbox, EmptyState, ErrorBanner, IconAccess, IconPlus, Notice, PageHeader, SearchInput, Section, SegmentedControl, Skeleton } from '../ui'
import { AllowAddressDialog } from './AllowAddressDialog'
import { ExceptionRow } from './ExceptionRow'
import { EXCEPTION_GROUPS, exceptionKey, exceptionWords, type ExceptionSide } from './exceptionGroups'

/**
 * Everything that is let past a protection, read from the lists that hold it.
 * Nothing is stored here: a row is taken out of its own list, or its own page
 * is one click away.
 */
export function ExceptionsPage() {
  const { t } = useTranslation(['exceptions', 'common'])
  const { can } = usePermissions()
  const [params, setParams] = useSearchParams()
  const side: ExceptionSide = params.get('show') === 'requests' ? 'requests' : 'visitors'
  const [search, setSearch] = useState('')
  const [onlyUnused, setOnlyUnused] = useState(false)
  const [adding, setAdding] = useState(false)
  const [failed, setFailed] = useState('')
  const { data, error, refetch } = useQuery({ queryKey: exceptionsKey, queryFn: fetchExceptions, staleTime: 0 })

  const words = search.trim().toLowerCase()
  const shown = (data?.items ?? []).filter((e) => (!onlyUnused || e.unused) && (!words || exceptionWords(e).includes(words)))
  const groups = EXCEPTION_GROUPS.map((g) => ({ ...g, items: shown.filter(g.has) })).filter((g) => g.items.length > 0)
  const count = (which: ExceptionSide) => groups.filter((g) => g.side === which).reduce((n, g) => n + g.items.length, 0)
  const here = groups.filter((g) => g.side === side)
  const mayAdd = can('settings:write') || can('proxy:write')

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('title')}
        description={t('description')}
        actions={mayAdd && <Button variant="primary" leadingIcon={<IconPlus />} onClick={() => setAdding(true)}>{t('add')}</Button>}
      />
      {error && <ErrorBanner title={t('common:messages.loadingError')} detail={(error as Error).message} onRetry={() => void refetch()} />}
      {failed && <ErrorBanner title={t('removeFailed')} detail={failed} onDismiss={() => setFailed('')} />}
      {!data && !error && <Skeleton className="h-40" />}

      {data && (
        <>
          <div className="flex flex-wrap items-center gap-3">
            <SegmentedControl
              aria-label={t('which')}
              value={side}
              onChange={(value) => setParams(value === 'requests' ? { show: value } : {}, { replace: true })}
              options={(['visitors', 'requests'] as const).map((value) => ({ value, label: `${t(value)} ${count(value)}` }))}
            />
            <SearchInput
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onClear={() => setSearch('')}
              clearLabel={t('common:buttons.clear')}
              placeholder={t('search')}
              aria-label={t('search')}
              className="min-w-56 flex-1"
            />
            <Checkbox checked={onlyUnused} onChange={(e) => setOnlyUnused(e.target.checked)} label={t('onlyUnused')} />
          </div>

          {here.length === 0 && (
            words || onlyUnused
              ? <p className="py-6 text-center text-sm text-fg-subtle">{t('noMatch')}</p>
              : <EmptyState icon={<IconAccess />} title={t(`none.${side}`)} description={Object.keys(data.hidden).length === 0 ? t(`noneHint.${side}`) : undefined} />
          )}
          {here.map((g) => {
            const skipsWAF = g.key === 'trusted_ip' && data.trusted_skip_waf
            const keeps = t(`group.${g.key}.${skipsWAF ? 'keepsNoWaf' : 'keeps'}`, { defaultValue: '' })
            return (
              <Section
                key={g.key}
                title={t(`group.${g.key}.title`)}
                description={<>{t(`group.${g.key}.skips`)}{skipsWAF && ` ${t('skipsToo')}`}{keeps && <><br />{keeps}</>}</>}
              >
                <ul className="flex flex-col divide-y divide-subtle">
                  {g.items.map((e) => <ExceptionRow key={exceptionKey(e)} exception={e} page={g.page(e)} onFailed={setFailed} />)}
                </ul>
              </Section>
            )
          })}
          {Object.entries(data.hidden).map(([permission, n]) => <Notice key={permission}>{t('hidden', { permission, count: n })}</Notice>)}
        </>
      )}
      {adding && <AllowAddressDialog onClose={() => setAdding(false)} />}
    </div>
  )
}
