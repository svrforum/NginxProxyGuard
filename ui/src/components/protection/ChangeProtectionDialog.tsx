import { useId, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { ApiError } from '../../api/client'
import { changeProtection } from '../../api/protection'
import type { ChangeProtectionRequest, ChangeProtectionResponse, HostProtection, ProtectionChange, ProtectionNote } from '../../types/protection'
import { Button, Checkbox, ErrorBanner, ModalBody, ModalFooter, ModalHeader, ModalShell, Notice, RadioCard, SegmentedControl, Skeleton } from '../ui'
import { protectionText } from './protectionText'

type Level = NonNullable<ChangeProtectionRequest['level']>
const LEVELS: Level[] = ['off', 'minimal', 'normal', 'strong']

interface ChangeProtectionDialogProps {
  hosts: { id: string; name: string; protection: HostProtection }[]
  /** The attack check of a host that follows the default for all hosts. */
  forAll?: HostProtection
  onClose: () => void
  onChanged: (result: ChangeProtectionResponse) => void
}

/** One dialog for one host and for sixty: the choice, what it changes, and who it would surprise. */
export function ChangeProtectionDialog({ hosts, forAll, onClose, onChanged }: ChangeProtectionDialogProps) {
  const { t } = useTranslation(['protection', 'common'])
  const queryClient = useQueryClient()
  const titleId = useId()
  const only = hosts.length === 1 ? hosts[0].protection : undefined
  const [choice, setChoice] = useState<'default' | Level>(
    !only ? 'normal' : only.source === 'default' || only.level === 'default' ? 'default' : only.level === 'custom' ? 'normal' : only.level,
  )
  // Empty leaves it to NPG: a host that blocks now goes on blocking unless the
  // level is stricter, and every other host only logs at first.
  const [waf, setWaf] = useState<'' | 'log_only' | 'blocking'>('')
  const [exploitsToo, setExploitsToo] = useState(true)
  const [left, setLeft] = useState<ReadonlySet<string>>(new Set())

  const ids = hosts.map((h) => h.id).filter((id) => !left.has(id))
  const withWaf = choice === 'normal' || choice === 'strong'
  const request: ChangeProtectionRequest = {
    host_ids: ids,
    ...(choice === 'default' ? { use_default: true, block_exploits: exploitsToo } : { level: choice, ...(withWaf && waf && { waf }) }),
  }
  const { data: preview, isFetching, error: previewError, refetch } = useQuery({
    queryKey: ['protection-preview', request],
    queryFn: () => changeProtection({ ...request, dry_run: true }),
    enabled: ids.length > 0,
    placeholderData: (previous) => previous,
    staleTime: 0,
    gcTime: 0,
    retry: false,
  })
  const apply = useMutation({
    mutationFn: () => changeProtection(request),
    onSuccess: onChanged,
    onSettled: () => void queryClient.invalidateQueries(), // many pages show it
  })

  const changes = ids.length > 0 ? (preview?.changes ?? []) : []
  const noted = (note: ProtectionNote) => changes.filter((c) => c.notes?.includes(note))
  const leaveOut = (list: ProtectionChange[]) => setLeft(new Set([...left, ...list.map((c) => c.id)]))
  // What the WAF would do, for the switch that is shown as chosen.
  const states = changes.length > 0 ? changes.map((c) => c.after.waf) : hosts.map((h) => h.protection.waf)
  const effective = waf || (states.every((s) => s === 'blocking') ? 'blocking' : 'log_only')
  const error = apply.error

  return (
    <ModalShell isOpen onClose={onClose} closeOnBackdrop={false} labelledById={titleId} bodyScroll panelClassName="max-w-xl">
      <ModalHeader
        titleId={titleId}
        title={hosts.length === 1 ? t('change.titleOne', { name: hosts[0].name }) : t('change.titleMany', { count: hosts.length })}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      />
      <ModalBody>
        <div role="radiogroup" aria-labelledby={titleId} className="flex flex-col gap-2">
          <RadioCard
            name="protection"
            checked={choice === 'default'}
            onChange={() => setChoice('default')}
            title={t('change.default')}
            description={forAll && t('change.defaultNow', { value: protectionText(t, { ...forAll, block_exploits: true }) })}
          />
          {LEVELS.map((level) => (
            <RadioCard
              key={level}
              name="protection"
              checked={choice === level}
              onChange={() => setChoice(level)}
              title={
                <span className="inline-flex flex-wrap items-baseline gap-x-2">
                  {t(`level.${level}.name`)}
                  {level === 'normal' && <span className="text-caption font-medium text-accent">{t('change.recommended')}</span>}
                </span>
              }
              description={t(`level.${level}.description`)}
            />
          ))}
        </div>

        {withWaf && (
          <div className="flex flex-col gap-1.5 px-1">
            <SegmentedControl
              aria-label={t('change.waf')}
              options={[{ value: 'log_only', label: t('change.logFirst') }, { value: 'blocking', label: t('change.blockNow') }]}
              value={effective}
              onChange={setWaf}
            />
            <p className="text-caption text-fg-subtle">{t(effective === 'blocking' ? 'change.blockNowHint' : 'change.logFirstHint')}</p>
          </div>
        )}
        {choice === 'default' && noted('exploits_stay_off').length + changes.filter((c) => !c.before.block_exploits && c.after.block_exploits).length > 0 && (
          <Checkbox checked={exploitsToo} onChange={(e) => setExploitsToo(e.target.checked)} label={t('change.exploitsToo')} />
        )}

        <div aria-live="polite" className="surface flex flex-col gap-3 rounded-section bg-surface p-4 text-sm">
          {previewError ? (
            <ErrorBanner title={t('change.previewFailed')} detail={(previewError as Error).message} onRetry={() => void refetch()} />
          ) : !preview && isFetching ? (
            <Skeleton className="h-10" />
          ) : changes.length === 0 ? (
            <p className="text-fg-muted">{t('change.nothing')}</p>
          ) : (
            <>
              <ul className="flex flex-col gap-1">
                {groupChanges(changes, (p) => protectionText(t, p)).map(({ text, list }) => (
                  <li key={text} className="flex flex-wrap items-baseline justify-between gap-x-3" title={list.map((c) => c.name).join(', ')}>
                    <span className="text-fg">{text}</span>
                    <span className="text-caption text-fg-subtle tabular-nums">{hosts.length === 1 ? '' : t('change.hosts', { count: list.length })}</span>
                  </li>
                ))}
              </ul>
              {(['stops_blocking', 'blocks_unseen', 'exploits_off', 'holds_uploads'] as const).map((note) => {
                const list = noted(note)
                if (list.length === 0) return null
                return (
                  <Notice
                    key={note}
                    tone="warning"
                    action={hosts.length > 1 && list.length < ids.length ? <Button size="sm" onClick={() => leaveOut(list)}>{t('change.leaveOut', { count: list.length })}</Button> : undefined}
                  >
                    <p className="font-medium">{hosts.length === 1 ? t(`noteOne.${note}`) : t(`note.${note}`, { count: list.length })}</p>
                    {hosts.length > 1 && <p className="mt-0.5 text-caption break-words">{names(list, t)}</p>}
                  </Notice>
                )
              })}
              {noted('exploits_stay_off').length > 0 && <p className="text-caption text-fg-subtle">{hosts.length === 1 ? t('noteOne.exploits_stay_off') : t('note.exploits_stay_off', { count: noted('exploits_stay_off').length })}</p>}
            </>
          )}
        </div>

        {error && (
          <ErrorBanner
            title={
              error instanceof ApiError && error.code === 'nginx_refused' ? t('change.refused')
                : error instanceof ApiError && error.status === 409 ? t('change.notLoaded')
                  : t('change.failed')
            }
            detail={(error instanceof ApiError && error.details) || error.message}
          />
        )}
      </ModalBody>
      <ModalFooter>
        <Button onClick={onClose}>{t('common:buttons.cancel')}</Button>
        <Button variant="primary" loading={apply.isPending} disabled={changes.length === 0 || isFetching} onClick={() => apply.mutate()}>
          {hosts.length === 1 ? t('change.apply') : t('change.applyMany', { count: changes.length })}
        </Button>
      </ModalFooter>
    </ModalShell>
  )
}

/** The changes that read the same, the largest group first. */
function groupChanges(changes: ProtectionChange[], text: (p: HostProtection) => string) {
  const groups = new Map<string, ProtectionChange[]>()
  for (const change of changes) {
    const key = `${text(change.before)} → ${text(change.after)}`
    groups.set(key, [...(groups.get(key) ?? []), change])
  }
  return [...groups].map(([key, list]) => ({ text: key, list })).sort((a, b) => b.list.length - a.list.length)
}

/** Up to eight names, then how many more. */
function names(list: ProtectionChange[], t: (key: string, options: { count: number }) => string) {
  const shown = list.slice(0, 8).map((c) => c.name).join(', ')
  return list.length > 8 ? `${shown} ${t('change.more', { count: list.length - 8 })}` : shown
}
