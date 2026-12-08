import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { updateBanDuration } from '../../api/banned-ips'
import { BAN_DURATIONS } from './banDurations'
import { usePermissions } from '../../hooks/usePermissions'
import { Button, Select } from '../ui'

/**
 * Changes how long a ban still has to run, from the ban's own detail view.
 *
 * Before this, changing a duration meant unbanning and banning again, which
 * loses the ban's history. The new duration counts from NOW rather than from
 * when the ban started: "give this one another day" is what operators actually
 * do, and re-dating from the original start would silently expire a ban whose
 * window has already passed. (#252)
 */
export function BanDurationEditor({ banId, isPermanent }: { banId: string; isPermanent: boolean }) {
  const { t } = useTranslation(['waf', 'common'])
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const [seconds, setSeconds] = useState<number>(86400)
  const [error, setError] = useState('')
  const canWrite = usePermissions().can('waf:write')

  const save = useMutation({
    mutationFn: () => updateBanDuration(banId, seconds),
    onSuccess: () => {
      setOpen(false)
      setError('')
      // Both the list and this IP's own panels read the expiry. The list's key
      // is 'banned-ips'; this used to invalidate 'bannedIPs', so the list and
      // the open detail kept the old expiry until the next minute's refetch.
      queryClient.invalidateQueries({ queryKey: ['banned-ips'] })
      queryClient.invalidateQueries({ queryKey: ['ip-ban-history'] })
      queryClient.invalidateQueries({ queryKey: ['banned-ip-stats'] })
    },
    onError: (e: unknown) => setError(e instanceof Error ? e.message : t('bannedIp.duration.saveFailed')),
  })

  if (!open) {
    return (
      <Button
        size="sm"
        variant="ghost"
        onClick={() => setOpen(true)}
        disabled={!canWrite}
        title={canWrite ? undefined : t('common:noPermission')}
      >
        {isPermanent ? t('bannedIp.duration.editPermanent') : t('bannedIp.duration.edit')}
      </Button>
    )
  }

  return (
    <span className="flex w-full flex-wrap items-center gap-2">
      <span className="inline-block w-36">
        <Select size="sm" aria-label={t('bannedIp.modal.durationLabel')} value={seconds} onChange={(e) => setSeconds(parseInt(e.target.value))}>
          {BAN_DURATIONS.map((d) => (
            <option key={d.key} value={d.seconds}>
              {t(`bannedIp.durations.${d.key}`)}
            </option>
          ))}
        </Select>
      </span>
      <Button size="sm" variant="primary" loading={save.isPending} onClick={() => save.mutate()}>
        {t('common:buttons.save')}
      </Button>
      <Button
        size="sm"
        variant="ghost"
        onClick={() => {
          setOpen(false)
          setError('')
        }}
      >
        {t('common:buttons.cancel')}
      </Button>
      <span className="w-full text-caption text-fg-subtle">{t('bannedIp.duration.fromNowHint')}</span>
      {error && (
        <span role="alert" className="w-full text-caption text-danger">
          {error}
        </span>
      )}
    </span>
  )
}
