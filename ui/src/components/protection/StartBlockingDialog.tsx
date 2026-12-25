import { useId, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { ApiError } from '../../api/client'
import { updateGlobalWAF } from '../../api/global-waf'
import { changeProtection } from '../../api/protection'
import { usePermissions } from '../../hooks/usePermissions'
import type { HostObservation } from '../../types/observation'
import type { HostProtection } from '../../types/protection'
import { Button, ErrorBanner, ModalBody, ModalFooter, ModalHeader, ModalShell, Notice, RadioCard } from '../ui'

interface StartBlockingDialogProps {
  host: { id: string; name: string; protection: HostProtection }
  observation?: HostObservation
  /** How many hosts follow the default for all hosts. */
  followers: number
  onClose: () => void
  onStarted: () => void
}

/** The last question before a host blocks: what else starts with it. */
export function StartBlockingDialog({ host, observation, followers, onClose, onStarted }: StartBlockingDialogProps) {
  const { t } = useTranslation(['protection', 'common'])
  const queryClient = useQueryClient()
  const { can } = usePermissions()
  const titleId = useId()
  const follows = host.protection.source === 'default' && followers > 1
  const [all, setAll] = useState(false)
  const start = useMutation({
    mutationFn: async () => {
      if (all) await updateGlobalWAF({ mode: 'blocking' })
      else await changeProtection({ host_ids: [host.id], waf: 'blocking' })
    },
    onSuccess: onStarted,
    onSettled: () => void queryClient.invalidateQueries(), // many pages show it
  })
  const ban = observation?.auto_ban
  const error = start.error

  return (
    <ModalShell isOpen onClose={onClose} closeOnBackdrop={false} labelledById={titleId} bodyScroll panelClassName="max-w-lg">
      <ModalHeader titleId={titleId} title={t('block.title', { name: host.name })} onClose={onClose} closeLabel={t('common:buttons.close')} />
      <ModalBody>
        <p className="px-1 text-sm text-fg-muted">{t('block.intro')}</p>
        {follows && (
          <div role="radiogroup" aria-labelledby={titleId} className="flex flex-col gap-2">
            <RadioCard name="who" checked={!all} onChange={() => setAll(false)} title={t('block.onlyThis')} description={t('block.onlyThisHint')} />
            <RadioCard
              name="who"
              checked={all}
              disabled={!can('waf:write')}
              onChange={() => setAll(true)}
              title={t('block.all', { count: followers })}
              description={t(can('waf:write') ? 'block.allHint' : 'common:noPermission')}
            />
          </div>
        )}
        {observation?.one_address && <Notice tone="warning">{t('block.oneAddress', { ip: observation.one_address })}</Notice>}
        {ban && (
          <Notice tone={ban.addresses > 0 ? 'warning' : 'info'}>
            {ban.addresses > 0 ? t('block.autoBan', { count: ban.addresses }) : t('block.autoBanNone')}
            {ban.from_home && <> {t('block.autoBanHome')}</>}
          </Notice>
        )}
        {observation?.auto_ban_hidden && <Notice tone="info">{t('block.autoBanHidden')}</Notice>}
        {observation?.fail2ban && <Notice tone="info">{t('block.fail2ban')}</Notice>}
        {error && (
          <ErrorBanner
            title={error instanceof ApiError && error.code === 'nginx_refused' ? t('change.refused') : error instanceof ApiError && error.status === 409 ? t('change.notLoaded') : t('change.failed')}
            detail={(error instanceof ApiError && error.details) || error.message}
          />
        )}
      </ModalBody>
      <ModalFooter>
        <Button onClick={onClose}>{t('common:buttons.cancel')}</Button>
        <Button variant="primary" loading={start.isPending} onClick={() => start.mutate()}>{t('block.start')}</Button>
      </ModalFooter>
    </ModalShell>
  )
}
