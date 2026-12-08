import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { BAN_DURATIONS } from './banDurations'
import { HelpTip } from '../common/HelpTip'
import { useDiscardGuard } from '../../hooks/useDiscardGuard'
import { Button, Field, Input, ModalBody, ModalFooter, ModalHeader, ModalShell, Notice, Select } from '../ui'

interface NewBan {
  ip_address: string
  reason: string
  ban_time: number
  proxy_host_id: string
}

interface ProxyHost {
  id: string
  domain_names: string[]
}

interface AddBanModalProps {
  newBan: NewBan
  proxyHosts: ProxyHost[]
  /** The last attempt's failure, or null. */
  error: Error | null
  isPending: boolean
  onChange: (next: NewBan) => void
  onClose: () => void
  onSubmit: (e: React.FormEvent) => void
}

export function AddBanModal({ newBan, proxyHosts, error, isPending, onChange, onClose, onSubmit }: AddBanModalProps) {
  const { t } = useTranslation(['waf', 'common'])
  const titleId = useId()
  // Esc and × ask before throwing typed input away; Cancel stays a plain close.
  const requestClose = useDiscardGuard(
    JSON.stringify(newBan),
    onClose,
    { title: t('bannedIp.modal.discardConfirm'), confirmLabel: t('bannedIp.modal.discard') },
    isPending,
  )

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} labelledById={titleId} panelClassName="max-w-md">
      <ModalHeader
        titleId={titleId}
        title={t('bannedIp.modal.title')}
        onClose={requestClose}
        closeLabel={t('common:buttons.close')}
      />
      <form onSubmit={onSubmit}>
        <ModalBody variant="surface">
          <Field
            label={
              <span className="inline-flex items-center">
                {t('bannedIp.modal.ipLabel')}
                <HelpTip contentKey="help.bannedIp.ip" ns="waf" />
              </span>
            }
          >
            <Input
              type="text"
              value={newBan.ip_address}
              onChange={(e) => onChange({ ...newBan, ip_address: e.target.value })}
              placeholder={t('bannedIp.modal.ipPlaceholder')}
              className="font-mono"
              required
            />
          </Field>
          <Field label={t('bannedIp.modal.hostLabel')} hint={t('bannedIp.modal.hostHint')}>
            <Select
              value={newBan.proxy_host_id}
              onChange={(e) => onChange({ ...newBan, proxy_host_id: e.target.value })}
            >
              <option value="">{t('bannedIp.modal.globalBan')}</option>
              {proxyHosts.map((host) => (
                <option key={host.id} value={host.id}>
                  {host.domain_names[0]}
                </option>
              ))}
            </Select>
          </Field>
          <Field
            label={
              <span className="inline-flex items-center">
                {t('bannedIp.modal.reasonLabel')}
                <HelpTip contentKey="help.bannedIp.reason" ns="waf" />
              </span>
            }
          >
            <Input
              type="text"
              value={newBan.reason}
              onChange={(e) => onChange({ ...newBan, reason: e.target.value })}
              placeholder={t('bannedIp.modal.reasonPlaceholder')}
            />
          </Field>
          <Field
            label={
              <span className="inline-flex items-center">
                {t('bannedIp.modal.durationLabel')}
                <HelpTip contentKey="help.bannedIp.duration" ns="waf" />
              </span>
            }
          >
            <Select
              value={newBan.ban_time}
              onChange={(e) => onChange({ ...newBan, ban_time: parseInt(e.target.value) })}
            >
              {BAN_DURATIONS.map((d) => (
                <option key={d.key} value={d.seconds}>
                  {t(`bannedIp.durations.${d.key}`)}
                </option>
              ))}
            </Select>
          </Field>
          {error && (
            <Notice tone="danger" role="alert">
              <p className="font-semibold">{t('bannedIp.messages.saveFailed')}</p>
              {error.message && <p className="mt-0.5 text-caption break-all">{error.message}</p>}
            </Notice>
          )}
        </ModalBody>
        <ModalFooter>
          <Button onClick={onClose}>{t('bannedIp.actions.cancel')}</Button>
          <Button type="submit" variant="primary" loading={isPending}>
            {t('bannedIp.actions.ban')}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>
  )
}
