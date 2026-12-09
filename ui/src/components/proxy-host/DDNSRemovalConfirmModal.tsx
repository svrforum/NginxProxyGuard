import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ModalShell } from '../common/ModalShell'
import { Button, ModalBody, ModalFooter, ModalHeader, Notice } from '../ui'
import { OptionCheckbox } from './OptionCheckbox'

interface DDNSRemovalConfirmModalProps {
  isOpen: boolean
  /** Modal heading — differs between "DDNS turned off" and "host deleted". */
  title: string
  /** One-line description of what is about to happen. */
  message: string
  /** Managed hostnames that would be removed, so the choice is informed. */
  hostnames: string[]
  /**
   * False for providers with no record-deletion concept (DuckDNS, Dynu);
   * undefined while the provider list has not resolved, so the dialog never
   * claims a provider cannot delete when it simply does not know yet.
   */
  providerCanDelete?: boolean
  /** Initial checkbox state — see the call sites for why they differ. */
  defaultRemoveProvider: boolean
  confirmLabel: string
  /** The confirmed action is running: the dialog stays, its buttons wait. */
  busy?: boolean
  onCancel: () => void
  onConfirm: (removeProvider: boolean) => void
}

/**
 * Asks whether the host's managed DDNS records should also be deleted at the DNS
 * provider. Without this the records vanished from NPG while the public DNS entry
 * kept pointing at this server. (#219)
 */
export function DDNSRemovalConfirmModal({
  isOpen,
  title,
  message,
  hostnames,
  providerCanDelete,
  defaultRemoveProvider,
  confirmLabel,
  busy = false,
  onCancel,
  onConfirm,
}: DDNSRemovalConfirmModalProps) {
  const { t } = useTranslation(['proxyHost', 'common'])
  const [removeProvider, setRemoveProvider] = useState(defaultRemoveProvider)

  // Reset on each open so a previous answer never carries over silently.
  useEffect(() => {
    if (isOpen) setRemoveProvider(defaultRemoveProvider)
  }, [isOpen, defaultRemoveProvider])

  return (
    <ModalShell
      isOpen={isOpen}
      onClose={busy ? () => undefined : onCancel}
      closeOnBackdrop={false}
      panelClassName="max-w-md"
      labelledById="ddns-removal-title"
    >
      <ModalHeader title={title} titleId="ddns-removal-title" />
      <ModalBody variant="surface">
        <p className="text-[0.9375rem] text-fg-muted">{message}</p>

        {hostnames.length > 0 && (
          <ul className="max-h-32 overflow-y-auto rounded-control bg-well px-3.5 py-2.5 font-mono text-caption text-fg-muted">
            {hostnames.map((h) => (
              <li key={h} className="truncate" title={h}>{h}</li>
            ))}
          </ul>
        )}

        {providerCanDelete === undefined ? (
          <p className="text-caption text-fg-subtle">{t('ddnsRemoval.providerUnknown')}</p>
        ) : providerCanDelete ? (
          <OptionCheckbox
            id="ddns-removal-provider"
            checked={removeProvider}
            onChange={setRemoveProvider}
            title={t('ddnsRemoval.removeProvider')}
            description={t('ddnsRemoval.removeProviderHint')}
          />
        ) : (
          <Notice tone="warning">{t('ddnsRemoval.providerCannotDelete')}</Notice>
        )}
      </ModalBody>
      <ModalFooter className="border-t-0 pt-0 pb-5">
        <Button onClick={onCancel} disabled={busy}>{t('common:buttons.cancel')}</Button>
        <Button
          variant={providerCanDelete && removeProvider ? 'dangerSolid' : 'primary'}
          loading={busy}
          onClick={() => onConfirm(!!providerCanDelete && removeProvider)}
        >
          {confirmLabel}
        </Button>
      </ModalFooter>
    </ModalShell>
  )
}
