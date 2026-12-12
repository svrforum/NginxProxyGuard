import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import type { ProxyHost } from '../../types/proxy-host';
import { Button, ModalBody, ModalFooter, ModalHeader, ModalShell } from '../ui';

interface ToggleConfirmDialogProps {
  host: ProxyHost;
  isPending: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

// Asked before the row switch takes effect: disabling stops the domain's
// traffic, so it confirms with the destructive button.
export function ToggleConfirmDialog({ host, isPending, onConfirm, onCancel }: ToggleConfirmDialogProps) {
  const { t } = useTranslation(['proxyHost', 'common']);
  const titleId = useId();
  const disabling = host.enabled;
  const close = () => {
    if (!isPending) onCancel();
  };

  return (
    <ModalShell isOpen onClose={close} labelledById={titleId} panelClassName="max-w-md">
      <ModalHeader
        titleId={titleId}
        title={disabling ? t('actions.disableConfirmTitle') : t('actions.enableConfirmTitle')}
      />
      <ModalBody variant="surface">
        <p className="break-words text-fg-muted">
          {disabling
            ? t('actions.disableConfirmMessage', { domain: host.domain_names[0] })
            : t('actions.enableConfirmMessage', { domain: host.domain_names[0] })}
        </p>
      </ModalBody>
      <ModalFooter>
        <Button onClick={onCancel} disabled={isPending}>
          {t('common:buttons.cancel')}
        </Button>
        <Button variant={disabling ? 'dangerSolid' : 'primary'} onClick={onConfirm} loading={isPending}>
          {isPending ? t('common:status.processing') : disabling ? t('actions.disable') : t('actions.enable')}
        </Button>
      </ModalFooter>
    </ModalShell>
  );
}
