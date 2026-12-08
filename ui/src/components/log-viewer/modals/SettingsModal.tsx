import { useId, useState } from 'react';
import { Trans, useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { updateLogSettings, cleanupLogs } from '../../../api/logs';
import type { LogSettings } from '../../../types/log';
import { useDiscardGuard } from '../../../hooks/useDiscardGuard';
import { usePermissions } from '../../../hooks/usePermissions';
import { ModalShell } from '../../common/ModalShell';
import { OfferedLink } from '../../common/OfferedLink';
import {
  Button,
  Field,
  IconInfo,
  IconTrash,
  Input,
  ModalBody,
  ModalFooter,
  ModalHeader,
  Notice,
  useConfirm,
} from '../../ui';

const MAINTENANCE_ROUTE = '/settings/maintenance';

interface SettingsModalProps {
  settings: LogSettings;
  onClose: () => void;
}

export function SettingsModal({ settings, onClose }: SettingsModalProps) {
  const { t } = useTranslation('logs');
  const queryClient = useQueryClient();
  const confirm = useConfirm();
  const titleId = useId();
  const { can } = usePermissions();
  const canWrite = can('logs:write');
  const noPermission = canWrite ? undefined : t('common:noPermission');
  // Kept as typed so the field can be emptied while editing; saved as before
  // (an empty or invalid value falls back to 30). The stored
  // auto_cleanup_enabled flag is read by nothing and is left out of the
  // request, so the handler keeps whatever it was.
  const [retentionDays, setRetentionDays] = useState(String(settings.retention_days));
  const navigate = useNavigate();

  const updateMutation = useMutation({
    mutationFn: updateLogSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['log-settings'] });
      onClose();
    },
  });

  const cleanupMutation = useMutation({
    mutationFn: cleanupLogs,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['logs'] });
      queryClient.invalidateQueries({ queryKey: ['log-stats'] });
    },
  });

  const discardLabels = { title: t('detail.discardConfirm'), confirmLabel: t('detail.discard') };
  const requestClose = useDiscardGuard(retentionDays, onClose, discardLabels, updateMutation.isPending);
  // The Maintenance link leaves the page, so it asks the same question first.
  const openMaintenance = useDiscardGuard(
    retentionDays,
    () => {
      onClose();
      navigate(MAINTENANCE_ROUTE);
    },
    discardLabels,
    updateMutation.isPending,
  );

  const handleSave = () => {
    updateMutation.mutate({
      retention_days: parseInt(retentionDays) || 30,
    });
  };

  const handleCleanup = async () => {
    const ok = await confirm({
      title: t('settings.cleanupConfirm'),
      description: t('settings.cleanupConfirmDesc', { days: settings.retention_days }),
      confirmLabel: t('common:buttons.delete'),
      tone: 'danger',
    });
    if (ok) cleanupMutation.mutate();
  };

  return (
    <ModalShell isOpen onClose={requestClose} panelClassName="max-w-md" labelledById={titleId} closeOnBackdrop={false}>
      <ModalHeader
        title={t('settings.title')}
        titleId={titleId}
        onClose={requestClose}
        closeLabel={t('common:buttons.close')}
      />
      <ModalBody variant="surface">
        <Field label={t('settings.retention')} hint={t('settings.retentionDesc')}>
          <Input
            type="number"
            inputMode="numeric"
            value={retentionDays}
            onChange={(e) => setRetentionDays(e.target.value)}
            min={1}
            max={365}
            disabled={!canWrite}
            className="tabular-nums"
          />
        </Field>
        <p className="flex items-start gap-1.5 text-caption text-fg-subtle">
          <IconInfo size={14} className="mt-px shrink-0" aria-hidden="true" />
          <span>
            <Trans
              t={t}
              i18nKey="settings.autoDeleteHint"
              components={{ link: <OfferedLink to={MAINTENANCE_ROUTE} onNavigate={openMaintenance} /> }}
            />
          </span>
        </p>

        <div className="flex flex-col gap-2 border-t border-subtle pt-4">
          <Button
            variant="danger"
            block
            leadingIcon={<IconTrash />}
            onClick={handleCleanup}
            loading={cleanupMutation.isPending}
            disabled={!canWrite}
            title={noPermission}
          >
            {cleanupMutation.isPending ? t('settings.cleaning') : t('settings.cleanupNow')}
          </Button>
          {cleanupMutation.isSuccess && (
            <Notice tone="success" role="status">
              {t('messages.cleanupSuccess', { count: cleanupMutation.data.deleted })}
            </Notice>
          )}
          {cleanupMutation.isError && (
            <Notice tone="danger" role="alert">
              {(cleanupMutation.error as Error).message}
            </Notice>
          )}
        </div>
        {updateMutation.isError && (
          <Notice tone="danger" role="alert">
            {(updateMutation.error as Error).message}
          </Notice>
        )}
      </ModalBody>
      <ModalFooter>
        <Button onClick={onClose}>{t('settings.cancel')}</Button>
        <Button
          variant="primary"
          onClick={handleSave}
          loading={updateMutation.isPending}
          disabled={!canWrite}
          title={noPermission}
        >
          {updateMutation.isPending ? t('settings.saving') : t('settings.save')}
        </Button>
      </ModalFooter>
    </ModalShell>
  );
}
