import { useId } from 'react';
import { Trans, useTranslation } from 'react-i18next';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { cleanupLogs } from '../../../api/logs';
import type { LogSettings } from '../../../types/log';
import { usePermissions } from '../../../hooks/usePermissions';
import { ModalShell } from '../../common/ModalShell';
import { OfferedLink } from '../../common/OfferedLink';
import {
  Button,
  IconInfo,
  IconTrash,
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
  // The clean-up deletes by the maintenance access log retention, as the
  // daily job does: access, WAF and error logs share it. Below one day keeps
  // everything, and the clean-up has nothing to do.
  const days = settings.cleanup_retention_days ?? 0;
  const keepsAll = days < 1;
  let cleanupTitle: string | undefined;
  if (!canWrite) cleanupTitle = t('common:noPermission');
  else if (keepsAll) cleanupTitle = t('settings.keepForeverHint');

  const cleanupMutation = useMutation({
    mutationFn: cleanupLogs,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['logs'] });
      queryClient.invalidateQueries({ queryKey: ['log-stats'] });
    },
  });

  const handleCleanup = async () => {
    const ok = await confirm({
      title: t('settings.cleanupConfirm'),
      description: t('settings.cleanupConfirmDesc', { days: days.toLocaleString() }),
      confirmLabel: t('common:buttons.delete'),
      tone: 'danger',
    });
    if (ok) cleanupMutation.mutate();
  };

  let cleanupResult: string | undefined;
  if (cleanupMutation.isSuccess) {
    const { deleted, retention_days: usedDays = days } = cleanupMutation.data;
    cleanupResult = deleted > 0
      ? t('messages.cleanupDone', { days: usedDays.toLocaleString(), count: deleted })
      : t('messages.cleanupNothing', { days: usedDays.toLocaleString() });
  }

  return (
    <ModalShell isOpen onClose={onClose} panelClassName="max-w-md" labelledById={titleId}>
      <ModalHeader
        title={t('settings.title')}
        titleId={titleId}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      />
      <ModalBody variant="surface">
        {/* Read-only: the period is set in Settings › Maintenance. */}
        <div className="flex flex-col gap-1">
          <div className="flex items-baseline justify-between gap-4">
            <span className="text-label text-fg">{t('settings.retention')}</span>
            <span className="text-body font-semibold text-fg tabular-nums">
              {keepsAll ? t('settings.keepForever') : t('settings.retentionValue', { days: days.toLocaleString() })}
            </span>
          </div>
          <p className="text-caption text-fg-subtle">{t('settings.retentionAppliesTo')}</p>
        </div>
        <p className="flex items-start gap-1.5 text-caption text-fg-subtle">
          <IconInfo size={14} className="mt-px shrink-0" aria-hidden="true" />
          <span>
            <Trans
              t={t}
              i18nKey="settings.autoDeleteHint"
              components={{ maintenance: <OfferedLink to={MAINTENANCE_ROUTE} onNavigate={onClose} /> }}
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
            disabled={!canWrite || keepsAll}
            title={cleanupTitle}
          >
            {cleanupMutation.isPending ? t('settings.cleaning') : t('settings.cleanupNow')}
          </Button>
          {keepsAll && <p className="text-caption text-fg-subtle">{t('settings.keepForeverHint')}</p>}
          {cleanupResult && (
            <Notice tone="success" role="status">
              {cleanupResult}
            </Notice>
          )}
          {cleanupMutation.isError && (
            <Notice tone="danger" role="alert">
              {(cleanupMutation.error as Error).message}
            </Notice>
          )}
        </div>
      </ModalBody>
      <ModalFooter>
        <Button onClick={onClose}>{t('common:buttons.close')}</Button>
      </ModalFooter>
    </ModalShell>
  );
}
