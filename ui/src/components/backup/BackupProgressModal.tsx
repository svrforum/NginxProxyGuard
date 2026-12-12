import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import type { Backup } from '../../types/settings';
import { Button, IconCheck, IconX, ModalBody, ModalFooter, ModalHeader, ModalShell, Notice, Spinner, cx } from '../ui';
import { formatDate } from './format';

/** Steps of a backup that was just started, until the list reports it done or failed. */
export function BackupProgressModal({
  backupId,
  backups,
  onClose,
}: {
  backupId: string;
  backups: Backup[];
  onClose: () => void;
}) {
  const { t, i18n } = useTranslation(['settings', 'common']);
  const titleId = useId();
  const currentBackup = backups.find((b) => b.id === backupId);
  const status = currentBackup?.status || 'in_progress';
  const isCompleted = status === 'completed';
  const isFailed = status === 'failed';

  const steps = [
    { key: 'init', label: t('backupManager.progress.initializing') },
    { key: 'database', label: t('backupManager.progress.exportingDatabase') },
    { key: 'config', label: t('backupManager.progress.exportingConfig') },
    { key: 'certs', label: t('backupManager.progress.exportingCerts') },
    { key: 'archive', label: t('backupManager.progress.creatingArchive') },
    { key: 'complete', label: t('backupManager.progress.complete') },
  ];

  // Simulate progress based on status
  const currentStep = isCompleted ? 5 : isFailed ? -1 : 2;

  return (
    <ModalShell isOpen onClose={onClose} panelClassName="max-w-md" labelledById={titleId}>
      <ModalHeader
        titleId={titleId}
        title={
          isCompleted
            ? t('backupManager.progress.titleComplete')
            : isFailed
              ? t('backupManager.progress.titleFailed')
              : t('backupManager.progress.title')
        }
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      />
      <ModalBody variant="surface">
        <ol className="flex flex-col gap-3" aria-live="polite">
          {steps.map((step, index) => {
            const isActive = index === currentStep;
            const isDone = index < currentStep;
            const isFailedStep = isFailed && index === currentStep + 1;
            return (
              <li key={step.key} className="flex items-center gap-3" aria-current={isActive ? 'step' : undefined}>
                <span
                  className={cx(
                    'inline-flex size-6 shrink-0 items-center justify-center rounded-full text-caption font-bold',
                    isDone && 'bg-success text-on-accent',
                    isActive && 'bg-accent-subtle text-accent',
                    isFailedStep && 'bg-danger text-on-accent',
                    !isDone && !isActive && !isFailedStep && 'bg-chip text-fg-subtle',
                  )}
                >
                  {isDone ? (
                    <IconCheck size={14} />
                  ) : isFailedStep ? (
                    <IconX size={14} />
                  ) : isActive ? (
                    <Spinner size={14} />
                  ) : (
                    index + 1
                  )}
                </span>
                <span
                  className={cx(
                    'text-body',
                    isDone && 'text-fg-muted',
                    isActive && 'font-semibold text-fg',
                    !isDone && !isActive && 'text-fg-subtle',
                  )}
                >
                  {step.label}
                </span>
              </li>
            );
          })}
        </ol>

        {isFailed && currentBackup?.error_message && <Notice tone="danger">{currentBackup.error_message}</Notice>}

        {isCompleted && currentBackup && (
          <Notice tone="success">
            {t('backupManager.progress.completedAt')}: {formatDate(currentBackup.completed_at || '', i18n.language)}
          </Notice>
        )}
      </ModalBody>
      <ModalFooter>
        <Button variant="primary" onClick={onClose}>
          {t('backupManager.buttons.close')}
        </Button>
      </ModalFooter>
    </ModalShell>
  );
}
