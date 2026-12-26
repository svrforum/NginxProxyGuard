import { useTranslation } from 'react-i18next';
import type { Backup } from '../../types/settings';
import { formatBytes, formatDate } from './format';
import { Badge, Button, Card, EmptyState, IconBox, IconMore, IconPlus, IconTrash, IconButton, List, Menu, MenuItem, Skeleton, StatCard } from '../ui';

function StatusBadge({ status }: { status: string }) {
  const { t } = useTranslation('settings');
  switch (status) {
    case 'completed':
      return <Badge tone="success" dot>{t('backupManager.status.completed')}</Badge>;
    case 'in_progress':
      return <Badge tone="accent" dot className="motion-safe:animate-pulse">{t('backupManager.status.inProgress')}</Badge>;
    case 'failed':
      return <Badge tone="danger" dot>{t('backupManager.status.failed')}</Badge>;
    default:
      return <Badge dot>{status}</Badge>;
  }
}

/** Descriptions older versions gave their own backups, in English only. The row names their type. */
const OWN_DESCRIPTIONS = ['Automated scheduled backup', 'Uploaded backup for restore'];

interface BackupStatsCardsProps {
  totalBackups: number;
  totalSize: number;
  lastBackup?: string;
}

export function BackupStatsCards({ totalBackups, totalSize, lastBackup }: BackupStatsCardsProps) {
  const { t, i18n } = useTranslation('settings');
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-3">
      <StatCard label={t('backupManager.stats.totalBackups')} value={totalBackups || 0} />
      <StatCard label={t('backupManager.stats.totalSize')} value={formatBytes(totalSize || 0)} />
      <StatCard
        className="max-md:col-span-2"
        label={t('backupManager.stats.lastBackup')}
        value={<span className="text-title-2">{lastBackup ? formatDate(lastBackup, i18n.language) : t('backupManager.stats.never')}</span>}
      />
    </div>
  );
}

interface BackupListProps {
  backups?: Backup[];
  isLoading: boolean;
  restorePending: boolean;
  deletePending: boolean;
  onRestore: (backup: Backup) => void;
  onDelete: (backup: Backup) => void;
  onDownload: (backup: Backup) => void;
  onCreate: () => void;
  canCreate: boolean;
  canRestore: boolean;
  /** The pager, under the rows. */
  footer?: React.ReactNode;
}

export function BackupList({
  backups,
  isLoading,
  restorePending,
  deletePending,
  onRestore,
  onDelete,
  onDownload,
  onCreate,
  canCreate,
  canRestore,
  footer,
}: BackupListProps) {
  const { t, i18n } = useTranslation(['settings', 'common']);
  const noPermission = t('common:noPermission');

  if (isLoading) {
    return (
      <Card className="flex flex-col gap-3">
        <Skeleton className="h-12" />
        <Skeleton className="h-12" />
      </Card>
    );
  }
  if (!backups || backups.length === 0) {
    return (
      <Card padding="none">
        <EmptyState
          icon={<IconBox />}
          title={t('backupManager.history.empty')}
          action={
            <Button
              leadingIcon={<IconPlus />}
              onClick={onCreate}
              disabled={!canCreate}
              title={canCreate ? undefined : noPermission}
            >
              {t('backupManager.createBackup')}
            </Button>
          }
        />
      </Card>
    );
  }

  return (
    <List as="section" aria-label={t('backupManager.history.title')}>
      <ul className="flex flex-col divide-y divide-subtle">
        {backups.map((backup) => (
          <li
            key={backup.id}
            data-testid="backup-row"
            className="flex min-w-0 flex-wrap items-start gap-x-4 gap-y-2 rounded-control px-3.5 py-3 transition-[background-color] duration-150 ease-out hover:bg-hover"
          >
            <div className="flex min-w-0 flex-1 basis-72 flex-col gap-1">
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <span className="min-w-0 font-mono text-[0.9375rem] font-semibold [overflow-wrap:anywhere] text-fg">
                  {backup.filename}
                </span>
                <StatusBadge status={backup.status} />
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-fg-muted tabular-nums">
                <span>{formatDate(backup.created_at, i18n.language)}</span>
                <span>{formatBytes(backup.file_size)}</span>
                <span>
                  {backup.backup_type === 'manual'
                    ? t('backupManager.labels.typeManual')
                    : backup.backup_type === 'auto'
                      ? t('backupManager.labels.typeAuto')
                      : backup.backup_type === 'uploaded'
                        ? t('backupManager.labels.typeUploaded')
                        : backup.backup_type === 'test'
                          ? t('backupManager.labels.typeTest')
                          : backup.backup_type}
                </span>
                {backup.includes_config && <Badge>{t('backupManager.labels.config')}</Badge>}
                {backup.includes_certificates && <Badge>{t('backupManager.labels.certs')}</Badge>}
                {backup.includes_database && <Badge>{t('backupManager.labels.database')}</Badge>}
              </div>
              {backup.description && !OWN_DESCRIPTIONS.includes(backup.description) && (
                <p className="text-sm text-fg-muted">{backup.description}</p>
              )}
              {backup.error_message && <p className="text-sm text-danger">{backup.error_message}</p>}
            </div>
            <div className="flex shrink-0 items-center gap-1 self-center">
              {backup.status === 'completed' && (
                <>
                  {/* The file holds private keys and every stored credential. */}
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => onDownload(backup)}
                    disabled={!canCreate}
                    title={canCreate ? undefined : noPermission}
                  >
                    {t('backupManager.buttons.download')}
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => onRestore(backup)}
                    disabled={restorePending || !canRestore}
                    title={canRestore ? undefined : noPermission}
                  >
                    {t('backupManager.buttons.restore')}
                  </Button>
                </>
              )}
              <Menu
                trigger={
                  <IconButton
                    variant="ghost"
                    size="sm"
                    icon={<IconMore />}
                    aria-label={t('backupManager.buttons.more')}
                    title={canCreate ? t('backupManager.buttons.more') : noPermission}
                    disabled={!canCreate}
                  />
                }
              >
                <MenuItem icon={<IconTrash />} danger disabled={deletePending} onSelect={() => onDelete(backup)}>
                  {t('backupManager.buttons.delete')}
                </MenuItem>
              </Menu>
            </div>
          </li>
        ))}
      </ul>
      {footer && <div className="border-t border-subtle px-3.5 pt-3 pb-1.5">{footer}</div>}
    </List>
  );
}
