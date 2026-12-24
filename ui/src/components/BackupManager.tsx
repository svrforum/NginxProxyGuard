import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import {
  listBackups,
  createBackup,
  deleteBackup,
  restoreBackup,
  getBackupStats,
  uploadAndRestoreBackup,
  UploadRestoreError,
  type RestoreResult,
  getSystemSettings,
  updateSystemSettings,
  downloadBackup,
} from '../api/settings';
import type { Backup, CreateBackupRequest, UpdateSystemSettingsRequest } from '../types/settings';
import { BackupStatsCards, BackupList } from './backup/BackupList';
import { BackupProgressModal } from './backup/BackupProgressModal';
import { CreateBackupModal, UploadRestoreModal } from './backup/BackupActions';
import { BackupScheduleCard } from './backup/BackupScheduleCard';
import { usePageVisibility } from '../hooks/usePageVisibility';
import { usePermissions } from '../hooks/usePermissions';
import { ResultNotice } from './settings/ResultNotice';
import { useActionResult } from './settings/useActionResult';
import { ApiError } from '../api/client';
import { Button, ErrorBanner, IconPlus, PageHeader, Pagination, useConfirm } from './ui';
import { UnsavedGuard } from './shell/UnsavedGuard';
import { withEdit } from '../utils/withEdit';

const PER_PAGE = 50;

export default function BackupManager() {
  const { t } = useTranslation(['settings', 'navigation', 'common']);
  const queryClient = useQueryClient();
  const confirm = useConfirm();
  const { can } = usePermissions();
  // create covers create and delete, restore covers both restore paths, and the
  // schedule lives in system settings.
  const canCreate = can('backup:create');
  const canRestore = can('backup:restore');
  const canReadSettings = can('settings:read');
  const canWriteSettings = can('settings:write');
  const noPermission = t('common:noPermission');
  const [page, setPage] = useState(1);
  const [createError, setCreateError] = useState<string | null>(null);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [showUploadModal, setShowUploadModal] = useState(false);
  const [showProgressModal, setShowProgressModal] = useState(false);
  const [currentBackupId, setCurrentBackupId] = useState<string | null>(null);
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [newBackup, setNewBackup] = useState<CreateBackupRequest>({
    includes_config: true,
    includes_certificates: true,
    includes_database: true,
    description: '',
  });
  const [editedSettings, setEditedSettings] = useState<UpdateSystemSettingsRequest>({});
  // A schedule the API refuses is shown at the field, the typed text kept.
  const [scheduleError, setScheduleError] = useState<string | null>(null);
  const [settingsSaveMessage, setSettingsSaveMessage, clearSettingsMessage] = useActionResult();
  const [actionMessage, setActionMessage, clearActionMessage] = useActionResult();

  const showActionMessage = (type: 'success' | 'error', text: string) => setActionMessage({ type, text });

  // A restore can leave something out: a host nginx did not take, a file.
  const showRestoreResult = (result: RestoreResult) => {
    if (result.status === 'success') {
      showActionMessage('success', t('backupManager.messages.restoreSuccess'));
      return;
    }
    setActionMessage({
      type: 'error',
      text: result.status === 'partial'
        ? t('backupManager.messages.restorePartial')
        : t('backupManager.messages.restoreFailed', { error: result.message }),
      details: result.nginx_config_error || result.nginx_reload_error,
    });
  };

  // Poll the backup list only while a backup is actively running (status
  // 'pending' or 'in_progress'). Idle admin sessions used to refetch every
  // 60s for data that never changes — most backup lifecycles last seconds.
  // hasRunningBackup is computed from the same response on each poll, so
  // polling stops automatically once the backup finishes.
  const isVisible = usePageVisibility();
  const { data: backups, isLoading, error: listError, refetch } = useQuery({
    queryKey: ['backups', page],
    queryFn: () => listBackups(page, PER_PAGE),
    refetchInterval: (query) => {
      if (!isVisible) return false;
      const list = query.state.data?.data;
      const running = !!list?.some(
        (b: Backup) => b.status === 'pending' || b.status === 'in_progress'
      );
      return running ? 5000 : false;
    },
  });

  const { data: stats } = useQuery({
    queryKey: ['backupStats'],
    queryFn: getBackupStats,
  });

  // System settings for auto backup
  const { data: systemSettings } = useQuery({
    queryKey: ['systemSettings'],
    queryFn: getSystemSettings,
    enabled: canReadSettings,
  });

  const updateSettingsMutation = useMutation({
    mutationFn: updateSystemSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['systemSettings'] });
      setEditedSettings({});
      setSettingsSaveMessage({ type: 'success', text: t('backupManager.messages.saveSuccess') });
    },
    onError: (error: Error) => {
      if (error instanceof ApiError && error.field === 'auto_backup_schedule') {
        setScheduleError(t('backupManager.autoBackup.scheduleInvalid'));
        return;
      }
      setSettingsSaveMessage({ type: 'error', text: t('backupManager.messages.saveFailed', { error: error.message }) });
    },
  });

  const handleSettingsChange = (key: keyof UpdateSystemSettingsRequest, value: string | number | boolean | object) => {
    if (key === 'auto_backup_schedule') setScheduleError(null);
    setEditedSettings((prev) => withEdit(prev, systemSettings, key, value));
  };

  const handleSettingsSave = () => {
    if (Object.keys(editedSettings).length > 0) {
      updateSettingsMutation.mutate(editedSettings);
    }
  };

  const isSettingsModified = Object.keys(editedSettings).length > 0;

  const createMutation = useMutation({
    mutationFn: createBackup,
    onMutate: () => setCreateError(null),
    onError: (error: Error) => setCreateError(t('backupManager.messages.createFailed', { error: error.message })),
    onSuccess: (data) => {
      // The new backup is first on page 1, where the progress dialog looks for it.
      setPage(1);
      queryClient.invalidateQueries({ queryKey: ['backups'] });
      queryClient.invalidateQueries({ queryKey: ['backupStats'] });
      setShowCreateModal(false);
      setCurrentBackupId(data.id);
      setShowProgressModal(true);
      setNewBackup({
        includes_config: true,
        includes_certificates: true,
        includes_database: true,
        description: '',
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: deleteBackup,
    onMutate: clearActionMessage,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['backups'] });
      queryClient.invalidateQueries({ queryKey: ['backupStats'] });
    },
    onError: (error: Error) => {
      showActionMessage('error', t('backupManager.messages.deleteFailed', { error: error.message }));
    },
  });

  const restoreMutation = useMutation({
    mutationFn: restoreBackup,
    onMutate: clearActionMessage,
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['backups'] });
      queryClient.invalidateQueries({ queryKey: ['backupStats'] });
      showRestoreResult(result);
    },
    onError: (error: Error) => {
      showActionMessage('error', t('backupManager.messages.restoreFailed', { error: error.message }));
    },
  });

  const uploadRestoreMutation = useMutation({
    mutationFn: uploadAndRestoreBackup,
    onMutate: clearActionMessage,
    onSuccess: ({ result }) => {
      queryClient.invalidateQueries({ queryKey: ['backups'] });
      queryClient.invalidateQueries({ queryKey: ['backupStats'] });
      setShowUploadModal(false);
      setUploadFile(null);
      showRestoreResult(result);
    },
    onError: (error: Error) => {
      // nginx rejects an oversized archive with 413 before the API sees it, so the
      // generic failure text told the operator nothing about what to do (#303).
      if (error instanceof UploadRestoreError && error.status === 413) {
        showActionMessage('error', t('backupManager.messages.uploadTooLarge'));
        return;
      }
      showActionMessage('error', t('backupManager.messages.uploadFailed', { error: error.message }));
    },
  });

  const handleCreate = () => {
    createMutation.mutate(newBackup);
  };

  const handleDelete = async (backup: Backup) => {
    const ok = await confirm({
      title: t('backupManager.confirm.deleteTitle', { filename: backup.filename }),
      description: t('backupManager.confirm.deleteBody'),
      confirmLabel: t('backupManager.buttons.delete'),
      tone: 'danger',
    });
    if (ok) deleteMutation.mutate(backup.id);
  };

  const handleRestore = async (backup: Backup) => {
    const ok = await confirm({
      title: t('backupManager.confirm.restoreTitle', { filename: backup.filename }),
      description: t('backupManager.confirm.restoreBody'),
      confirmLabel: t('backupManager.buttons.restore'),
      tone: 'danger',
    });
    if (ok) restoreMutation.mutate(backup.id);
  };

  const handleUploadRestore = async () => {
    if (!uploadFile) return;
    const ok = await confirm({
      title: t('backupManager.confirm.restoreTitle', { filename: uploadFile.name }),
      description: t('backupManager.confirm.restoreBody'),
      confirmLabel: t('backupManager.buttons.restore'),
      tone: 'danger',
    });
    if (ok) uploadRestoreMutation.mutate(uploadFile);
  };

  const handleDownload = (backup: Backup) => {
    downloadBackup(backup.id, backup.filename).catch((error: Error) => {
      showActionMessage('error', t('backupManager.messages.downloadFailed', { error: error.message }));
    });
  };

  const handleFile = (file: File) => {
    if (!file.name.endsWith('.tar.gz')) {
      showActionMessage('error', t('backupManager.messages.invalidFormat'));
      return;
    }
    setUploadFile(file);
  };

  const openCreate = () => {
    setCreateError(null);
    setShowCreateModal(true);
  };

  const total = backups?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PER_PAGE));
  const pager =
    totalPages > 1 ? (
      <Pagination
        page={page}
        totalPages={totalPages}
        onPageChange={setPage}
        labels={{ nav: t('common:pagination.page'), previous: t('common:buttons.previous'), next: t('common:buttons.next') }}
        summary={t('common:pagination.showing', {
          from: (page - 1) * PER_PAGE + 1,
          to: Math.min(page * PER_PAGE, total),
          total,
        })}
      />
    ) : undefined;

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('navigation:subTabs.settings.backups')}
        count={backups ? total : undefined}
        actions={
          <>
            <Button
              onClick={() => setShowUploadModal(true)}
              disabled={!canRestore}
              title={canRestore ? undefined : noPermission}
            >
              {t('backupManager.uploadRestore')}
            </Button>
            <Button
              variant="primary"
              leadingIcon={<IconPlus />}
              onClick={openCreate}
              disabled={!canCreate}
              title={canCreate ? undefined : noPermission}
            >
              {t('backupManager.createBackup')}
            </Button>
          </>
        }
      />

      <ResultNotice result={actionMessage} onDismiss={clearActionMessage} />

      {/* Stats */}
      <BackupStatsCards
        totalBackups={stats?.total_backups || 0}
        totalSize={stats?.total_size || 0}
        lastBackup={stats?.last_backup}
      />

      {/* Backup List */}
      {listError ? (
        <ErrorBanner
          title={t('backupManager.history.loadFailed')}
          detail={listError instanceof Error ? listError.message : undefined}
          onRetry={() => refetch()}
        />
      ) : (
        <BackupList
          backups={backups?.data}
          isLoading={isLoading}
          restorePending={restoreMutation.isPending}
          deletePending={deleteMutation.isPending}
          onRestore={handleRestore}
          onDelete={handleDelete}
          onDownload={handleDownload}
          onCreate={openCreate}
          canCreate={canCreate}
          canRestore={canRestore}
          footer={pager}
        />
      )}

      <UnsavedGuard when={isSettingsModified && canWriteSettings} />
      {/* Auto Backup Settings */}
      {canReadSettings && (
        <BackupScheduleCard
          systemSettings={systemSettings}
          editedSettings={editedSettings}
          onSettingsChange={handleSettingsChange}
          onSave={handleSettingsSave}
          isModified={isSettingsModified}
          isSaving={updateSettingsMutation.isPending}
          saveMessage={settingsSaveMessage}
          onDismissMessage={clearSettingsMessage}
          scheduleError={scheduleError}
          canWrite={canWriteSettings}
        />
      )}

      {/* Create Backup Modal */}
      {showCreateModal && (
        <CreateBackupModal
          newBackup={newBackup}
          setNewBackup={setNewBackup}
          isPending={createMutation.isPending}
          error={createError}
          onCreate={handleCreate}
          onClose={() => setShowCreateModal(false)}
        />
      )}

      {/* Upload & Restore Modal */}
      {showUploadModal && (
        <UploadRestoreModal
          uploadFile={uploadFile}
          onFile={handleFile}
          onUploadRestore={handleUploadRestore}
          onClose={() => {
            setShowUploadModal(false);
            setUploadFile(null);
          }}
          isPending={uploadRestoreMutation.isPending}
        />
      )}

      {/* Backup Progress Modal */}
      {showProgressModal && currentBackupId && (
        <BackupProgressModal
          backupId={currentBackupId}
          backups={backups?.data || []}
          onClose={() => {
            setShowProgressModal(false);
            setCurrentBackupId(null);
          }}
        />
      )}
    </div>
  );
}
