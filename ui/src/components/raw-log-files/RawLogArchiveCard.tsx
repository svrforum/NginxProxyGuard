import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { getSystemSettings, updateSystemSettings } from '../../api/settings';
import { checkRawLogArchive, initRawLogArchive, runRawLogArchive, RawLogArchiveError } from '../../api/rawLogArchive';
import type { RawLogArchiveStatus, RawLogUsage } from '../../types/rawLogFiles';
import type { UpdateSystemSettingsRequest } from '../../types/settings';
import { usePermissions } from '../../hooks/usePermissions';
import { RAW_LOG_ARCHIVE_RETENTION, formatFileSize, shownArchiveStatus, type RawLogMessage } from './shared';
import { DATE_TIME, formatDateTime } from '../../utils/dateTime';
import { Badge, Button, Card, CardHeader, Checkbox, Field, Input, useConfirm } from '../ui';

interface RawLogArchiveCardProps {
  archive: RawLogArchiveStatus | undefined;
  usage: RawLogUsage | undefined;
  onMessage: (message: RawLogMessage) => void;
}

// One tone per state: in use is green, off is neutral, anything that stops a move is a warning.
const statusTone = (status: string) => (status === 'ready' ? 'success' : status === 'disabled' ? 'neutral' : 'warning');

/**
 * The archive directory: another disk or a NAS share bound into the API
 * container. "Check" probes it, "Use this directory" writes the marker that
 * allows NPG to write there, and the switch moves settled rotated files.
 */
export default function RawLogArchiveCard({ archive, usage, onMessage }: RawLogArchiveCardProps) {
  const { t, i18n } = useTranslation('logs');
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const canWrite = can('settings:write');
  const [edited, setEdited] = useState<UpdateSystemSettingsRequest>({});
  const [probe, setProbe] = useState<RawLogArchiveStatus | null>(null);
  const confirm = useConfirm();
  const noPermission = canWrite ? undefined : t('common:noPermission');

  const { data: settings } = useQuery({ queryKey: ['systemSettings'], queryFn: getSystemSettings });

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['logFiles'] });
  const fail = (error: Error) => {
    if (error instanceof RawLogArchiveError && error.archive) setProbe(error.archive);
    onMessage({ type: 'error', text: error.message });
  };

  const checkMutation = useMutation({
    mutationFn: checkRawLogArchive,
    onSuccess: (st) => setProbe(st),
    onError: fail,
  });
  const initMutation = useMutation({
    mutationFn: initRawLogArchive,
    onSuccess: (st) => {
      setProbe(st);
      refresh();
      onMessage({ type: 'success', text: t('rawFiles.archive.initDone') });
    },
    onError: fail,
  });
  const runMutation = useMutation({
    mutationFn: runRawLogArchive,
    onSuccess: () => {
      onMessage({ type: 'info', text: t('rawFiles.archive.runStarted') });
      setTimeout(refresh, 3000);
    },
    onError: fail,
  });
  const saveMutation = useMutation({
    mutationFn: updateSystemSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['systemSettings'] });
      refresh();
      setEdited({});
      onMessage({ type: 'success', text: t('rawFiles.saveSuccess') });
    },
    onError: (error: Error) => onMessage({ type: 'error', text: t('rawFiles.saveFail', { error: error.message }) }),
  });

  const enabled = edited.raw_log_archive_enabled ?? settings?.raw_log_archive_enabled ?? false;
  const retention = edited.raw_log_archive_retention_days ?? settings?.raw_log_archive_retention_days ?? 365;
  const retentionInvalid = 'raw_log_archive_retention_days' in edited &&
    !(Number.isInteger(retention) && retention >= RAW_LOG_ARCHIVE_RETENTION.min && retention <= RAW_LOG_ARCHIVE_RETENTION.max);
  const shown = shownArchiveStatus(probe, archive);
  const busy = checkMutation.isPending || initMutation.isPending || runMutation.isPending;

  const projected = usage && usage.basis !== 'none' && Number.isFinite(retention) ? usage.avg_daily_bytes * retention : undefined;
  const fits = projected === undefined || shown?.free_bytes === undefined || projected <= shown.free_bytes + (usage?.archive_bytes ?? 0);

  const fsLine = (st: RawLogArchiveStatus) =>
    st.total_bytes
      ? t('rawFiles.archive.fs', { fs: st.fs_type || '?', free: formatFileSize(st.free_bytes ?? 0), total: formatFileSize(st.total_bytes) })
      : '';

  const askInit = async () => {
    const ok = await confirm({
      title: t('rawFiles.archive.initConfirmTitle'),
      description: (
        <span className="flex flex-col gap-2">
          <span className="wrap-anywhere">
            {t('rawFiles.archive.initConfirm', { dir: shown?.dir ?? '', fs: shown?.fs_type || '?', total: formatFileSize(shown?.total_bytes ?? 0), free: formatFileSize(shown?.free_bytes ?? 0) })}
          </span>
          {shown?.marker === 'foreign' && <span className="font-semibold text-warning">{t('rawFiles.archive.initForeign')}</span>}
        </span>
      ),
      confirmLabel: t('rawFiles.archive.actions.init'),
    });
    if (ok) initMutation.mutate();
  };

  return (
    <Card padding="md" className="flex flex-col gap-4">
      <CardHeader
        title={t('rawFiles.archive.title')}
        description={t('rawFiles.archive.description', { dir: shown?.dir || '/archive' })}
        action={
          <div className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => checkMutation.mutate()} disabled={!canWrite || busy} title={noPermission}>
              {checkMutation.isPending ? t('rawFiles.archive.actions.checking') : t('rawFiles.archive.actions.check')}
            </Button>
            {shown?.mounted && shown.marker !== 'ours' && shown.status !== 'stalled' && (
              <Button size="sm" variant="primary" onClick={askInit} disabled={!canWrite || busy} loading={initMutation.isPending} title={noPermission}>
                {t('rawFiles.archive.actions.init')}
              </Button>
            )}
            {settings?.raw_log_archive_enabled && shown?.status === 'ready' && (
              <Button size="sm" variant="primary" onClick={() => runMutation.mutate()} disabled={!canWrite || busy || shown.running} title={noPermission}>
                {t('rawFiles.archive.actions.run')}
              </Button>
            )}
          </div>
        }
      />

      {shown && (
        <div data-testid="raw-log-archive-status" className="flex flex-col gap-1 rounded-control bg-well p-3 text-sm">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <Badge tone={statusTone(shown.status)}>
              {t(`rawFiles.archive.status.${shown.status}`, { defaultValue: shown.status })}
            </Badge>
            <span className="min-w-0 truncate font-mono text-caption text-fg-muted" title={shown.dir}>{shown.dir}</span>
            {fsLine(shown) && <span className="text-caption tabular-nums text-fg-subtle">· {fsLine(shown)}</span>}
          </div>
          {shown.status !== 'ready' && shown.status !== 'disabled' && (
            <p className="text-caption text-fg-muted">{t(`rawFiles.archive.help.${shown.status}`, { defaultValue: shown.detail ?? '' })}</p>
          )}
          {shown.status === 'disabled' && shown.marker === 'ours' && (
            <p className="text-caption text-fg-muted">{t('rawFiles.archive.help.readyToEnable')}</p>
          )}
          {shown.last_move_at && (
            <p className="text-caption tabular-nums text-fg-subtle">
              {t('rawFiles.archive.lastMove', { when: formatDateTime(shown.last_move_at, DATE_TIME, i18n.language), count: shown.last_moved })}
            </p>
          )}
          {shown.enabled && shown.pending_files > 0 && (
            <p className="text-caption text-fg-subtle">{t('rawFiles.archive.pending', { count: shown.pending_files })}</p>
          )}
          {shown.last_error && <p className="wrap-anywhere text-caption text-danger">{shown.last_error}</p>}
        </div>
      )}

      <Checkbox
        checked={enabled}
        disabled={!canWrite}
        onChange={(e) => setEdited((prev) => ({ ...prev, raw_log_archive_enabled: e.target.checked }))}
        className="items-start"
        label={
          <span className="flex flex-col gap-0.5">
            <span className="text-label">{t('rawFiles.archive.toggle')}</span>
            <span className="text-caption text-fg-subtle">{t('rawFiles.archive.toggleDesc')}</span>
          </span>
        }
      />

      <Field
        label={t('rawFiles.archive.retention')}
        hint={t('rawFiles.archive.localRetentionNote')}
        error={retentionInvalid ? t('rawFiles.settings.rangeHint', { min: RAW_LOG_ARCHIVE_RETENTION.min, max: RAW_LOG_ARCHIVE_RETENTION.max }) : undefined}
      >
        <Input
          id="raw-log-archive-retention"
          type="number"
          inputMode="numeric"
          min={RAW_LOG_ARCHIVE_RETENTION.min}
          max={RAW_LOG_ARCHIVE_RETENTION.max}
          value={Number.isFinite(retention) ? retention : ''}
          disabled={!canWrite}
          onChange={(e) => setEdited((prev) => ({ ...prev, raw_log_archive_retention_days: e.target.value === '' ? Number.NaN : Number(e.target.value) }))}
          className="tabular-nums sm:max-w-40"
        />
      </Field>
      {projected !== undefined && enabled && (
        <p className={fits ? 'text-caption tabular-nums text-fg-subtle' : 'text-caption font-semibold tabular-nums text-danger'}>
          {t(fits ? 'rawFiles.archive.estimate' : 'rawFiles.archive.estimateExceeds', {
            size: formatFileSize(projected),
            free: formatFileSize(shown?.free_bytes ?? 0),
          })}
        </p>
      )}

      <div>
        <Button
          variant="primary"
          onClick={() => saveMutation.mutate(edited)}
          loading={saveMutation.isPending}
          disabled={!canWrite || Object.keys(edited).length === 0 || retentionInvalid}
          title={noPermission}
        >
          {saveMutation.isPending ? t('rawFiles.settings.saving') : t('rawFiles.settings.save')}
        </Button>
      </div>
    </Card>
  );
}
