import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { viewLogFile, downloadLogFile, deleteLogFile, triggerLogRotation } from '../../api/settings';
import type { LogFileInfo, LogFileLocation, LogFilesResponse } from '../../types/settings';
import { ModalShell } from '../common/ModalShell';
import { usePermissions } from '../../hooks/usePermissions';
import { RAW_LOG_PAGE_SIZE, formatFileSize, type RawLogMessage } from './shared';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  IconButton,
  IconLogs,
  IconRefresh,
  ModalBody,
  ModalFooter,
  ModalHeader,
  Notice,
  Spinner,
  Tab,
  Tabs,
  useConfirm,
} from '../ui';
import { DATE_TIME, formatDateTime } from '../../utils/dateTime';

interface RawLogFileListProps {
  data: LogFilesResponse | undefined;
  /** Error of the list request (the archive tab answers 409/503 when it cannot be read). */
  error: Error | null;
  location: LogFileLocation;
  onLocationChange: (location: LogFileLocation) => void;
  /** Zero-based page of RAW_LOG_PAGE_SIZE files. */
  page: number;
  onPageChange: (page: number) => void;
  onRefresh: () => void;
  onMessage: (message: RawLogMessage) => void;
}

/** Status line, "Rotate now", and the list of raw log files with preview, download and delete. */
export default function RawLogFileList({ data, error, location, onLocationChange, page, onPageChange, onRefresh, onMessage }: RawLogFileListProps) {
  const { t, i18n } = useTranslation('logs');
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const canWrite = can('settings:write');
  const [viewingFile, setViewingFile] = useState<string | null>(null);
  const [viewContent, setViewContent] = useState<string>('');
  const confirm = useConfirm();
  const noPermission = t('common:noPermission');

  const viewFileMutation = useMutation({
    mutationFn: ({ filename, lines }: { filename: string; lines: number }) => viewLogFile(filename, lines, location),
    onSuccess: (result) => setViewContent(result.content),
    onError: (err: Error) => setViewContent(err.message),
  });

  const rotateMutation = useMutation({
    mutationFn: triggerLogRotation,
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['logFiles'] });
      // The server answers 200 for three outcomes it does not treat as
      // failures — nothing to cut, a cut that already happened this second,
      // one already running — and names which in `reason`. Reporting all of
      // them as "rotation completed" was the last place #301 stayed invisible:
      // the operator pressed the button, saw success, and the file list did
      // not change. Skips are shown as such, with the reason.
      if (result.status === 'skipped') {
        const reasonKey = result.reason ?? 'unknown';
        onMessage({ type: 'info', text: t([`rawFiles.rotateSkipped.${reasonKey}`, 'rawFiles.rotateSkipped.unknown']) });
      } else {
        onMessage({ type: 'success', text: t('rawFiles.rotateSuccess') });
      }
    },
    onError: (error: Error) => {
      onMessage({ type: 'error', text: t('rawFiles.rotateFail', { error: error.message }) });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (filename: string) => deleteLogFile(filename, location),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['logFiles'] });
    },
    onError: (error: Error) => {
      onMessage({ type: 'error', text: error.message });
    },
  });

  const handleDelete = async (filename: string) => {
    const ok = await confirm({
      title: t('rawFiles.modal.deleteConfirm', { file: filename }),
      description: t('rawFiles.modal.irreversible'),
      confirmLabel: t('rawFiles.modal.delete'),
      tone: 'danger',
    });
    if (ok) deleteMutation.mutate(filename);
  };

  const handleViewFile = (filename: string) => {
    setViewingFile(filename);
    viewFileMutation.mutate({ filename, lines: 500 });
  };

  const handleDownloadFile = async (filename: string) => {
    try {
      await downloadLogFile(filename, location);
    } catch {
      onMessage({ type: 'error', text: t('rawFiles.downloadFailed') });
    }
  };

  const closeViewer = () => {
    setViewingFile(null);
    setViewContent('');
  };

  const files = error ? [] : data?.files ?? [];
  const total = data?.total_count ?? 0;
  // The archive tab exists once a directory is mounted at all.
  const archive = data?.archive;
  const showArchiveTab = location === 'archive' || archive?.mounted === true;
  const pageCount = Math.max(1, Math.ceil(total / RAW_LOG_PAGE_SIZE));

  // The live files and files in an archive this install did not set up are
  // never deletable (the server refuses), so they get no button at all.
  const deletable = (file: LogFileInfo) =>
    !file.is_active && (file.location !== 'archive' || archive?.marker === 'ours');

  return (
    <Card padding="none">
      <div className="flex flex-col gap-3 px-5 pt-[18px] pb-3">
        <CardHeader
          title={t('rawFiles.list.title')}
          description={data?.raw_log_enabled
            ? t('rawFiles.status.enabled', { count: data?.total_count ?? 0, size: formatFileSize(data?.total_size ?? 0) })
            : data ? t('rawFiles.status.disabled') : undefined}
          action={
            <div className="flex items-center gap-2">
              <IconButton
                size="sm"
                icon={<IconRefresh />}
                onClick={onRefresh}
                aria-label={t('rawFiles.actions.refresh')}
                title={t('rawFiles.actions.refresh')}
              />
              {data?.raw_log_enabled && (
                <Button
                  size="sm"
                  onClick={() => rotateMutation.mutate()}
                  loading={rotateMutation.isPending}
                  disabled={!canWrite}
                  title={canWrite ? undefined : noPermission}
                >
                  {rotateMutation.isPending ? t('rawFiles.actions.rotating') : t('rawFiles.actions.manualRotate')}
                </Button>
              )}
            </div>
          }
        />
        {error && (
          <Notice tone="warning" role="alert" className="wrap-anywhere">
            {error.message}
          </Notice>
        )}
      </div>

      {showArchiveTab && (
        <Tabs aria-label={t('rawFiles.list.title')} className="border-b border-subtle px-3">
          {(['local', 'archive'] as const).map((loc) => (
            <Tab key={loc} selected={location === loc} onClick={() => onLocationChange(loc)}>
              {t(`rawFiles.list.tabs.${loc}`)}
            </Tab>
          ))}
        </Tabs>
      )}

      {files.length > 0 ? (
        <ul className="flex flex-col border-t border-subtle">
          {files.map((file: LogFileInfo) => {
            return (
              <li key={file.name} className="flex flex-wrap items-center gap-x-3 gap-y-2 border-t border-subtle px-5 py-3 first:border-t-0">
                <div className="flex min-w-0 flex-1 basis-60 flex-col gap-0.5">
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="min-w-0 truncate font-mono text-sm text-fg" title={file.name}>{file.name}</span>
                    {file.is_active && <Badge tone="accent">{t('rawFiles.list.live')}</Badge>}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-2 text-caption tabular-nums text-fg-subtle">
                    <span>{formatFileSize(file.size)}</span>
                    <span aria-hidden="true">·</span>
                    <span>{formatDateTime(file.modified_at, DATE_TIME, i18n.language)}</span>
                    {file.is_compressed && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>{t('rawFiles.settings.compressed')}</span>
                      </>
                    )}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <Button size="sm" variant="ghost" onClick={() => handleViewFile(file.name)} aria-haspopup="dialog">
                    {t('rawFiles.list.preview')}
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => handleDownloadFile(file.name)}>
                    {t('rawFiles.list.download')}
                  </Button>
                  {deletable(file) ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => handleDelete(file.name)}
                      disabled={!canWrite || (deleteMutation.isPending && deleteMutation.variables === file.name)}
                      title={canWrite ? undefined : noPermission}
                    >
                      {t('rawFiles.list.delete')}
                    </Button>
                  ) : (
                    // Keeps the other two buttons in line with the rows that have Delete.
                    <Button size="sm" variant="ghost" className="invisible" tabIndex={-1} aria-hidden="true">
                      {t('rawFiles.list.delete')}
                    </Button>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      ) : (
        <div className="border-t border-subtle">
          <EmptyState icon={<IconLogs />} title={t('rawFiles.list.empty')} description={t('rawFiles.list.emptyDesc')} />
        </div>
      )}

      {pageCount > 1 && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-subtle px-5 py-3">
          <span className="text-caption tabular-nums text-fg-muted">
            {t('rawFiles.list.page', {
              from: page * RAW_LOG_PAGE_SIZE + 1,
              to: Math.min((page + 1) * RAW_LOG_PAGE_SIZE, total),
              total,
            })}
          </span>
          <div className="flex gap-2">
            <Button size="sm" onClick={() => onPageChange(page - 1)} disabled={page === 0}>
              {t('rawFiles.list.prev')}
            </Button>
            <Button size="sm" onClick={() => onPageChange(page + 1)} disabled={page + 1 >= pageCount}>
              {t('rawFiles.list.next')}
            </Button>
          </div>
        </div>
      )}

      {/* File viewer */}
      <ModalShell isOpen={!!viewingFile} onClose={closeViewer} panelClassName="max-w-4xl" labelledById="raw-log-view-title" bodyScroll>
        <ModalHeader
          titleId="raw-log-view-title"
          title={<span className="block truncate font-mono text-base" title={viewingFile ?? undefined}>{viewingFile}</span>}
          onClose={closeViewer}
          closeLabel={t('common:buttons.close')}
        />
        <ModalBody variant="surface">
          {viewFileMutation.isPending ? (
            <div className="flex h-32 items-center justify-center">
              <Spinner />
            </div>
          ) : (
            <pre className="whitespace-pre-wrap wrap-anywhere rounded-control bg-well p-4 font-mono text-caption text-fg">
              {viewContent || t('rawFiles.modal.noContent')}
            </pre>
          )}
        </ModalBody>
        <ModalFooter>
          <Button onClick={() => viewingFile && handleDownloadFile(viewingFile)}>{t('rawFiles.list.download')}</Button>
          <Button variant="primary" onClick={closeViewer}>{t('rawFiles.modal.close')}</Button>
        </ModalFooter>
      </ModalShell>
    </Card>
  );
}
