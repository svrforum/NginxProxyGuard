import { useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { getLogFiles } from '../api/settings';
import RawLogSettingsCard from './raw-log-files/RawLogSettingsCard';
import RawLogFileList from './raw-log-files/RawLogFileList';
import RawLogArchiveCard from './raw-log-files/RawLogArchiveCard';
import type { LogFileLocation } from '../types/settings';
import { RAW_LOG_PAGE_SIZE, type RawLogMessage } from './raw-log-files/shared';
import { Notice, PageHeader } from './ui';

/** Logs -> Raw log files: rotation settings and the files on disk. */
export default function RawLogFiles() {
  const { t } = useTranslation('logs');
  const [message, setMessage] = useState<RawLogMessage | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const showMessage = useCallback((m: RawLogMessage) => {
    setMessage(m);
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setMessage(null), 5000);
  }, []);
  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);

  const [location, setLocation] = useState<LogFileLocation>('local');
  const [page, setPage] = useState(0);
  const { data: logFilesData, error, refetch } = useQuery({
    queryKey: ['logFiles', location, page],
    queryFn: () => getLogFiles({ location, limit: RAW_LOG_PAGE_SIZE, offset: page * RAW_LOG_PAGE_SIZE }),
    placeholderData: keepPreviousData,
    retry: location === 'local' ? 1 : false,
  });
  const changeLocation = (next: LogFileLocation) => {
    setLocation(next);
    setPage(0);
  };

  // A deletion or a retention change can leave the page past the end.
  const total = logFilesData?.total_count ?? 0;
  useEffect(() => {
    if (page > 0 && page * RAW_LOG_PAGE_SIZE >= total && logFilesData) setPage(Math.max(0, Math.ceil(total / RAW_LOG_PAGE_SIZE) - 1));
  }, [page, total, logFilesData]);

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t('rawFiles.title')} description={t('rawFiles.subtitle')} />

      {message && (
        <Notice tone={message.type === 'error' ? 'danger' : message.type} role={message.type === 'error' ? 'alert' : 'status'}>
          {message.text}
        </Notice>
      )}

      <RawLogSettingsCard usage={logFilesData?.usage} onMessage={showMessage} />
      {logFilesData?.archive && (
        <RawLogArchiveCard archive={logFilesData.archive} usage={logFilesData.usage} onMessage={showMessage} />
      )}
      <RawLogFileList
        data={logFilesData}
        error={error}
        location={location}
        onLocationChange={changeLocation}
        page={page}
        onPageChange={setPage}
        onRefresh={() => refetch()}
        onMessage={showMessage}
      />
    </div>
  );
}
