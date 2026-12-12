import { useState, useEffect, useCallback, useId, memo } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  fetchSystemLogs,
  fetchSystemLogStats,
  fetchLogSources,
  type SystemLog,
  type SystemLogFilter,
} from '../api/system-logs';
import { useDebounce } from './log-viewer/utils';
import { DetailGrid, DetailItem } from './log-viewer/modals/DetailParts';
import { StatStrip } from './log-viewer/StatStrip';
import { CopyButton } from './log-viewer/modals/CopyButton';
import { ModalShell } from './common/ModalShell';
import { formatDateTime } from '../utils/dateTime';
import {
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  IconLogs,
  IconRefresh,
  IconSearch,
  IconX,
  ModalBody,
  ModalHeader,
  PageHeader,
  SearchInput,
  Section,
  Select,
  Spinner,
  Switch,
} from './ui';

const LEVELS = ['debug', 'info', 'warn', 'error', 'fatal'] as const;

// One tone per level; the word says which.
function LevelBadge({ level }: { level: string }) {
  const { t } = useTranslation('logs');
  const tone = level === 'error' || level === 'fatal' ? 'danger' : level === 'warn' ? 'warning' : 'neutral';
  return <Badge tone={tone}>{t(`system.levels.${level}`, { defaultValue: level })}</Badge>;
}

function SourceBadge({ source }: { source: string }) {
  const { t } = useTranslation('logs');
  return <Badge>{t(`system.sources.${source}`, { defaultValue: source })}</Badge>;
}

interface LogDetailModalProps {
  log: SystemLog;
  onClose: () => void;
}

function LogDetailModal({ log, onClose }: LogDetailModalProps) {
  const { t } = useTranslation('logs');
  const titleId = useId();
  const details = log.details && Object.keys(log.details).length > 0 ? JSON.stringify(log.details, null, 2) : null;
  return (
    <ModalShell isOpen onClose={onClose} panelClassName="max-w-3xl" bodyScroll labelledById={titleId}>
      <ModalHeader title={t('system.detail.title')} titleId={titleId} onClose={onClose} closeLabel={t('common:buttons.close')}>
        <SourceBadge source={log.source} />
        <LevelBadge level={log.level} />
      </ModalHeader>
      <ModalBody>
        <Section>
          <DetailGrid columns="sm:grid-cols-3">
            <DetailItem label={t('system.detail.timestamp')} className="tabular-nums">
              {formatDateTime(log.created_at)}
            </DetailItem>
            <DetailItem label={t('system.detail.container')} mono copy={log.container_name || undefined}>
              {log.container_name || '-'}
            </DetailItem>
            {log.component && <DetailItem label={t('system.detail.component')}>{log.component}</DetailItem>}
          </DetailGrid>
        </Section>
        <Section level={4} title={t('system.detail.message')} action={<CopyButton value={log.message} />}>
          <pre className="whitespace-pre-wrap wrap-anywhere rounded-control bg-well p-3 font-mono text-sm text-fg">{log.message}</pre>
        </Section>
        {details && (
          <Section level={4} title={t('system.detail.details')} action={<CopyButton value={details} />}>
            <pre className="overflow-x-auto rounded-control bg-well p-3 font-mono text-caption text-fg">{details}</pre>
          </Section>
        )}
      </ModalBody>
    </ModalShell>
  );
}

const AUTO_REFRESH_INTERVAL = 15000;

// Column widths in px; the message takes what is left (at least 260).
const W = { time: 160, source: 104, level: 96 };
const MIN_WIDTH = W.time + W.source + W.level + 260;
const headCell = 'sticky top-0 z-[1] whitespace-nowrap bg-surface pt-3 shadow-[inset_0_-1px_0_var(--border-subtle)]';
const timeCell =
  'sticky start-0 z-[1] whitespace-nowrap bg-surface text-caption tabular-nums text-fg-muted group-hover:bg-hover group-focus-visible:bg-hover';

// Isolated countdown component to prevent full SystemLogViewer re-render every second
const CountdownDisplay = memo(function CountdownDisplay({ autoRefresh, dataUpdatedAt }: { autoRefresh: boolean; dataUpdatedAt: number }) {
  const [countdown, setCountdown] = useState(AUTO_REFRESH_INTERVAL / 1000);

  useEffect(() => {
    if (dataUpdatedAt) setCountdown(AUTO_REFRESH_INTERVAL / 1000);
  }, [dataUpdatedAt]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = setInterval(() => {
      setCountdown((prev) => (prev <= 1 ? AUTO_REFRESH_INTERVAL / 1000 : prev - 1));
    }, 1000);
    return () => clearInterval(timer);
  }, [autoRefresh]);

  if (!autoRefresh) return null;
  return <span className="tabular-nums">{countdown}s</span>;
});

export function SystemLogViewer() {
  const { t } = useTranslation('logs');
  const autoRefreshId = useId();
  const queryClient = useQueryClient();
  const [offset, setOffset] = useState(0);
  const [filter, setFilter] = useState<SystemLogFilter>({});
  const [selectedLog, setSelectedLog] = useState<SystemLog | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [searchInput, setSearchInput] = useState('');
  const debouncedSearch = useDebounce(searchInput, 300);
  const limit = 50;

  // Apply debounced search to filter
  useEffect(() => {
    setFilter((prev) => ({ ...prev, search: debouncedSearch || undefined }));
    setOffset(0);
  }, [debouncedSearch]);

  const logsQuery = useQuery({
    queryKey: ['system-logs', offset, filter],
    queryFn: () => fetchSystemLogs(limit, offset, filter),
    refetchInterval: autoRefresh ? AUTO_REFRESH_INTERVAL : false,
  });

  const statsQuery = useQuery({
    queryKey: ['system-log-stats'],
    queryFn: fetchSystemLogStats,
    refetchInterval: autoRefresh ? 60000 : false,
  });

  const sourcesQuery = useQuery({
    queryKey: ['log-sources'],
    queryFn: fetchLogSources,
  });

  const handleManualRefresh = useCallback(() => {
    queryClient.invalidateQueries({ queryKey: ['system-logs'] });
    queryClient.invalidateQueries({ queryKey: ['system-log-stats'] });
  }, [queryClient]);

  const handleFilterChange = (key: keyof SystemLogFilter, value: string | undefined) => {
    if (key === 'search') {
      setSearchInput(value || '');
      return;
    }
    setFilter((prev) => ({ ...prev, [key]: value || undefined }));
    setOffset(0);
  };

  const totalPages = Math.ceil((logsQuery.data?.total || 0) / limit);
  const currentPage = Math.floor(offset / limit) + 1;
  const isFiltered = !!filter.source || !!filter.level || !!searchInput;
  const resetFilters = () => {
    setSearchInput('');
    setFilter({});
    setOffset(0);
  };
  const logs = logsQuery.data?.logs ?? [];
  const errors = statsQuery.data?.by_level?.error ?? 0;
  const warnings = statsQuery.data?.by_level?.warn ?? 0;

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t('system.title')} />

      <StatStrip
        gridClassName="grid-cols-2 gap-3 md:grid-cols-4"
        items={[
          { key: 'total', label: t('system.totalLogs'), value: (statsQuery.data?.total ?? 0).toLocaleString() },
          { key: 'day', label: t('system.last24h'), value: (statsQuery.data?.last_24h ?? 0).toLocaleString() },
          { key: 'errors', label: t('system.errors'), value: errors.toLocaleString(), tone: errors > 0 ? 'danger' : 'default' },
          { key: 'warnings', label: t('system.warnings'), value: warnings.toLocaleString(), tone: warnings > 0 ? 'warning' : 'default' },
        ]}
      />

      <Card padding="sm" className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="grid w-full grid-cols-2 gap-3 sm:w-auto sm:grid-cols-[repeat(2,10rem)]">
            <Select
              value={filter.source || ''}
              onChange={(e) => handleFilterChange('source', e.target.value)}
              aria-label={t('system.table.source')}
            >
              <option value="">{t('system.filters.allSources')}</option>
              {sourcesQuery.data?.map((src) => (
                <option key={src.value} value={src.value}>
                  {t(`system.sources.${src.value}`, { defaultValue: src.label })}
                </option>
              ))}
            </Select>

            <Select
              value={filter.level || ''}
              onChange={(e) => handleFilterChange('level', e.target.value)}
              aria-label={t('system.table.level')}
            >
              <option value="">{t('system.filters.allLevels')}</option>
              {LEVELS.map((level) => (
                <option key={level} value={level}>{t(`system.levels.${level}`)}</option>
              ))}
            </Select>
          </div>

          <SearchInput
            placeholder={t('system.filters.searchPlaceholder')}
            aria-label={t('system.filters.searchPlaceholder')}
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            onClear={() => setSearchInput('')}
            clearLabel={t('common:buttons.clear')}
            className="min-w-[200px] flex-1"
          />

          <div className="ms-auto flex items-center gap-2">
            <Switch
              id={autoRefreshId}
              checked={autoRefresh}
              onChange={setAutoRefresh}
              aria-label={t('viewer.autoRefresh')}
            />
            <label htmlFor={autoRefreshId} className="hidden cursor-pointer whitespace-nowrap text-label text-fg sm:inline">
              {t('viewer.autoRefresh')}
            </label>
            <span className="min-w-[2.5rem] text-caption tabular-nums text-fg-muted" aria-hidden="true">
              {autoRefresh ? (
                <CountdownDisplay autoRefresh={autoRefresh} dataUpdatedAt={logsQuery.dataUpdatedAt} />
              ) : (
                <span className="sm:hidden">{t('system.filters.auto')}</span>
              )}
            </span>
            <Button
              leadingIcon={<IconRefresh className={logsQuery.isFetching ? 'animate-spin' : undefined} />}
              onClick={handleManualRefresh}
              disabled={logsQuery.isFetching}
            >
              {logsQuery.isFetching ? t('system.filters.refreshing') : t('system.filters.refresh')}
            </Button>
          </div>
        </div>
        {isFiltered && (
          <div>
            <Button size="sm" variant="ghost" leadingIcon={<IconX />} onClick={resetFilters}>
              {t('filters.reset')}
            </Button>
          </div>
        )}
      </Card>

      <Card padding="none">
        {logsQuery.isLoading ? (
          <EmptyState icon={<Spinner />} title={t('system.table.loading')} />
        ) : logs.length === 0 ? (
          isFiltered ? (
            <EmptyState
              icon={<IconSearch />}
              title={t('system.table.empty')}
              description={t('common:table.emptyFilter')}
              action={<Button size="sm" onClick={resetFilters}>{t('filters.reset')}</Button>}
            />
          ) : (
            <EmptyState icon={<IconLogs />} title={t('system.table.empty')} />
          )
        ) : (
          <DataTable
            dense
            className="table-fixed [&_tbody_tr:first-child]:border-t-0"
            style={{ minWidth: MIN_WIDTH }}
            wrapperClassName="max-h-[max(24rem,calc(100dvh-9rem))] overflow-y-auto overscroll-contain"
          >
            <thead>
              <tr>
                <th className={`${headCell} start-0 z-[2]`} style={{ width: W.time }}>{t('system.table.time')}</th>
                <th className={headCell} style={{ width: W.source }}>{t('system.table.source')}</th>
                <th className={headCell} style={{ width: W.level }}>{t('system.table.level')}</th>
                <th className={headCell}>{t('system.table.message')}</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((log) => (
                <tr
                  key={log.id}
                  tabIndex={0}
                  className="group cursor-pointer outline-none hover:bg-hover focus-visible:bg-hover"
                  onClick={() => setSelectedLog(log)}
                  onKeyDown={(e) => {
                    if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
                      e.preventDefault();
                      setSelectedLog(log);
                    }
                  }}
                >
                  <td className={timeCell}>{formatDateTime(log.created_at)}</td>
                  <td><SourceBadge source={log.source} /></td>
                  <td><LevelBadge level={log.level} /></td>
                  <td className="truncate font-mono text-caption" title={log.message.slice(0, 1000)}>
                    {log.message.substring(0, 200)}
                  </td>
                </tr>
              ))}
            </tbody>
          </DataTable>
        )}

        {totalPages > 1 && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-subtle px-5 py-3">
            <span className="text-caption tabular-nums text-fg-muted">
              {t('system.pagination', { current: currentPage, total: totalPages, count: logsQuery.data?.total })}
            </span>
            <div className="flex gap-2">
              <Button size="sm" onClick={() => setOffset((o) => Math.max(0, o - limit))} disabled={offset === 0}>
                {t('system.previous')}
              </Button>
              <Button size="sm" onClick={() => setOffset((o) => o + limit)} disabled={currentPage >= totalPages}>
                {t('system.next')}
              </Button>
            </div>
          </div>
        )}
      </Card>

      {selectedLog && <LogDetailModal log={selectedLog} onClose={() => setSelectedLog(null)} />}
    </div>
  );
}
