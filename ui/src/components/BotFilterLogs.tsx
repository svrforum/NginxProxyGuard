import { useId, useMemo, useState } from 'react';
import { useQuery, useQueries } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import DatePicker from 'react-datepicker';
import { ko, enUS } from 'date-fns/locale';
import { fetchLogs, fetchLogStats } from '../api/logs';
import type { Log, LogFilter, BotCategory } from '../types/log';
import { getDefaultDateRange, useDebounce } from './log-viewer/utils';
import { FilterField } from './log-viewer/filters';
import { StatusCodeBadge } from './log-viewer/badges';
import { DetailGrid, DetailItem } from './log-viewer/modals/DetailParts';
import { RequestURIBlock } from './log-viewer/modals/RequestURIBlock';
import { LogRawBlock } from './log-viewer/modals/LogRawBlock';
import { StatStrip } from './log-viewer/StatStrip';
import { ModalShell } from './common/ModalShell';
import { formatLogTime } from '../utils/logTime';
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
  Notice,
  PageHeader,
  SearchInput,
  Section,
  Select,
  Spinner,
} from './ui';

type Tone = 'neutral' | 'warning' | 'danger';

// One tone per category; the word says which.
const BOT_CATEGORY_CONFIG: Record<string, { labelKey: string; tone: Tone }> = {
  bad_bot: { labelKey: 'botFilter.categories.badBot', tone: 'danger' },
  ai_bot: { labelKey: 'botFilter.categories.aiBot', tone: 'neutral' },
  suspicious: { labelKey: 'botFilter.categories.suspicious', tone: 'warning' },
  search_engine: { labelKey: 'botFilter.categories.searchEngine', tone: 'neutral' },
  // A user agent from the operator's own block list (nginx tags it "custom").
  custom: { labelKey: 'botFilter.categories.custom', tone: 'neutral' },
};
const CATEGORIES = Object.keys(BOT_CATEGORY_CONFIG) as BotCategory[];

/** Yesterday 00:00 to today 23:59 (the log viewer's default window) — what the page opens with. */
function defaultRange() {
  const range = getDefaultDateRange();
  return { start: new Date(range.start_time), end: new Date(range.end_time) };
}

function BotCategoryBadge({ category }: { category?: BotCategory }) {
  const { t } = useTranslation('logs');
  if (!category) return <span className="text-fg-subtle">-</span>;
  const config = BOT_CATEGORY_CONFIG[category];
  // A category this page does not know (a newer API) shows its raw value.
  const label = config
    ? t(config.labelKey)
    : t(`botFilter.categories.${category}`, { defaultValue: category });
  return <Badge tone={config?.tone ?? 'neutral'}>{label}</Badge>;
}

function BotLogDetailModal({ log, onClose }: { log: Log; onClose: () => void }) {
  const { t, i18n } = useTranslation('logs');
  const titleId = useId();
  return (
    <ModalShell isOpen onClose={onClose} panelClassName="max-w-3xl" bodyScroll labelledById={titleId}>
      <ModalHeader
        title={t('botFilter.modal.title')}
        titleId={titleId}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      />
      <ModalBody>
        <Section>
          <DetailGrid columns="sm:grid-cols-3">
            <DetailItem label={t('botFilter.modal.timestamp')} className="tabular-nums">
              {formatLogTime(log.timestamp, i18n.language)}
            </DetailItem>
            <DetailItem label={t('botFilter.modal.botCategory')}>
              <BotCategoryBadge category={log.bot_category} />
            </DetailItem>
            <DetailItem label={t('botFilter.modal.clientIp')} mono copy={log.client_ip || undefined}>
              {log.client_ip || '-'}
            </DetailItem>
            <DetailItem label={t('botFilter.modal.statusCode')}>
              {log.status_code ? <StatusCodeBadge code={log.status_code} /> : '-'}
            </DetailItem>
            <DetailItem label={t('botFilter.modal.host')} copy={log.host || undefined} className="wrap-anywhere">
              {log.host || '-'}
            </DetailItem>
            <DetailItem label={t('botFilter.modal.method')} mono>
              {log.request_method || '-'}
            </DetailItem>
          </DetailGrid>
          <RequestURIBlock uri={log.request_uri} />
          <dl>
            <DetailItem label={t('botFilter.modal.userAgent')} mono copy={log.http_user_agent || undefined}>
              {log.http_user_agent || '-'}
            </DetailItem>
          </dl>
        </Section>
        <LogRawBlock rawLog={log.raw_log} />
      </ModalBody>
    </ModalShell>
  );
}

// Column widths in px; the user agent takes what is left (at least UA_MIN).
const W = { time: 160, category: 104, ip: 144, host: 160, uri: 180, status: 64 };
const UA_MIN = 140;
const MIN_WIDTH = W.time + W.category + W.ip + W.host + W.uri + W.status + UA_MIN;
const headCell = 'sticky top-0 z-[1] whitespace-nowrap bg-surface pt-3 shadow-[inset_0_-1px_0_var(--border-subtle)]';
const timeCell =
  'sticky start-0 z-[1] whitespace-nowrap bg-surface text-caption tabular-nums text-fg-muted group-hover:bg-hover group-focus-visible:bg-hover';

export function BotFilterLogs() {
  const { t, i18n } = useTranslation('logs');
  const id = useId();
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(50);
  const [selectedLog, setSelectedLog] = useState<Log | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<BotCategory | ''>('');
  const [initialRange] = useState(defaultRange);
  const [startDate, setStartDate] = useState<Date | null>(initialRange.start);
  const [endDate, setEndDate] = useState<Date | null>(initialRange.end);
  const [searchInput, setSearchInput] = useState('');
  const debouncedSearch = useDebounce(searchInput, 300);
  const dateLocale = i18n.language === 'ko' ? ko : enUS;

  const filter: LogFilter = useMemo(() => ({
    log_type: 'access',
    block_reason: 'bot_filter',
    bot_category: categoryFilter || undefined,
    start_time: startDate?.toISOString(),
    end_time: endDate?.toISOString(),
    search: debouncedSearch || undefined,
  }), [categoryFilter, startDate, endDate, debouncedSearch]);

  const { data, isLoading, error, refetch, isFetching } = useQuery({
    queryKey: ['bot-filter-logs', filter, page, perPage],
    queryFn: () => fetchLogs(page, perPage, filter),
    refetchInterval: 60000,
  });

  // Base filter for stats (without category filter)
  const baseStatsFilter: LogFilter = useMemo(() => ({
    log_type: 'access',
    block_reason: 'bot_filter',
    start_time: startDate?.toISOString(),
    end_time: endDate?.toISOString(),
  }), [startDate, endDate]);

  // Fetch stats for each category in parallel using stats API (accurate COUNT)
  const categoryQueries = useQueries({
    queries: CATEGORIES.map(cat => ({
      queryKey: ['bot-filter-stats', cat, baseStatsFilter],
      queryFn: () => fetchLogStats({ ...baseStatsFilter, bot_category: cat }),
      refetchInterval: 60000,
    })),
  });

  // Fetch total blocked count using stats API (accurate COUNT)
  const { data: totalData } = useQuery({
    queryKey: ['bot-filter-total', baseStatsFilter],
    queryFn: () => fetchLogStats(baseStatsFilter),
    refetchInterval: 60000,
  });

  // Build stats from queries
  const categoryStats = useMemo(() => {
    const stats: Record<string, number> = {};
    categoryQueries.forEach((query, idx) => {
      stats[CATEGORIES[idx]] = query.data?.total_logs || 0;
    });
    return stats;
  }, [categoryQueries]);

  const sameTime = (a: Date | null, b: Date) => !!a && a.getTime() === b.getTime();
  const isFiltered =
    !!categoryFilter || !!searchInput || !sameTime(startDate, initialRange.start) || !sameTime(endDate, initialRange.end);

  const resetFilters = () => {
    const range = defaultRange();
    setCategoryFilter('');
    setSearchInput('');
    setStartDate(range.start);
    setEndDate(range.end);
    setPage(1);
  };

  const datePicker = (key: 'start' | 'end', selected: Date | null, onChange: (d: Date | null) => void) => (
    <DatePicker
      id={`${id}${key}`}
      selected={selected}
      onChange={onChange}
      showTimeSelect
      timeFormat="HH:mm"
      timeIntervals={30}
      dateFormat="MM-dd HH:mm"
      locale={dateLocale}
      wrapperClassName="block w-full"
    />
  );

  const rows = data?.data ?? [];

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('navigation:subTabs.logs.botFilter')}
        count={totalData ? totalData.total_logs.toLocaleString() : undefined}
        description={t('botFilter.subtitle')}
        actions={
          <Button
            leadingIcon={<IconRefresh className={isFetching ? 'animate-spin' : undefined} />}
            onClick={() => refetch()}
            title={t('botFilter.refreshHelp')}
          >
            {t('botFilter.refresh')}
          </Button>
        }
      />

      <StatStrip
        gridClassName="grid-cols-2 gap-3 md:grid-cols-3 lg:grid-cols-6"
        items={[
          { key: 'total', label: t('botFilter.totalBlocked'), value: (totalData?.total_logs || 0).toLocaleString() },
          ...CATEGORIES.map((key) => ({
            key,
            label: t(BOT_CATEGORY_CONFIG[key].labelKey),
            value: (categoryStats[key] || 0).toLocaleString(),
          })),
        ]}
      />

      <Card padding="sm" className="flex flex-col gap-3">
        <div className="grid grid-cols-2 gap-3 md:grid-cols-[repeat(2,minmax(0,10rem))_minmax(0,11rem)_minmax(12rem,1fr)_minmax(0,6rem)]">
          <FilterField id={`${id}start`} label={t('botFilter.filters.start')} help={t('botFilter.filters.startHelp')}>
            {datePicker('start', startDate, setStartDate)}
          </FilterField>
          <FilterField id={`${id}end`} label={t('botFilter.filters.end')} help={t('botFilter.filters.endHelp')}>
            {datePicker('end', endDate, setEndDate)}
          </FilterField>
          <FilterField id={`${id}category`} label={t('botFilter.filters.botCategory')} help={t('botFilter.filters.botCategoryHelp')}>
            <Select
              id={`${id}category`}
              value={categoryFilter}
              onChange={e => { setCategoryFilter(e.target.value as BotCategory | ''); setPage(1); }}
            >
              <option value="">{t('botFilter.filters.allCategories')}</option>
              {CATEGORIES.map((key) => (
                <option key={key} value={key}>{t(BOT_CATEGORY_CONFIG[key].labelKey)}</option>
              ))}
            </Select>
          </FilterField>
          <FilterField
            id={`${id}search`}
            label={t('botFilter.filters.search')}
            help={t('botFilter.filters.searchHelp')}
            // On a phone the search goes last, so category and rows per page share a line.
            className="col-span-2 max-md:order-last md:col-span-1"
          >
            <SearchInput
              id={`${id}search`}
              value={searchInput}
              onChange={e => { setSearchInput(e.target.value); setPage(1); }}
              onClear={() => { setSearchInput(''); setPage(1); }}
              clearLabel={t('common:buttons.clear')}
              placeholder={t('botFilter.filters.searchPlaceholder')}
            />
          </FilterField>
          <FilterField id={`${id}perPage`} label={t('botFilter.filters.perPage')} help={t('botFilter.filters.perPageHelp')}>
            <Select
              id={`${id}perPage`}
              value={perPage}
              onChange={e => { setPerPage(Number(e.target.value)); setPage(1); }}
            >
              <option value={25}>25</option>
              <option value={50}>50</option>
              <option value={100}>100</option>
            </Select>
          </FilterField>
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
        {isLoading ? (
          <EmptyState icon={<Spinner />} title={t('botFilter.loading')} />
        ) : error ? (
          <div className="p-5">
            <Notice tone="danger" role="alert">{t('botFilter.error')}</Notice>
          </div>
        ) : rows.length === 0 ? (
          isFiltered ? (
            <EmptyState
              icon={<IconSearch />}
              title={t('botFilter.empty')}
              description={t('common:table.emptyFilter')}
              action={<Button size="sm" onClick={resetFilters}>{t('filters.reset')}</Button>}
            />
          ) : (
            <EmptyState icon={<IconLogs />} title={t('botFilter.empty')} />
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
                <th className={`${headCell} start-0 z-[2]`} style={{ width: W.time }}>{t('botFilter.table.time')}</th>
                <th className={headCell} style={{ width: W.category }}>{t('botFilter.table.category')}</th>
                <th className={headCell} style={{ width: W.ip }}>{t('botFilter.table.clientIp')}</th>
                <th className={headCell} style={{ width: W.host }}>{t('botFilter.table.host')}</th>
                <th className={headCell}>{t('botFilter.table.userAgent')}</th>
                <th className={headCell} style={{ width: W.uri }}>{t('botFilter.table.uri')}</th>
                <th className={headCell} style={{ width: W.status }}>{t('botFilter.table.status')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((log) => (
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
                  <td className={timeCell}>{formatLogTime(log.timestamp, i18n.language)}</td>
                  <td><BotCategoryBadge category={log.bot_category} /></td>
                  <td className="truncate font-mono text-caption" title={log.client_ip}>{log.client_ip || '-'}</td>
                  <td className="truncate text-caption font-medium" title={log.host}>{log.host || '-'}</td>
                  <td className="truncate font-mono text-caption text-fg-muted" title={log.http_user_agent}>
                    {log.http_user_agent || '-'}
                  </td>
                  <td className="truncate font-mono text-caption" title={log.request_uri}>{log.request_uri || '-'}</td>
                  <td>{log.status_code ? <StatusCodeBadge code={log.status_code} /> : '-'}</td>
                </tr>
              ))}
            </tbody>
          </DataTable>
        )}

        {data && (data.has_more || page > 1) && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-subtle px-5 py-3">
            <span className="text-caption tabular-nums text-fg-muted">
              {t('botFilter.pageInfo', { page: data.page, total: data.total_pages, count: data.total })}{data.has_more && '+'}
            </span>
            <div className="flex gap-2">
              <Button size="sm" onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}>
                {t('botFilter.previous')}
              </Button>
              <Button size="sm" onClick={() => setPage(p => p + 1)} disabled={!data.has_more}>
                {t('botFilter.next')}
              </Button>
            </div>
          </div>
        )}
      </Card>

      {selectedLog && <BotLogDetailModal log={selectedLog} onClose={() => setSelectedLog(null)} />}
    </div>
  );
}

export default BotFilterLogs;
