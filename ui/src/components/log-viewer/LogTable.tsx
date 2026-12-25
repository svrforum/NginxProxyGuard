import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import type { Log, LogFilter, LogListResponse } from '../../types/log';
import type { UseQueryResult } from '@tanstack/react-query';
import { LogRowTyped, type AccessColumnKey } from './index';
import { Link } from 'react-router-dom';
import { Button, buttonClasses, Card, DataTable, EmptyState, IconAlert, IconLogs, IconSearch, Select, Spinner, cx } from '../ui';

const PAGE_SIZE_OPTIONS = [25, 50, 100, 200];

interface LogTableProps {
  logType?: 'access' | 'error' | 'modsec' | 'stream';
  logsQuery: UseQueryResult<LogListResponse>;
  filter: LogFilter;
  page: number;
  perPage: number;
  changePerPage: (n: number) => void;
  goToNextPage: () => void;
  goToPrevPage: () => void;
  goToFirstPage: () => void;
  visibleColumns: Set<AccessColumnKey>;
  onFilterChange: (f: LogFilter) => void;
  onRowSelect: (log: Log) => void;
  onClientIPClick: (ip: string) => void;
  /** On the page of blocked requests: an empty list is good news there. */
  blocked?: boolean;
  /** The filter differs from the default: an empty result offers to reset it. */
  isFiltered?: boolean;
  onResetFilters?: () => void;
}

// Column widths (px, padding included): headers never wrap and every row stays
// one line. Widths fit the longest Korean and English header and a typical
// value (a dated 24-hour time, a full IPv4); longer values are cut and shown
// whole in the title and the detail dialog. Host takes a share of the width and
// the path / message column takes what is left; below the sum of the minimums
// the table scrolls sideways inside its own box (the page never does). The
// default access columns (see useColumnVisibility) fit with room for a classic
// scrollbar: nine in the 1280px layout (about 980px of table), eleven from 1536px.
const FLEX_MIN = 170;
const HOST_SHARE = '15%';
const HOST_MIN = 130;
const accessWidths: Record<AccessColumnKey, number> = {
  time: 150,
  host: HOST_MIN,
  ip: 136,
  country: 68,
  method: 72,
  uri: FLEX_MIN,
  status: 56,
  block: 104,
  size: 68,
  responseTime: 88,
  upstream: 136,
  userAgent: 220,
};

type SortKey = 'body_bytes_sent' | 'request_time';

export function LogTable({
  logType,
  blocked,
  logsQuery,
  filter,
  page,
  perPage,
  changePerPage,
  goToNextPage,
  goToPrevPage,
  goToFirstPage,
  visibleColumns,
  onFilterChange,
  onRowSelect,
  onClientIPClick,
  isFiltered = false,
  onResetFilters,
}: LogTableProps) {
  const { t } = useTranslation(['logs', 'common']);
  const perPageId = useId();

  // The header row sticks to the top of the table's scroll box and the time
  // column to its start, so both stay readable while scrolling either way.
  const headCell = 'sticky top-0 z-[1] whitespace-nowrap bg-surface pt-3 shadow-[inset_0_-1px_0_var(--border-subtle)]';
  const th = (label: string, width?: number | string, opts: { end?: boolean; first?: boolean; notOnPhone?: boolean } = {}) => (
    <th
      scope="col"
      style={width ? { width } : undefined}
      className={cx(headCell, opts.end && 'text-end', opts.first && 'start-0 z-[2]', opts.notOnPhone && 'max-sm:hidden')}
    >
      {label}
    </th>
  );

  // Size and response time sort on the server; the header is a button so the
  // keyboard reaches it, and aria-sort says which way the rows are ordered.
  const sortTh = (key: SortKey, label: string, width: number) => {
    const active = filter.sort_by === key;
    return (
      <th
        scope="col"
        style={{ width }}
        className={cx(headCell, 'text-end')}
        aria-sort={active ? (filter.sort_order === 'desc' ? 'descending' : 'ascending') : undefined}
      >
        <button
          type="button"
          className="-mx-1 inline-flex items-center gap-1 rounded-control-sm px-1 font-semibold hover:text-fg"
          onClick={() =>
            onFilterChange({
              ...filter,
              sort_by: key,
              sort_order: active && filter.sort_order === 'desc' ? 'asc' : 'desc',
            })
          }
        >
          {label}
          {active && <span aria-hidden="true">{filter.sort_order === 'desc' ? '↓' : '↑'}</span>}
        </button>
      </th>
    );
  };

  const has = (key: AccessColumnKey) => visibleColumns.has(key);

  // colSpan must match the rendered header cell count so the empty/loading row
  // spans the full width. Each log type has a fixed header count except access,
  // whose width is driven by the column-chooser state.
  const emptyColSpan =
    logType === 'access' ? visibleColumns.size : logType === 'modsec' || logType === 'stream' ? 8 : 4;

  const emptyText =
    logType === 'modsec'
      ? t('table.noWafEvents')
      : logType === 'error'
        ? t('table.noErrors')
        : logType === 'stream'
          ? t('table.noStream')
          : blocked
            ? t('blocked.none')
            : t('table.noLogs');

  // The flexible column needs room too: below this width the table scrolls
  // sideways inside its own box (the page never does).
  const minWidth =
    logType === 'access'
      ? [...visibleColumns].reduce((sum, key) => sum + accessWidths[key], 0)
      : logType === 'error'
        ? 150 + 84 + 136 + FLEX_MIN
        : logType === 'modsec'
          ? 150 + 120 + 136 + 68 + 72 + 150 + 140 + 140
          : 150 + HOST_MIN + 72 + 180 + 56 + 76 + 72 + 150;

  return (
    <Card padding="none" className="overflow-hidden">
      {/* Its own scroll box: the header and the horizontal scrollbar stay in view on long pages. */}
      <DataTable
        dense
        className="table-fixed [&_tbody_tr:first-child]:border-t-0 [&_td]:px-2 [&_th]:px-2"
        style={{ minWidth }}
        wrapperClassName="max-h-[max(24rem,calc(100dvh-9rem))] overflow-y-auto overscroll-contain"
      >
        <thead>
          {logType === 'access' && (
            <tr>
              {has('time') && th(t('table.columns.time'), accessWidths.time, { first: true })}
              {has('host') && th(t('table.columns.host'), HOST_SHARE)}
              {has('ip') && th(t('table.columns.ip'), accessWidths.ip)}
              {has('country') && th(t('table.columns.country'), accessWidths.country)}
              {has('method') && th(t('table.columns.method'), accessWidths.method)}
              {has('uri') && th(t('table.columns.path'))}
              {/* A phone shows these two under the time (LogRowTyped). */}
              {has('status') && th(t('table.columns.status'), accessWidths.status, { notOnPhone: has('time') })}
              {has('block') && th(t('table.columns.block'), accessWidths.block, { notOnPhone: has('time') })}
              {has('size') && sortTh('body_bytes_sent', t('table.columns.size'), accessWidths.size)}
              {has('responseTime') && sortTh('request_time', t('table.columns.responseTime'), accessWidths.responseTime)}
              {has('upstream') && th(t('table.columns.upstream'), accessWidths.upstream)}
              {has('userAgent') && th(t('table.columns.userAgent'), accessWidths.userAgent)}
            </tr>
          )}
          {logType === 'modsec' && (
            <tr>
              {th(t('table.columns.time'), 150, { first: true })}
              {th(t('table.columns.host'), '13%')}
              {th(t('table.columns.ip'), 136)}
              {th(t('table.columns.country'), 68)}
              {th(t('table.columns.ruleId'), 72)}
              {th(t('table.columns.ruleMessage'))}
              {th(t('table.columns.path'), '18%')}
              {th(t('table.columns.action'), 140)}
            </tr>
          )}
          {logType === 'error' && (
            <tr>
              {th(t('table.columns.time'), 150, { first: true })}
              {th(t('table.columns.severity'), 84)}
              {th(t('table.columns.ip'), 136)}
              {th(t('table.columns.error'))}
            </tr>
          )}
          {logType === 'stream' && (
            <tr>
              {th(t('table.columns.time'), 150, { first: true })}
              {th(t('table.columns.host'))}
              {th(t('table.columns.protocol'), 72)}
              {th(t('table.columns.ip'), 180)}
              {th(t('table.columns.status'), 56)}
              {th(t('table.columns.sent'), 76, { end: true })}
              {th(t('table.columns.duration'), 72, { end: true })}
              {th(t('table.columns.upstream'), 150)}
            </tr>
          )}
        </thead>
        <tbody>
          {/* An empty page arrives as `data: null`, not [], so test the length. */}
          {logsQuery.isLoading ? (
            <tr>
              <td colSpan={emptyColSpan}>
                <div className="flex items-center justify-center gap-2 py-10 text-fg-muted">
                  <Spinner size={18} />
                  {t('table.loading')}
                </div>
              </td>
            </tr>
          ) : logsQuery.isError && !logsQuery.data ? (
            // A failed load is not an empty log.
            <tr>
              <td colSpan={emptyColSpan}>
                <EmptyState
                  role="alert"
                  icon={<IconAlert />}
                  title={t('table.loadFailed')}
                  description={logsQuery.error.message}
                  action={
                    <Button size="sm" onClick={() => void logsQuery.refetch()} loading={logsQuery.isFetching}>
                      {t('common:buttons.retry')}
                    </Button>
                  }
                />
              </td>
            </tr>
          ) : !logsQuery.data?.data?.length ? (
            <tr>
              <td colSpan={emptyColSpan}>
                {isFiltered ? (
                  <EmptyState
                    icon={<IconSearch />}
                    title={emptyText}
                    description={t('common:table.emptyFilter')}
                    action={
                      onResetFilters && (
                        <Button size="sm" onClick={onResetFilters}>
                          {t('filters.reset')}
                        </Button>
                      )
                    }
                  />
                ) : (
                  <EmptyState
                    icon={<IconLogs />}
                    title={emptyText}
                    description={blocked && t('blocked.noneHint')}
                    action={blocked && <Link to="/waf/protection" className={buttonClasses({ size: 'sm' })}>{t('blocked.toProtection')}</Link>}
                  />
                )}
              </td>
            </tr>
          ) : (
            logsQuery.data?.data?.map((log) => (
              <LogRowTyped
                key={log.id}
                log={log}
                logType={logType}
                onClick={() => onRowSelect(log)}
                onClientIPClick={onClientIPClick}
                visibleColumns={logType === 'access' ? visibleColumns : undefined}
              />
            ))
          )}
        </tbody>
      </DataTable>

      {/* Pagination: Next follows the server's cursor, so there is no page-number jump. */}
      {logsQuery.data && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-subtle px-4 py-3">
          <div className="flex flex-wrap items-center gap-4">
            <p className="text-caption tabular-nums text-fg-muted">
              {t('pagination.showing', {
                start: (page - 1) * perPage + 1,
                end: Math.min(page * perPage, logsQuery.data.total),
                total: logsQuery.data.total.toLocaleString(),
              })}
            </p>
            <div className="flex items-center gap-2">
              <label htmlFor={perPageId} className="whitespace-nowrap text-caption text-fg-muted">
                {t('pagination.perPage')}
              </label>
              <Select
                id={perPageId}
                size="sm"
                value={perPage}
                onChange={(e) => changePerPage(parseInt(e.target.value))}
                className="w-20"
              >
                {PAGE_SIZE_OPTIONS.map((size) => (
                  <option key={size} value={size}>
                    {size}
                  </option>
                ))}
              </Select>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Button size="sm" onClick={goToFirstPage} disabled={page === 1} aria-label={t('pagination.first')} title={t('pagination.first')}>
              «
            </Button>
            <Button size="sm" onClick={goToPrevPage} disabled={page === 1}>
              {t('pagination.previous')}
            </Button>
            <span className="px-2 text-caption tabular-nums text-fg-muted">
              {t('pagination.page', {
                current: page,
                total: logsQuery.data.total_pages,
              })}
              {logsQuery.data.has_more && '+'}
            </span>
            <Button
              size="sm"
              onClick={goToNextPage}
              // Disable while fetching so a rapid double-click can't push
              // `page` ahead twice while `cursor` still points at the prior
              // tail — the second request would return the same chunk twice.
              disabled={!logsQuery.data.has_more || logsQuery.isFetching}
            >
              {t('pagination.next')}
            </Button>
          </div>
        </div>
      )}
    </Card>
  );
}
