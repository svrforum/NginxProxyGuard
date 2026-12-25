import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { fetchLogs, fetchLogStats, fetchLogSettings } from '../../api/logs';
import type { LogFilter, LogType } from '../../types/log';
import { useDebounce, getDefaultDateRange } from './utils';
import { usePageVisibility } from '../../hooks/usePageVisibility';

export const AUTO_REFRESH_INTERVAL = 15000;

// Values a link may put in the URL; anything else there is ignored.
const URL_STATUS_CLASSES: ReadonlySet<string> = new Set(['1xx', '2xx', '3xx', '4xx', '5xx']);
const URL_BLOCK_REASONS: ReadonlySet<string> = new Set<NonNullable<LogFilter['block_reason']>>([
  'blocked', 'none', 'waf', 'bot_filter', 'rate_limit', 'geo_block', 'exploit_block', 'banned_ip',
  'uri_block', 'cloud_provider_challenge', 'cloud_provider_block', 'access_denied', 'filter_subscription',
]);

/** The filters a link can carry in the URL. */
function filterFromParams(searchParams: URLSearchParams): Partial<LogFilter> {
  const fromUrl: Partial<LogFilter> = {};
  if (searchParams.get('start_time')) fromUrl.start_time = searchParams.get('start_time') || undefined;
  if (searchParams.get('end_time')) fromUrl.end_time = searchParams.get('end_time') || undefined;
  if (searchParams.get('client_ip')) fromUrl.client_ip = searchParams.get('client_ip') || undefined;
  if (searchParams.get('host')) fromUrl.host = searchParams.get('host') || undefined;
  if (searchParams.get('uri')) fromUrl.uri = searchParams.get('uri') || undefined;
  // The WAF rules page links to the events of one rule.
  const ruleId = Number(searchParams.get('rule_id'));
  if (Number.isInteger(ruleId) && ruleId > 0) fromUrl.rule_id = ruleId;
  // The dashboard's country list links here (#367).
  if (searchParams.get('geo_country_code')) fromUrl.geo_country_code = searchParams.get('geo_country_code') || undefined;
  // The dashboard's error rate (4xx, 5xx) and blocked counts (blocked) link here.
  const statusClasses = [...new Set(searchParams.getAll('status_classes'))].filter((c) => URL_STATUS_CLASSES.has(c));
  if (statusClasses.length) fromUrl.status_classes = statusClasses;
  const blockReason = searchParams.get('block_reason');
  if (blockReason && URL_BLOCK_REASONS.has(blockReason)) fromUrl.block_reason = blockReason as LogFilter['block_reason'];
  return fromUrl;
}

interface UseLogQueryArgs {
  logType?: 'access' | 'error' | 'modsec' | 'stream';
  defaultBlockReason?: LogFilter['block_reason'];
}

// Central data + filter state for the log viewer.
// Exposes filter setters, query results, auto-refresh handles and a manual
// refresh callback so the presentational pieces stay dumb.
export function useLogQuery({ logType, defaultBlockReason }: UseLogQueryArgs) {
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(50);
  const [filter, setFilter] = useState<LogFilter>(() => ({
    ...getDefaultDateRange(),
    ...(defaultBlockReason ? { block_reason: defaultBlockReason } : {}),
    ...filterFromParams(searchParams),
  }));
  const [autoRefresh, setAutoRefresh] = useState(true);
  const isVisible = usePageVisibility();
  // Pause polling on hidden tabs. React Query keeps the cache warm so the
  // user sees fresh data on return; the next refetch fires automatically.
  const shouldPoll = autoRefresh && isVisible;
  // Cursor for keyset pagination. Held alongside `page` for the legacy
  // OFFSET fallback — the backend uses cursor when set, otherwise OFFSET.
  // Cleared on filter/sort/perPage change and on "Previous"/"First" so the
  // user always sees consistent rows.
  const [cursor, setCursor] = useState<string | undefined>(undefined);
  // The time sort pages by OFFSET, so the pages after the first are pinned
  // to the moment page 1 was read (as_of); otherwise the logs stored
  // meanwhile shift them (#373). Page 1 stays live.
  const [asOf, setAsOf] = useState<string | undefined>(undefined);
  const countdownRef = useRef(AUTO_REFRESH_INTERVAL / 1000);
  const countdownElRef = useRef<HTMLSpanElement>(null);
  const [lastRefresh, setLastRefresh] = useState<Date>(new Date());
  const [searchInput, setSearchInput] = useState('');
  const debouncedSearch = useDebounce(searchInput, 300);

  // Reset page and filter when logType or defaultBlockReason changes. Not on
  // mount: the first filter already carries them, and a block reason from the
  // URL must survive.
  const resetFor = useRef({ logType, defaultBlockReason });
  useEffect(() => {
    if (resetFor.current.logType === logType && resetFor.current.defaultBlockReason === defaultBlockReason) return;
    resetFor.current = { logType, defaultBlockReason };
    setPage(1);
    setCursor(undefined);
    setFilter((prev) => ({
      ...prev,
      block_reason: defaultBlockReason || undefined,
    }));
  }, [logType, defaultBlockReason]);

  // A link with filters in the URL can arrive while this viewer is mounted:
  // the access log and WAF event routes render the same viewer, which keeps
  // its state (the log detail links to the WAF events of an address). Such a
  // link starts from a fresh filter, as a first visit does.
  const urlSearch = searchParams.toString();
  const appliedSearch = useRef(urlSearch);
  useEffect(() => {
    if (urlSearch === appliedSearch.current) return;
    appliedSearch.current = urlSearch;
    const fromUrl = filterFromParams(new URLSearchParams(urlSearch));
    if (Object.keys(fromUrl).length === 0) return;
    setFilter({
      ...getDefaultDateRange(),
      ...(defaultBlockReason ? { block_reason: defaultBlockReason } : {}),
      ...fromUrl,
    });
    // The fresh filter carries no search, so the box must not keep showing one.
    setSearchInput('');
    setPage(1);
    setCursor(undefined);
  }, [urlSearch, defaultBlockReason]);

  // Apply debounced search to filter
  useEffect(() => {
    setFilter((prev) => ({
      ...prev,
      search: debouncedSearch || undefined,
    }));
    setPage(1);
    setCursor(undefined);
  }, [debouncedSearch]);

  const effectiveFilter: LogFilter = useMemo(
    () => ({
      ...filter,
      log_type: logType as LogType,
    }),
    [filter, logType]
  );

  const activeFilterCount = useMemo(() => {
    let count = 0;
    if (filter.start_time) count++;
    if (filter.end_time) count++;
    if (filter.hosts?.length) count++;
    if (filter.client_ips?.length) count++;
    if (filter.uris?.length) count++;
    if (filter.user_agents?.length) count++;
    if (filter.host) count++;
    if (filter.client_ip) count++;
    if (filter.uri) count++;
    if (filter.user_agent) count++;
    if (filter.method) count++;
    if (filter.geo_country_code) count++;
    if (filter.status_codes?.length) count++;
    if (filter.status_classes?.length) count++;
    if (filter.min_size) count++;
    if (filter.max_size) count++;
    if (filter.min_request_time) count++;
    if (filter.block_reason) count++;
    if (filter.bot_category) count++;
    if (filter.exclude_ips?.length) count++;
    if (filter.exclude_user_agents?.length) count++;
    if (filter.exclude_uris?.length) count++;
    if (filter.exclude_hosts?.length) count++;
    if (filter.exclude_countries?.length) count++;
    if (filter.exclude_status_codes?.length || filter.exclude_status_classes?.length) count++;
    return count;
  }, [filter]);

  const filterKey = useMemo(() => JSON.stringify(effectiveFilter), [effectiveFilter]);

  const pageAsOf = page > 1 ? asOf : undefined;

  const logsQuery = useQuery({
    queryKey: ['logs', page, perPage, filterKey, cursor, pageAsOf],
    queryFn: () => fetchLogs(page, perPage, effectiveFilter, cursor, pageAsOf),
    refetchInterval: shouldPoll ? AUTO_REFRESH_INTERVAL : false,
  });

  const statsQuery = useQuery({
    queryKey: ['log-stats', filterKey],
    queryFn: () => fetchLogStats(effectiveFilter),
    refetchInterval: shouldPoll ? 60000 : false,
  });

  const settingsQuery = useQuery({
    queryKey: ['log-settings'],
    queryFn: fetchLogSettings,
  });

  useEffect(() => {
    if (logsQuery.dataUpdatedAt) {
      setLastRefresh(new Date(logsQuery.dataUpdatedAt));
      if (autoRefresh) {
        countdownRef.current = AUTO_REFRESH_INTERVAL / 1000;
        if (countdownElRef.current) {
          countdownElRef.current.textContent = `${countdownRef.current}s`;
        }
      }
    }
  }, [logsQuery.dataUpdatedAt, autoRefresh]);

  useEffect(() => {
    if (!autoRefresh) return;

    const timer = setInterval(() => {
      countdownRef.current = countdownRef.current <= 1
        ? AUTO_REFRESH_INTERVAL / 1000
        : countdownRef.current - 1;
      if (countdownElRef.current) {
        countdownElRef.current.textContent = `${countdownRef.current}s`;
      }
    }, 1000);

    return () => clearInterval(timer);
  }, [autoRefresh]);

  const handleManualRefresh = useCallback(() => {
    queryClient.invalidateQueries({ queryKey: ['logs'] });
    queryClient.invalidateQueries({ queryKey: ['log-stats'] });
    setLastRefresh(new Date());
    countdownRef.current = AUTO_REFRESH_INTERVAL / 1000;
    if (countdownElRef.current) {
      countdownElRef.current.textContent = `${countdownRef.current}s`;
    }
  }, [queryClient]);

  const handleFilterChange = useCallback((newFilter: LogFilter) => {
    setFilter(newFilter);
    setPage(1);
    setCursor(undefined);
  }, []);

  const handleRemoveFilter = useCallback((key: keyof LogFilter) => {
    setFilter((prev) => {
      const newFilter = { ...prev };
      delete newFilter[key];
      return newFilter;
    });
    setPage(1);
    setCursor(undefined);
  }, []);

  const handleClientIPClick = useCallback((ip: string) => {
    setFilter((prev) => {
      if (prev.client_ip === ip) {
        const next = { ...prev };
        delete next.client_ip;
        return next;
      }
      const next = { ...prev, client_ip: ip };
      delete next.client_ips;
      return next;
    });
    setPage(1);
    setCursor(undefined);
  }, []);

  // Sequential "Next" navigation — follows the cursor returned with the
  // current page, if any. The server returns one only for insert order
  // (sort_by=created_at); the time sort pages by OFFSET (#373).
  const goToNextPage = useCallback(() => {
    const next = logsQuery.data?.next_cursor;
    const pin = logsQuery.data?.as_of;
    setPage((p) => p + 1);
    setCursor(next);
    setAsOf((a) => a ?? pin);
  }, [logsQuery.data?.next_cursor, logsQuery.data?.as_of]);

  useEffect(() => {
    if (page === 1) setAsOf(undefined);
  }, [page]);

  // Backwards navigation. Cursor pagination is forward-only without a
  // history stack, so step back to OFFSET. Acceptable cost — Previous on
  // a deep page is rare and the OFFSET there is bounded by the page number.
  const goToPrevPage = useCallback(() => {
    setPage((p) => Math.max(1, p - 1));
    setCursor(undefined);
  }, []);

  const goToFirstPage = useCallback(() => {
    setPage(1);
    setCursor(undefined);
  }, []);

  // perPage changes invalidate any in-flight cursor: the cursor encodes the
  // tail of the previous page at the OLD perPage, so reusing it with a NEW
  // perPage produces a confusing row jump (page 3 of 100/page starting from
  // the last row of the old 50/page page 3). Reset to first page on change.
  const changePerPage = useCallback((n: number) => {
    setPerPage(n);
    setPage(1);
    setCursor(undefined);
  }, []);

  return {
    // state
    page,
    setPage,
    perPage,
    setPerPage,
    filter,
    searchInput,
    setSearchInput,
    autoRefresh,
    setAutoRefresh,
    lastRefresh,
    countdownRef,
    countdownElRef,
    activeFilterCount,
    // queries
    logsQuery,
    statsQuery,
    settingsQuery,
    // handlers
    handleManualRefresh,
    handleFilterChange,
    handleRemoveFilter,
    handleClientIPClick,
    goToNextPage,
    goToPrevPage,
    goToFirstPage,
    changePerPage,
    queryClient,
  };
}
