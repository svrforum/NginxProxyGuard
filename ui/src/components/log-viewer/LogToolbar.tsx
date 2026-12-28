import React, { useId, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import type { UseQueryResult } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import type { LogFilter, LogStats } from '../../types/log';
import { VisualizationPanel, ColumnChooser, type AccessColumnKey } from './index';
import { StatStrip } from './StatStrip';

const STAT_GRID = 'grid-cols-2 gap-4 md:grid-cols-4';
import {
  Badge,
  Button,
  buttonClasses,
  Card,
  IconButton,
  IconChevronDown,
  IconRefresh,
  IconSettings,
  PageHeader,
  SearchInput,
  Select,
  Switch,
  cx,
} from '../ui';

interface LogToolbarProps {
  logType?: 'access' | 'error' | 'modsec' | 'stream';
  /** Set on the page of blocked requests, which asks for the reason first. */
  blocked?: false | { reason: LogFilter['block_reason']; onReason: (reason: LogFilter['block_reason']) => void };
  statsQuery: UseQueryResult<LogStats>;
  showVisualization: boolean;
  setShowVisualization: (v: boolean) => void;
  searchInput: string;
  setSearchInput: (v: string) => void;
  showAdvancedFilters: boolean;
  setShowAdvancedFilters: (v: boolean) => void;
  activeFilterCount: number;
  autoRefresh: boolean;
  setAutoRefresh: (v: boolean) => void;
  countdownRef: React.MutableRefObject<number>;
  countdownElRef: React.RefObject<HTMLSpanElement | null>;
  handleManualRefresh: () => void;
  logsFetching: boolean;
  lastRefreshLocaleTime: string;
  visibleColumns: Set<AccessColumnKey>;
  toggleColumn: (col: AccessColumnKey) => void;
  resetColumns: () => void;
  setShowSettings: (v: boolean) => void;
  setShowCollectionRules: (v: boolean) => void;
}

const titleKeys = {
  access: 'navigation:subTabs.logs.access',
  modsec: 'navigation:subTabs.logs.wafEvents',
  error: 'navigation:subTabs.logs.error',
  stream: 'navigation:subTabs.logs.stream',
} as const;

function FilterIcon() {
  return (
    <svg fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" viewBox="0 0 24 24">
      <path d="M3 5h18l-7 8.5V19l-4 2v-7.5z" />
    </svg>
  );
}

function ChartIcon() {
  return (
    <svg fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" viewBox="0 0 24 24">
      <path d="M4 20V10M10 20V4M16 20v-7M22 20H2" />
    </svg>
  );
}

function RulesIcon() {
  return (
    <svg fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" viewBox="0 0 24 24">
      <path d="M3 3l18 18M10.6 5.1A9.9 9.9 0 0 1 12 5c4.5 0 8.3 2.9 9.5 7a10 10 0 0 1-2.7 4.4M6.6 6.6A10 10 0 0 0 2.5 12c1.3 4.1 5 7 9.5 7a9.9 9.9 0 0 0 5.4-1.6M9.9 9.9a3 3 0 0 0 4.2 4.2" />
    </svg>
  );
}

/** Page header, summary tiles and the search/filter bar of a log screen. */
/**
 * A header action that shows its words from 640px up; on a phone it is the icon
 * alone, named by aria-label and title. Two elements, one shown per width.
 */
function WordedIconButton({ icon, label, onClick }: { icon: ReactNode; label: string; onClick: () => void }) {
  return (
    <>
      <span className="contents sm:hidden">
        <IconButton icon={icon} onClick={onClick} aria-label={label} title={label} />
      </span>
      <span className="hidden sm:contents">
        <Button leadingIcon={icon} onClick={onClick}>
          {label}
        </Button>
      </span>
    </>
  );
}

/** The reasons an access line can carry, in the order they are asked about. */
const REASONS = [
  ['waf', 'reasons.waf'],
  ['banned_ip', 'reasons.bannedIp'],
  ['filter_subscription', 'reasons.filterSubscription'],
  ['exploit_block', 'reasons.exploitBlock'],
  ['geo_block', 'reasons.geoBlock'],
  ['bot_filter', 'reasons.botFilter'],
  ['rate_limit', 'reasons.rateLimit'],
  ['uri_block', 'reasons.uriBlock'],
  ['access_denied', 'reasons.accessDenied'],
  ['cloud_provider_block', 'reasons.cloudBlock'],
] as const;

export function LogToolbar({
  logType,
  blocked,
  statsQuery,
  showVisualization,
  setShowVisualization,
  searchInput,
  setSearchInput,
  showAdvancedFilters,
  setShowAdvancedFilters,
  activeFilterCount,
  autoRefresh,
  setAutoRefresh,
  countdownRef,
  countdownElRef,
  handleManualRefresh,
  logsFetching,
  lastRefreshLocaleTime,
  visibleColumns,
  toggleColumn,
  resetColumns,
  setShowSettings,
  setShowCollectionRules,
}: LogToolbarProps) {
  const { t } = useTranslation(['logs', 'navigation']);
  const autoRefreshId = useId();
  const stats = statsQuery.data;

  const searchPlaceholder =
    logType === 'modsec'
      ? t('filters.searchWaf')
      : logType === 'error'
        ? t('filters.searchError')
        : logType === 'stream'
          ? t('filters.searchStream')
          : t('filters.searchAccess');

  return (
    <>
      <PageHeader
        title={t(blocked ? 'blocked.title' : titleKeys[logType ?? 'access'])}
        description={blocked ? t('blocked.description') : undefined}
        count={stats ? stats.total_logs.toLocaleString() : undefined}
        actions={
          <>
            <Button
              leadingIcon={<ChartIcon />}
              trailingIcon={<IconChevronDown className={cx('transition-transform', showVisualization && 'rotate-180')} />}
              aria-expanded={showVisualization}
              onClick={() => setShowVisualization(!showVisualization)}
            >
              {showVisualization ? t('viewer.hideCharts') : t('viewer.showCharts')}
            </Button>
            {logType === 'access' && !blocked && (
              <WordedIconButton
                icon={<RulesIcon />}
                label={t('collectionRules.button')}
                onClick={() => setShowCollectionRules(true)}
              />
            )}
            {!blocked && <WordedIconButton icon={<IconSettings />} label={t('viewer.settings')} onClick={() => setShowSettings(true)} />}
          </>
        }
      />

      {showVisualization && (
        <VisualizationPanel stats={stats} logType={logType} isLoading={statsQuery.isLoading} />
      )}

      {/* Summary tiles: plain numbers; only a 5xx count is coloured, because it is an alarm by itself. */}
      {logType === 'access' && !blocked && (
        <StatStrip
          gridClassName={STAT_GRID}
          items={[
            { key: 'total', label: t('stats.totalRequests'), value: stats?.access_logs.toLocaleString() || '0' },
            ...(stats?.top_status_codes?.slice(0, 3).map((stat) => ({
              key: String(stat.status_code),
              label: t('stats.status', { code: stat.status_code }),
              value: stat.count.toLocaleString(),
              tone: stat.status_code >= 500 ? ('danger' as const) : ('default' as const),
            })) ?? []),
          ]}
        />
      )}

      {logType === 'modsec' && (
        <StatStrip
          gridClassName={STAT_GRID}
          items={[
            { key: 'total', label: t('stats.wafEvents'), value: stats?.modsec_logs.toLocaleString() || '0' },
            ...(stats?.top_rule_ids?.slice(0, 3).map((stat) => ({
              key: String(stat.rule_id),
              label: (
                <span className="block truncate" title={stat.message}>
                  {t('stats.rule', { id: stat.rule_id })}
                </span>
              ),
              value: stat.count.toLocaleString(),
            })) ?? []),
          ]}
        />
      )}

      {logType === 'error' && (
        <StatStrip
          gridClassName={STAT_GRID}
          items={[{ key: 'total', label: t('stats.errorLogs'), value: stats?.error_logs.toLocaleString() || '0' }]}
        />
      )}

      {/* Search first, then the filters; refreshing sits at the end. */}
      <Card padding="sm" className="flex flex-wrap items-center gap-2">
        <SearchInput
          value={searchInput}
          onChange={(e) => setSearchInput(e.target.value)}
          onClear={() => setSearchInput('')}
          clearLabel={t('common:buttons.clear')}
          aria-label={searchPlaceholder}
          placeholder={searchPlaceholder}
          className="min-w-[200px] flex-1"
        />

        {blocked && (
          <div className="w-44 max-sm:w-full">
            <Select
              value={blocked.reason ?? 'blocked'}
              onChange={(e) => blocked.onReason(e.target.value as LogFilter['block_reason'])}
              aria-label={t('blocked.reason')}
            >
              <option value="blocked">{t('blocked.all')}</option>
              {REASONS.map(([value, label]) => (
                <option key={value} value={value}>
                  {t(label)}
                </option>
              ))}
            </Select>
          </div>
        )}

        {blocked && (blocked.reason === 'bot_filter' || blocked.reason === 'exploit_block') && (
          <Link to={blocked.reason === 'bot_filter' ? '/logs/bot-filter' : '/logs/exploit-blocks'} className={buttonClasses({ variant: 'ghost' })}>
            {t(blocked.reason === 'bot_filter' ? 'blocked.byBot' : 'blocked.byRule')}
          </Link>
        )}

        <Button
          leadingIcon={<FilterIcon />}
          aria-expanded={showAdvancedFilters}
          onClick={() => setShowAdvancedFilters(!showAdvancedFilters)}
          className={cx(showAdvancedFilters && 'bg-control-hover')}
        >
          {t('viewer.filters')}
          {activeFilterCount > 0 && (
            <Badge tone="accent" className="tabular-nums">
              {activeFilterCount}
            </Badge>
          )}
        </Button>

        {logType === 'access' && (
          <ColumnChooser visible={visibleColumns} onToggle={toggleColumn} onReset={resetColumns} />
        )}

        {/* The label is a <label> for the switch from 640px up (clicking it toggles); below, the
            switch keeps its name in aria-label and the countdown or "Auto" next to it. */}
        <div className="flex items-center gap-2 ps-1">
          <Switch
            id={autoRefreshId}
            checked={autoRefresh}
            onChange={setAutoRefresh}
            aria-label={t('viewer.autoRefresh')}
            title={autoRefresh ? t('viewer.autoRefreshOn') : t('viewer.autoRefreshOff')}
          />
          <label htmlFor={autoRefreshId} className="hidden cursor-pointer whitespace-nowrap text-label text-fg sm:inline">
            {t('viewer.autoRefresh')}
          </label>
          <span className="w-9 text-caption tabular-nums text-fg-muted" aria-hidden="true">
            {autoRefresh ? <span ref={countdownElRef}>{countdownRef.current}s</span> : <span className="sm:hidden">{t('viewer.auto')}</span>}
          </span>
        </div>

        <IconButton
          variant="ghost"
          icon={<IconRefresh className={cx(logsFetching && 'animate-spin')} />}
          onClick={handleManualRefresh}
          disabled={logsFetching}
          aria-label={t('viewer.refresh')}
          title={t('viewer.lastUpdated', { time: lastRefreshLocaleTime })}
        />
      </Card>
    </>
  );
}
