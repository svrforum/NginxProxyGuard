import { useCallback, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import type { Log, BlockReason, LogFilter } from "../types/log";

import {
  AdvancedFilterPanel,
  LogDetailModal,
  SettingsModal,
  CollectionRulesModal,
  ActiveFilterTags,
  useAccessColumnVisibility,
  getDefaultDateRange,
} from "./log-viewer";
import { useLogQuery } from "./log-viewer/useLogQuery";
import { LogToolbar } from "./log-viewer/LogToolbar";
import { LogTable } from "./log-viewer/LogTable";
import { ErrorBanner } from "./ui";
import { TIME, formatDateTime } from '../utils/dateTime';

interface LogViewerProps {
  logType?: "access" | "error" | "modsec" | "stream";
  defaultBlockReason?: BlockReason;
  /** The access log as the list of what was blocked: its own name, and the reason first. */
  blocked?: boolean;
}

export function LogViewer({ logType, defaultBlockReason: opensWith, blocked }: LogViewerProps) {
  const defaultBlockReason = blocked ? "blocked" : opensWith;
  const { t, i18n } = useTranslation("logs");
  const [selectedLog, setSelectedLog] = useState<Log | null>(null);
  const [showSettings, setShowSettings] = useState(false);
  const [showCollectionRules, setShowCollectionRules] = useState(false);
  const [showAdvancedFilters, setShowAdvancedFilters] = useState(false);
  const [showVisualization, setShowVisualization] = useState(false);
  const { visible: visibleColumns, toggle: toggleColumn, reset: resetColumns } = useAccessColumnVisibility();

  const {
    page,
    perPage,
    filter,
    searchInput,
    setSearchInput,
    autoRefresh,
    setAutoRefresh,
    lastRefresh,
    countdownRef,
    countdownElRef,
    activeFilterCount,
    logsQuery,
    statsQuery,
    settingsQuery,
    handleManualRefresh,
    handleFilterChange,
    handleRemoveFilter,
    handleClientIPClick,
    goToNextPage,
    goToPrevPage,
    goToFirstPage,
    changePerPage,
    queryClient,
  } = useLogQuery({ logType, defaultBlockReason });

  // The filter the screen opens with: the last two days (and the sub-page's
  // block reason). Anything else is a filter the operator set, so the reset
  // button and the "nothing matches" empty state appear.
  const [defaultRange] = useState(getDefaultDateRange);
  const isFiltered = useMemo(
    () =>
      !!searchInput ||
      Object.entries(filter).some(([key, value]) => {
        if (value === undefined || value === "" || (Array.isArray(value) && value.length === 0)) return false;
        if (key === "start_time" || key === "end_time") return value !== defaultRange[key];
        if (key === "block_reason") return value !== defaultBlockReason;
        return true;
      }),
    [filter, searchInput, defaultRange, defaultBlockReason]
  );

  // Same filter the advanced panel's reset applies: the default dates and nothing else.
  const handleResetFilters = useCallback(() => {
    setSearchInput("");
    const next: LogFilter = {
      ...getDefaultDateRange(),
      ...(defaultBlockReason ? { block_reason: defaultBlockReason } : {}),
    };
    handleFilterChange(next);
  }, [defaultBlockReason, handleFilterChange, setSearchInput]);

  return (
    <div className="space-y-4">
      <LogToolbar
        logType={logType}
        blocked={blocked && {
          reason: filter.block_reason,
          onReason: (block_reason) => handleFilterChange({ ...filter, block_reason, bot_category: undefined }),
        }}
        statsQuery={statsQuery}
        showVisualization={showVisualization}
        setShowVisualization={setShowVisualization}
        searchInput={searchInput}
        setSearchInput={setSearchInput}
        showAdvancedFilters={showAdvancedFilters}
        setShowAdvancedFilters={setShowAdvancedFilters}
        activeFilterCount={activeFilterCount}
        autoRefresh={autoRefresh}
        setAutoRefresh={setAutoRefresh}
        countdownRef={countdownRef}
        countdownElRef={countdownElRef}
        handleManualRefresh={handleManualRefresh}
        logsFetching={logsQuery.isFetching}
        lastRefreshLocaleTime={formatDateTime(lastRefresh, TIME, i18n.language)}
        visibleColumns={visibleColumns}
        toggleColumn={toggleColumn}
        resetColumns={resetColumns}
        setShowSettings={setShowSettings}
        setShowCollectionRules={setShowCollectionRules}
      />

      {/* Advanced Filters Panel */}
      {showAdvancedFilters && (
        <AdvancedFilterPanel
          filter={filter}
          onFilterChange={handleFilterChange}
          logType={logType}
          onClose={() => setShowAdvancedFilters(false)}
        />
      )}

      {/* Active Filter Tags */}
      <ActiveFilterTags
        filter={filter}
        onRemove={handleRemoveFilter}
        onReset={handleResetFilters}
        canReset={isFiltered}
      />

      {/* The rows below are from before the failure. */}
      {logsQuery.isError && logsQuery.data && (
        <ErrorBanner
          title={t("table.refreshFailed")}
          detail={logsQuery.error.message}
          onRetry={() => void logsQuery.refetch()}
        />
      )}

      {/* Log Table */}
      <LogTable
        logType={logType}
        blocked={blocked}
        logsQuery={logsQuery}
        filter={filter}
        page={page}
        perPage={perPage}
        changePerPage={changePerPage}
        goToNextPage={goToNextPage}
        goToPrevPage={goToPrevPage}
        goToFirstPage={goToFirstPage}
        visibleColumns={visibleColumns}
        onFilterChange={handleFilterChange}
        onRowSelect={setSelectedLog}
        onClientIPClick={handleClientIPClick}
        isFiltered={isFiltered}
        onResetFilters={handleResetFilters}
      />

      {/* Modals */}
      {selectedLog && (
        <LogDetailModal
          log={selectedLog}
          onClose={() => setSelectedLog(null)}
          onRuleDisabled={() => {
            queryClient.invalidateQueries({ queryKey: ["waf-rules"] });
            queryClient.invalidateQueries({ queryKey: ["waf-hosts"] });
          }}
        />
      )}

      {showSettings && settingsQuery.data && (
        <SettingsModal
          settings={settingsQuery.data}
          onClose={() => setShowSettings(false)}
        />
      )}

      {showCollectionRules && (
        <CollectionRulesModal onClose={() => setShowCollectionRules(false)} />
      )}
    </div>
  );
}
