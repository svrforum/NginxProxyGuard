import { useState, useCallback, useId } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import DatePicker from 'react-datepicker';
import { ko } from 'date-fns/locale';
import {
  fetchDistinctHosts, fetchDistinctIPs, fetchDistinctUserAgents,
  fetchDistinctCountries, fetchDistinctURIs, fetchDistinctMethods
} from '../../api/logs';
import type { LogFilter, CountryStat } from '../../types/log';
import { TagInput, StatusCodeFilter, FilterField, ExcludeFilters } from './filters';
import { Button, Card, IconButton, IconX, Input, Select } from '../ui';
import { LogFilterPresets } from './LogFilterPresets';
import { getDefaultDateRange } from './utils';

interface AdvancedFilterPanelProps {
  filter: LogFilter;
  onFilterChange: (filter: LogFilter) => void;
  logType?: 'access' | 'error' | 'modsec' | 'stream';
  onClose: () => void;
}

export function AdvancedFilterPanel({ filter, onFilterChange, logType, onClose }: AdvancedFilterPanelProps) {
  const { t, i18n } = useTranslation('logs');
  const [localFilter, setLocalFilter] = useState<LogFilter>(filter);
  const id = useId();

  const countriesQuery = useQuery({
    queryKey: ['log-countries'],
    queryFn: fetchDistinctCountries,
    staleTime: 60000,
  });

  // Wrapper function to convert CountryStat[] to string[] for TagInput
  const fetchCountryCodes = useCallback(async (search: string): Promise<string[]> => {
    const countries = countriesQuery.data || [];
    const searchLower = search.toLowerCase();
    return countries
      .filter(c => c.country_code.toLowerCase().includes(searchLower) ||
                   (c.country && c.country.toLowerCase().includes(searchLower)))
      .map(c => c.country_code)
      .slice(0, 20);
  }, [countriesQuery.data]);

  const methodsQuery = useQuery({
    queryKey: ['log-methods'],
    queryFn: fetchDistinctMethods,
    staleTime: 60000,
  });

  const handleApply = () => {
    onFilterChange(localFilter);
    onClose();
  };

  const handleReset = () => {
    const defaultDates = getDefaultDateRange();
    const resetFilter: LogFilter = {
      log_type: filter.log_type,
      ...defaultDates,
    };
    setLocalFilter(resetFilter);
    onFilterChange(resetFilter);
    onClose();
  };

  const updateFilter = (key: keyof LogFilter, value: unknown) => {
    setLocalFilter(prev => ({
      ...prev,
      [key]: value === '' ? undefined : value,
    }));
  };

  // Status code options
  // One-click chips for the codes operators reach for most. Anything else -
  // 499, 444, Cloudflare's 52x - is reachable by typing it, which the old
  // fixed list made impossible.
  const quickStatusCodes = logType === 'stream' ? [200, 400, 403, 500, 502, 503] : [200, 301, 302, 304, 400, 401, 403, 404, 429, 499, 500, 502, 503, 504];

  const list = (key: keyof LogFilter) => (values: string[]) => updateFilter(key, values.length > 0 ? values : undefined);

  // Typed dates keep working: the field takes "yyyy-MM-dd HH:mm" from the keyboard.
  const datePicker = (key: 'start_time' | 'end_time', placeholder: string) => (
    <DatePicker
      id={`${id}${key}`}
      selected={localFilter[key] ? new Date(localFilter[key] as string) : null}
      onChange={(date: Date | null) => updateFilter(key, date ? date.toISOString() : undefined)}
      showTimeSelect
      timeFormat="HH:mm"
      timeIntervals={15}
      dateFormat="yyyy-MM-dd HH:mm"
      locale={i18n.language === 'ko' ? ko : undefined}
      placeholderText={placeholder}
      isClearable
      ariaLabelClose={t('common:buttons.clear')}
      wrapperClassName="block w-full"
      {...(key === 'start_time'
        ? { maxDate: localFilter.end_time ? new Date(localFilter.end_time) : undefined }
        : { minDate: localFilter.start_time ? new Date(localFilter.start_time) : undefined })}
    />
  );

  return (
    <Card padding="md" data-testid="advanced-filters">
      <div className="mb-4 flex items-center justify-between gap-2">
        <h3 className="text-title-2 text-fg">{t('viewer.advancedFilters')}</h3>
        <IconButton
          variant="ghost"
          size="sm"
          icon={<IconX />}
          onClick={onClose}
          aria-label={t('common:buttons.close')}
          title={t('common:buttons.close')}
        />
      </div>

      <LogFilterPresets
        logType={logType ?? 'access'}
        currentFilter={localFilter}
        onLoad={(f) => { setLocalFilter(f); onFilterChange(f); }}
      />

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
        <FilterField id={`${id}start_time`} label={t('filters.startDate')} help={t('filters.startDateHelp')}>
          {datePicker('start_time', t('filters.startDate'))}
        </FilterField>
        <FilterField id={`${id}end_time`} label={t('filters.endDate')} help={t('filters.endDateHelp')}>
          {datePicker('end_time', t('filters.endDate'))}
        </FilterField>

        <FilterField id={`${id}hosts`} label={t('filters.host')} help={t('filters.hostHelp')}>
          <TagInput
            id={`${id}hosts`}
            values={localFilter.hosts || []}
            onChange={list('hosts')}
            placeholder={t('filters.hostPlaceholder')}
            fetchSuggestions={fetchDistinctHosts}
            helpText={t('filters.tagInputHelp')}
          />
        </FilterField>

        <FilterField id={`${id}ips`} label={t('filters.clientIp')} help={t('filters.clientIpHelp')}>
          <TagInput
            id={`${id}ips`}
            values={localFilter.client_ips || []}
            onChange={list('client_ips')}
            placeholder={t('filters.ipPlaceholder')}
            fetchSuggestions={fetchDistinctIPs}
            helpText={t('filters.tagInputHelp')}
          />
        </FilterField>

        {logType !== 'stream' && (
          <FilterField id={`${id}uris`} label={t('filters.uri')} help={t('filters.uriHelp')}>
            <TagInput
              id={`${id}uris`}
              values={localFilter.uris || []}
              onChange={list('uris')}
              placeholder={t('filters.uriPlaceholder')}
              fetchSuggestions={fetchDistinctURIs}
              helpText={t('filters.tagInputHelp')}
            />
          </FilterField>
        )}

        {logType !== 'stream' && (
          <FilterField id={`${id}ua`} label={t('filters.userAgent')} help={t('filters.userAgentHelp')}>
            <TagInput
              id={`${id}ua`}
              values={localFilter.user_agents || []}
              onChange={list('user_agents')}
              placeholder={t('filters.userAgentPlaceholder')}
              fetchSuggestions={fetchDistinctUserAgents}
              helpText={t('filters.tagInputHelp')}
            />
          </FilterField>
        )}

        {logType === 'access' && (
          <FilterField id={`${id}method`} label={t('filters.method')} help={t('filters.methodHelp')}>
            <Select id={`${id}method`} value={localFilter.method || ''} onChange={(e) => updateFilter('method', e.target.value)}>
              <option value="">{t('filters.allMethods')}</option>
              {methodsQuery.data?.map(method => (
                <option key={method} value={method}>{method}</option>
              ))}
            </Select>
          </FilterField>
        )}

        <FilterField id={`${id}country`} label={t('filters.country')} help={t('filters.countryHelp')}>
          <Select
            id={`${id}country`}
            value={localFilter.geo_country_code || ''}
            onChange={(e) => updateFilter('geo_country_code', e.target.value)}
          >
            <option value="">{t('filters.allCountries')}</option>
            {countriesQuery.data?.map((c: CountryStat) => (
              <option key={c.country_code} value={c.country_code}>
                {c.country_code} - {c.country} ({c.count.toLocaleString()})
              </option>
            ))}
          </Select>
        </FilterField>

        {logType === 'modsec' && (
          <FilterField id={`${id}rule`} label={t('filters.ruleId')} help={t('filters.ruleIdHelp')}>
            <Input
              id={`${id}rule`}
              inputMode="numeric"
              value={localFilter.rule_id || ''}
              onChange={(e) => {
                const value = e.target.value;
                // Only allow numeric input
                if (value === '' || /^\d+$/.test(value)) {
                  updateFilter('rule_id', value ? parseInt(value) : undefined);
                }
              }}
              placeholder={t('filters.ruleIdPlaceholder')}
            />
          </FilterField>
        )}

        {/* Status codes: classes, common codes, or anything typed */}
        {(logType === 'access' || logType === 'stream') && (
          <FilterField
            id={`${id}status`}
            label={t('filters.statusCodes')}
            help={t('filters.statusCodesHelp')}
            className="md:col-span-2"
          >
            <StatusCodeFilter
              inputId={`${id}status`}
              codes={localFilter.status_codes || []}
              classes={localFilter.status_classes || []}
              quickCodes={quickStatusCodes}
              onChange={(codes, classes) => {
                updateFilter('status_codes', codes.length ? codes : undefined);
                updateFilter('status_classes', classes.length ? classes : undefined);
              }}
            />
          </FilterField>
        )}

        {logType === 'access' && (
          <>
            <FilterField id={`${id}min`} label={t('filters.minSize')} help={t('filters.minSizeHelp')}>
              <Input
                id={`${id}min`}
                type="number"
                value={localFilter.min_size || ''}
                onChange={(e) => updateFilter('min_size', e.target.value ? parseInt(e.target.value) : undefined)}
                placeholder="0"
                min="0"
              />
            </FilterField>
            <FilterField id={`${id}max`} label={t('filters.maxSize')} help={t('filters.maxSizeHelp')}>
              <Input
                id={`${id}max`}
                type="number"
                value={localFilter.max_size || ''}
                onChange={(e) => updateFilter('max_size', e.target.value ? parseInt(e.target.value) : undefined)}
                placeholder={t('filters.noLimit')}
                min="0"
              />
            </FilterField>
            {/* Slow requests */}
            <FilterField id={`${id}rt`} label={t('filters.minRequestTime')} help={t('filters.requestTimeHelp')}>
              <Input
                id={`${id}rt`}
                type="number"
                step="0.1"
                value={localFilter.min_request_time || ''}
                onChange={(e) => updateFilter('min_request_time', e.target.value ? parseFloat(e.target.value) : undefined)}
                placeholder="0"
                min="0"
              />
            </FilterField>
            {/* Upstream address and status (#109) */}
            <FilterField id={`${id}ua-addr`} label={t('filters.upstreamAddr')} help={t('filters.upstreamAddrHelp')}>
              <Input
                id={`${id}ua-addr`}
                value={localFilter.upstream_addr || ''}
                onChange={(e) => updateFilter('upstream_addr', e.target.value || undefined)}
                placeholder={t('filters.upstreamAddrPlaceholder')}
              />
            </FilterField>
            <FilterField id={`${id}ua-status`} label={t('filters.upstreamStatus')} help={t('filters.upstreamStatusHelp')}>
              <Input
                id={`${id}ua-status`}
                value={localFilter.upstream_status || ''}
                onChange={(e) => updateFilter('upstream_status', e.target.value || undefined)}
                placeholder={t('filters.upstreamStatusPlaceholder')}
              />
            </FilterField>
            <FilterField id={`${id}block`} label={t('filters.blockReason')} help={t('filters.blockReasonHelp')}>
              <Select
                id={`${id}block`}
                value={localFilter.block_reason || ''}
                onChange={(e) => updateFilter('block_reason', e.target.value || undefined)}
              >
                <option value="">{t('filters.allRequests')}</option>
                <option value="blocked">{t('filters.blockedAny')}</option>
                <option value="none">{t('reasons.none')}</option>
                {/* Only WAF events carry it; a filter saved with it still shows it. */}
                {localFilter.block_reason === 'waf' && <option value="waf">{t('reasons.waf')}</option>}
                <option value="bot_filter">{t('reasons.botFilter')}</option>
                <option value="rate_limit">{t('reasons.rateLimit')}</option>
                <option value="geo_block">{t('reasons.geoBlock')}</option>
                <option value="banned_ip">{t('reasons.bannedIp')}</option>
                <option value="exploit_block">{t('reasons.exploitBlock')}</option>
                <option value="uri_block">{t('reasons.uriBlock')}</option>
                <option value="access_denied">{t('reasons.accessDenied')}</option>
                <option value="cloud_provider_challenge">{t('filters.cloudChallengeReason')}</option>
                <option value="cloud_provider_block">{t('filters.cloudBlockReason')}</option>
                <option value="filter_subscription">{t('reasons.filterSubscription')}</option>
              </Select>
            </FilterField>
          </>
        )}

        {logType === 'access' && localFilter.block_reason === 'bot_filter' && (
          <FilterField id={`${id}bot`} label={t('filters.botCategory')} help={t('filters.botCategoryHelp')}>
            <Select
              id={`${id}bot`}
              value={localFilter.bot_category || ''}
              onChange={(e) => updateFilter('bot_category', e.target.value || undefined)}
            >
              <option value="">{t('filters.allBots')}</option>
              <option value="bad_bot">{t('bots.badBot')}</option>
              <option value="ai_bot">{t('bots.aiBot')}</option>
              <option value="suspicious">{t('bots.suspicious')}</option>
              <option value="search_engine">{t('bots.searchEngine')}</option>
              <option value="custom">{t('bots.custom')}</option>
            </Select>
          </FilterField>
        )}

        <FilterField id={`${id}sort`} label={t('filters.sortBy')} help={t('filters.sortByHelp')}>
          <Select
            id={`${id}sort`}
            value={localFilter.sort_by || 'timestamp'}
            onChange={(e) => updateFilter('sort_by', e.target.value as LogFilter['sort_by'])}
          >
            <option value="timestamp">{t('sort.time')}</option>
            <option value="body_bytes_sent">{t('sort.size')}</option>
            <option value="request_time">{t('sort.requestTime')}</option>
            <option value="status_code">{t('sort.statusCode')}</option>
            <option value="client_ip">{t('sort.clientIp')}</option>
            <option value="host">{t('sort.host')}</option>
          </Select>
        </FilterField>
        <FilterField id={`${id}order`} label={t('filters.sortOrder')} help={t('filters.sortOrderHelp')}>
          <Select
            id={`${id}order`}
            value={localFilter.sort_order || 'desc'}
            onChange={(e) => updateFilter('sort_order', e.target.value as 'asc' | 'desc')}
          >
            <option value="desc">{t('sort.desc')}</option>
            <option value="asc">{t('sort.asc')}</option>
          </Select>
        </FilterField>
      </div>

      <ExcludeFilters
        filter={localFilter}
        update={updateFilter}
        logType={logType}
        quickStatusCodes={quickStatusCodes}
        fetchCountryCodes={fetchCountryCodes}
      />

      <div className="mt-5 flex justify-end gap-2 border-t border-subtle pt-4">
        <Button onClick={handleReset}>{t('filters.reset')}</Button>
        <Button variant="primary" onClick={handleApply}>
          {t('filters.apply')}
        </Button>
      </div>
    </Card>
  );
}
