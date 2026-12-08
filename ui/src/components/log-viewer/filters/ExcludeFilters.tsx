import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { fetchDistinctHosts, fetchDistinctIPs, fetchDistinctUserAgents, fetchDistinctURIs } from '../../../api/logs';
import type { LogFilter } from '../../../types/log';
import { Badge, IconBan, IconChevronDown, cx } from '../../ui';
import { FilterField } from './FilterField';
import { StatusCodeFilter } from './StatusCodeFilter';
import { TagInput } from './TagInput';

interface ExcludeFiltersProps {
  filter: LogFilter;
  update: (key: keyof LogFilter, value: unknown) => void;
  logType?: 'access' | 'error' | 'modsec' | 'stream';
  quickStatusCodes: number[];
  fetchCountryCodes: (search: string) => Promise<string[]>;
}

/** The "exclude" half of the advanced filter panel, folded until opened or in use. */
export function ExcludeFilters({ filter, update, logType, quickStatusCodes, fetchCountryCodes }: ExcludeFiltersProps) {
  const { t } = useTranslation('logs');
  const id = useId();
  const activeCount =
    (filter.exclude_ips?.length ? 1 : 0) +
    (filter.exclude_user_agents?.length ? 1 : 0) +
    (filter.exclude_uris?.length ? 1 : 0) +
    (filter.exclude_hosts?.length ? 1 : 0) +
    (filter.exclude_countries?.length ? 1 : 0) +
    (filter.exclude_status_codes?.length || filter.exclude_status_classes?.length ? 1 : 0);
  const [open, setOpen] = useState(activeCount > 0);
  const list = (key: keyof LogFilter) => (values: string[]) => update(key, values.length > 0 ? values : undefined);

  return (
    <div className="mt-5 border-t border-subtle pt-4">
      <button
        type="button"
        onClick={() => setOpen(!open)}
        aria-expanded={open}
        aria-controls={`${id}fields`}
        className="inline-flex items-center gap-2 rounded-control-sm text-label text-fg hover:text-fg-muted"
      >
        <IconBan size={16} className="text-danger" />
        {t('filters.excludeFilters')}
        {activeCount > 0 && (
          <Badge tone="danger" className="tabular-nums">
            {activeCount}
          </Badge>
        )}
        <IconChevronDown size={16} className={cx('transition-transform', open && 'rotate-180')} />
      </button>
      {open && (
        <div id={`${id}fields`} className="mt-3 grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
          <FilterField id={`${id}ips`} label={t('filters.excludeIps')} help={t('filters.excludeIpsHelp')}>
            <TagInput
              id={`${id}ips`}
              values={filter.exclude_ips || []}
              onChange={list('exclude_ips')}
              placeholder={t('filters.placeholders.ipExample')}
              fetchSuggestions={fetchDistinctIPs}
              helpText={t('filters.tagInputHelp')}
            />
          </FilterField>

          {logType !== 'stream' && (
            <FilterField id={`${id}ua`} label={t('filters.excludeUserAgents')} help={t('filters.excludeUserAgentsHelp')}>
              <TagInput
                id={`${id}ua`}
                values={filter.exclude_user_agents || []}
                onChange={list('exclude_user_agents')}
                placeholder={t('filters.placeholders.userAgentExample')}
                fetchSuggestions={fetchDistinctUserAgents}
                helpText={t('filters.containsMatch')}
              />
            </FilterField>
          )}

          {logType !== 'stream' && (
            <FilterField id={`${id}uris`} label={t('filters.excludeUris')} help={t('filters.excludeUrisHelp')}>
              <TagInput
                id={`${id}uris`}
                values={filter.exclude_uris || []}
                onChange={list('exclude_uris')}
                placeholder={t('filters.placeholders.uriExample')}
                fetchSuggestions={fetchDistinctURIs}
                helpText={t('filters.containsMatch')}
              />
            </FilterField>
          )}

          <FilterField id={`${id}hosts`} label={t('filters.excludeHosts')} help={t('filters.excludeHostsHelp')}>
            <TagInput
              id={`${id}hosts`}
              values={filter.exclude_hosts || []}
              onChange={list('exclude_hosts')}
              placeholder={t('filters.placeholders.hostExample')}
              fetchSuggestions={fetchDistinctHosts}
              helpText={t('filters.tagInputHelp')}
            />
          </FilterField>

          <FilterField id={`${id}countries`} label={t('filters.excludeCountries')} help={t('filters.excludeCountriesHelp')}>
            <TagInput
              id={`${id}countries`}
              values={filter.exclude_countries || []}
              onChange={(values) => update('exclude_countries', values.length > 0 ? values.map(v => v.toUpperCase()) : undefined)}
              placeholder={t('filters.placeholders.countryCodeExample')}
              fetchSuggestions={fetchCountryCodes}
              helpText={t('filters.countryCodes')}
            />
          </FilterField>

          {(logType === 'access' || logType === 'stream') && (
            <FilterField
              id={`${id}status`}
              label={t('filters.excludeStatusCodes')}
              help={t('filters.excludeStatusCodesHelp')}
              className="md:col-span-2 lg:col-span-3"
            >
              <StatusCodeFilter
                inputId={`${id}status`}
                variant="exclude"
                codes={filter.exclude_status_codes || []}
                classes={filter.exclude_status_classes || []}
                quickCodes={quickStatusCodes}
                onChange={(codes, classes) => {
                  update('exclude_status_codes', codes.length ? codes : undefined);
                  update('exclude_status_classes', classes.length ? classes : undefined);
                }}
              />
            </FilterField>
          )}
        </div>
      )}
    </div>
  );
}
