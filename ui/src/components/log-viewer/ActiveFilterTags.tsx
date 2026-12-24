import { useTranslation } from 'react-i18next';
import type { LogFilter } from '../../types/log';
import { formatBytes } from './utils';
import { formatLogTime } from '../../utils/logTime';
import { Button, IconX, cx } from '../ui';

interface ActiveFilterTagsProps {
  filter: LogFilter;
  onRemove: (key: keyof LogFilter) => void;
  /** Puts every filter back to the default (the last two days, nothing else). */
  onReset?: () => void;
  /** True when the filter differs from the default, so there is something to reset. */
  canReset?: boolean;
}

export function ActiveFilterTags({ filter, onRemove, onReset, canReset = false }: ActiveFilterTagsProps) {
  const { t, i18n } = useTranslation('logs');
  const tags: { key: keyof LogFilter; label: string; value: string; isExclude?: boolean }[] = [];

  if (filter.start_time) tags.push({ key: 'start_time', label: t('filters.startDate'), value: formatLogTime(filter.start_time, i18n.language) });
  if (filter.end_time) tags.push({ key: 'end_time', label: t('filters.endDate'), value: formatLogTime(filter.end_time, i18n.language) });
  // Array filters (new multi-select)
  if (filter.hosts?.length) tags.push({ key: 'hosts', label: t('filters.host'), value: filter.hosts.join(', ') });
  if (filter.client_ips?.length) tags.push({ key: 'client_ips', label: t('filters.clientIp'), value: filter.client_ips.join(', ') });
  if (filter.uris?.length) tags.push({ key: 'uris', label: t('filters.uri'), value: filter.uris.join(', ') });
  if (filter.user_agents?.length) tags.push({ key: 'user_agents', label: t('filters.userAgentShort'), value: filter.user_agents.join(', ').slice(0, 50) + (filter.user_agents.join(', ').length > 50 ? '...' : '') });
  // Legacy single-value filters
  if (filter.host) tags.push({ key: 'host', label: t('filters.host'), value: filter.host });
  if (filter.client_ip) tags.push({ key: 'client_ip', label: t('filters.clientIp'), value: filter.client_ip });
  if (filter.uri) tags.push({ key: 'uri', label: t('filters.uri'), value: filter.uri });
  if (filter.user_agent) tags.push({ key: 'user_agent', label: t('filters.userAgentShort'), value: filter.user_agent.slice(0, 30) + '...' });
  if (filter.method) tags.push({ key: 'method', label: t('filters.method'), value: filter.method });
  if (filter.geo_country_code) tags.push({ key: 'geo_country_code', label: t('filters.country'), value: filter.geo_country_code });
  if (filter.status_codes?.length) tags.push({ key: 'status_codes', label: t('filters.statusCodes'), value: filter.status_codes.join(', ') });
  if (filter.status_classes?.length) tags.push({ key: 'status_classes', label: t('filters.statusClass'), value: filter.status_classes.join(', ') });
  if (filter.min_size) tags.push({ key: 'min_size', label: t('filters.minSize'), value: formatBytes(filter.min_size) });
  if (filter.max_size) tags.push({ key: 'max_size', label: t('filters.maxSize'), value: formatBytes(filter.max_size) });
  if (filter.min_request_time) tags.push({ key: 'min_request_time', label: t('filters.minRequestTime'), value: `>${filter.min_request_time}s` });
  if (filter.upstream_addr) tags.push({ key: 'upstream_addr', label: t('filters.upstreamAddr'), value: filter.upstream_addr });
  if (filter.upstream_status) tags.push({ key: 'upstream_status', label: t('filters.upstreamStatus'), value: filter.upstream_status });
  if (filter.block_reason) {
    const blockReasonLabels: Record<string, string> = {
      'blocked': t('filters.blockedAny'),
      'none': t('reasons.none'),
      'waf': t('reasons.waf'),
      'bot_filter': t('reasons.botFilter'),
      'rate_limit': t('reasons.rateLimit'),
      'geo_block': t('reasons.geoBlock'),
      'banned_ip': t('reasons.bannedIp'),
      'exploit_block': t('reasons.exploitBlock'),
      'uri_block': t('reasons.uriBlock'),
      'access_denied': t('reasons.accessDenied'),
      'cloud_provider_challenge': t('filters.cloudChallengeReason'),
      'cloud_provider_block': t('filters.cloudBlockReason'),
      'filter_subscription': t('reasons.filterSubscription'),
    };
    tags.push({ key: 'block_reason', label: t('filters.blockReason'), value: blockReasonLabels[filter.block_reason] || filter.block_reason });
  }
  if (filter.bot_category) {
    const botCategoryLabels: Record<string, string> = {
      'bad_bot': t('bots.badBot'),
      'ai_bot': t('bots.aiBot'),
      'suspicious': t('bots.suspicious'),
      'search_engine': t('bots.searchEngine'),
      'custom': t('bots.custom'),
    };
    tags.push({ key: 'bot_category', label: t('filters.botCategory'), value: botCategoryLabels[filter.bot_category] || filter.bot_category });
  }
  if (filter.sort_by && filter.sort_by !== 'timestamp') {
    const sortLabels: Record<string, string> = {
      'body_bytes_sent': t('sort.size'),
      'request_time': t('sort.requestTime'),
      'status_code': t('sort.statusCode'),
      'client_ip': t('sort.clientIp'),
      'host': t('sort.host'),
    };
    tags.push({ key: 'sort_by', label: t('filters.sortBy'), value: sortLabels[filter.sort_by] || filter.sort_by });
  }

  // Exclude filters (shown in the danger tone; the label says "exclude")
  if (filter.exclude_ips?.length) tags.push({ key: 'exclude_ips', label: t('filters.excludeIps'), value: filter.exclude_ips.join(', '), isExclude: true });
  if (filter.exclude_user_agents?.length) tags.push({ key: 'exclude_user_agents', label: t('filters.excludeUserAgents'), value: filter.exclude_user_agents.join(', '), isExclude: true });
  if (filter.exclude_uris?.length) tags.push({ key: 'exclude_uris', label: t('filters.excludeUris'), value: filter.exclude_uris.join(', '), isExclude: true });
  if (filter.exclude_hosts?.length) tags.push({ key: 'exclude_hosts', label: t('filters.excludeHosts'), value: filter.exclude_hosts.join(', '), isExclude: true });
  if (filter.exclude_countries?.length) tags.push({ key: 'exclude_countries', label: t('filters.excludeCountries'), value: filter.exclude_countries.join(', '), isExclude: true });
  if (filter.exclude_status_codes?.length) tags.push({ key: 'exclude_status_codes', label: t('filters.excludeStatusCodes'), value: filter.exclude_status_codes.join(', '), isExclude: true });
  if (filter.exclude_status_classes?.length) tags.push({ key: 'exclude_status_classes', label: t('filters.excludeStatusCodes'), value: filter.exclude_status_classes.join(', '), isExclude: true });

  if (tags.length === 0 && !canReset) return null;

  return (
    <div className="flex flex-wrap items-center gap-1.5" data-testid="active-filters">
      {tags.map((tag) => (
        <span
          key={tag.key}
          className={cx(
            'inline-flex h-8 max-w-full items-center gap-1 rounded-full ps-3 pe-1 text-[0.8125rem] leading-none',
            tag.isExclude ? 'bg-danger-subtle text-danger' : 'bg-control text-fg',
          )}
        >
          <span className={cx('shrink-0', tag.isExclude ? 'font-medium' : 'text-fg-muted')}>{tag.label}</span>
          <span className="min-w-0 max-w-[16rem] truncate font-semibold tabular-nums" title={tag.value}>
            {tag.value}
          </span>
          <button
            type="button"
            onClick={() => onRemove(tag.key)}
            aria-label={`${t('filters.remove')}: ${tag.label} ${tag.value}`}
            title={t('filters.remove')}
            className="grid size-6 shrink-0 place-items-center rounded-full hover:bg-control-hover"
          >
            <IconX size={14} />
          </button>
        </span>
      ))}
      {canReset && onReset && (
        <Button variant="ghost" size="sm" leadingIcon={<IconX />} onClick={onReset}>
          {t('filters.reset')}
        </Button>
      )}
    </div>
  );
}
