import { memo } from 'react';
import { useTranslation } from 'react-i18next';
import { BarChart } from './BarChart';
import { StatusCodeChart } from './StatusCodeChart';
import { Spinner } from '../../ui';
import type { VisualizationPanelProps } from '../types';

export const VisualizationPanel = memo(function VisualizationPanel({
  stats,
  logType,
  isLoading
}: VisualizationPanelProps) {
  const { t } = useTranslation(['logs', 'waf']);
  if (isLoading) {
    return (
      <div className="flex items-center justify-center gap-2 py-8 text-fg-muted">
        <Spinner size={18} />
        {t('charts.loading')}
      </div>
    );
  }

  if (!stats) return null;

  // Prepare data for charts
  const statusCodeData = stats.top_status_codes?.map(s => ({
    label: `${s.status_code}`,
    value: s.count
  })) || [];

  const topIPsData = stats.top_client_ips?.map(ip => ({
    label: ip.client_ip,
    value: ip.count
  })) || [];

  const topURIsData = stats.top_attacked_uris?.map(u => ({
    label: u.uri,
    value: u.count
  })) || [];

  const topRulesData = stats.top_rule_ids?.map(r => ({
    label: `${r.rule_id}: ${r.message?.slice(0, 30) || t('waf:policyManager.noDescription')}`,
    value: r.count
  })) || [];

  const topUserAgentsData = stats.top_user_agents?.map(ua => ({
    label: ua.user_agent.length > 50 ? ua.user_agent.slice(0, 50) + '...' : ua.user_agent,
    value: ua.count
  })) || [];

  const countryData = stats.top_countries?.slice(0, 10).map(c => ({
    label: `${c.country_code} (${c.country})`,
    value: c.count
  })) || [];

  return (
    <div>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
        {/* Status Codes Chart - access and stream logs */}
        {(logType === 'access' || logType === 'stream') && stats.top_status_codes && stats.top_status_codes.length > 0 && (
          <StatusCodeChart data={stats.top_status_codes} />
        )}

        {/* Top IPs */}
        {topIPsData.length > 0 && (
          <BarChart data={topIPsData} title={t('stats.topClientIps')} maxItems={8} />
        )}

        {/* Countries */}
        {countryData.length > 0 && (
          <BarChart data={countryData} title={t('stats.topCountries')} maxItems={8} />
        )}

        {/* Top User Agents */}
        {topUserAgentsData.length > 0 && (
          <BarChart data={topUserAgentsData} title={t('stats.topUserAgents')} maxItems={8} />
        )}

        {/* Top URIs - Access logs */}
        {logType === 'access' && topURIsData.length > 0 && (
          <BarChart data={topURIsData} title={t('stats.topUris')} maxItems={8} />
        )}

        {/* Top Rules - ModSec logs */}
        {logType === 'modsec' && topRulesData.length > 0 && (
          <BarChart data={topRulesData} title={t('stats.topWafRules')} maxItems={8} />
        )}

        {/* Status Code Bar Chart */}
        {(logType === 'access' || logType === 'stream') && statusCodeData.length > 0 && (
          <BarChart data={statusCodeData} title={t('stats.statusCodeDist')} maxItems={10} />
        )}
      </div>
    </div>
  );
});
