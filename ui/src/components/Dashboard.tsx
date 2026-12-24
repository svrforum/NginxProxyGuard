import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { getDashboard, runSelfCheck, getContainerStats, getGeoIPStats } from '../api/settings';
import HostResourcesSection from './dashboard/HostResourcesSection';
import HostHistoryCharts from './dashboard/HostHistoryCharts';
import StorageAlertBanner from './dashboard/StorageAlertBanner';
import AttentionCard from './dashboard/AttentionCard';
import { FirstHostCard } from './dashboard/FirstHostCard';
import ContainerStatsSection from './dashboard/ContainerStatsSection';
import SecurityCard from './dashboard/SecurityCard';
import TopLists from './dashboard/TopLists';
import GeoSection from './dashboard/GeoSection';
import { formatNumber, splitBytes } from './dashboard/format';
import { useDashboardLinks } from './dashboard/links';
import { StatLink } from './dashboard/StatLink';
import { HelpTip } from './common/HelpTip';
import { usePermissions } from '../hooks/usePermissions';
import { Badge, Button, Card, IconButton, IconRefresh, Notice, PageHeader, Skeleton, StatCard } from './ui';

// Error rate counts 4xx as well as 5xx, and scanners alone keep a public home
// server at several percent, so the tile only turns at a level worth a look.
const ERROR_RATE_WARN = 25;

function DashboardSkeleton() {
  return (
    <div className="grid grid-cols-2 gap-3 @4xl:grid-cols-4 @4xl:gap-4" aria-hidden="true">
      {[0, 1, 2, 3].map((i) => (
        <Card key={i} className="flex flex-col gap-3">
          <Skeleton className="h-4 w-20" />
          <Skeleton className="h-8 w-24" />
          <Skeleton className="h-3 w-16" />
        </Card>
      ))}
      <Card className="col-span-2 h-64" />
      <Card className="col-span-2 h-64" />
    </div>
  );
}

export default function Dashboard() {
  const { t } = useTranslation('dashboard');
  const { can } = usePermissions();
  const chartsId = useId();
  const [showCharts, setShowCharts] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const { data: dashboard, isLoading, error, refetch, dataUpdatedAt } = useQuery({
    queryKey: ['dashboard'],
    queryFn: getDashboard,
    refetchInterval: 60000,
  });
  // The numbers cover the 24 hours before they were read; their links open that span.
  const links = useDashboardLinks(dataUpdatedAt);

  const { data: selfCheck, isFetching: checking, isError: checkFailed, refetch: runCheck } = useQuery({
    queryKey: ['selfCheck'],
    queryFn: runSelfCheck,
    enabled: false,
  });

  const { data: containerStats } = useQuery({
    queryKey: ['containerStats'],
    queryFn: getContainerStats,
    refetchInterval: 60000,
  });

  const { data: geoIPStats, isLoading: geoIPLoading } = useQuery({
    queryKey: ['geoIPStats'],
    queryFn: () => getGeoIPStats(24),
    refetchInterval: 120000,
  });

  // Spinner only for a refresh the user asked for, not the minute-by-minute one.
  const onRefresh = () => {
    setRefreshing(true);
    refetch().finally(() => setRefreshing(false));
  };

  const header = (
    <PageHeader
      title={t('title')}
      actions={
        <>
          <Button onClick={() => runCheck()} loading={checking}>
            {t('actions.selfCheck')}
          </Button>
          <IconButton
            icon={<IconRefresh />}
            aria-label={t('actions.refresh')}
            title={t('actions.refresh')}
            loading={refreshing}
            onClick={onRefresh}
          />
        </>
      }
    />
  );

  if (isLoading) {
    return (
      <div className="@container flex flex-col gap-4">
        {header}
        <DashboardSkeleton />
      </div>
    );
  }

  if (error) {
    return (
      <div className="@container flex flex-col gap-4">
        {header}
        <Notice
          role="alert"
          tone="danger"
          action={
            <Button size="sm" variant="secondary" onClick={() => refetch()}>
              {t('common:buttons.retry')}
            </Button>
          }
        >
          {t('errors.loadFailed')}
        </Notice>
      </div>
    );
  }

  const [bandwidth, bandwidthUnit] = splitBytes(dashboard?.total_bandwidth_24h || 0);
  const errorRate = dashboard?.error_rate_24h || 0;
  const errorRateHigh = errorRate >= ERROR_RATE_WARN;
  const healthy = selfCheck?.status === 'healthy';

  return (
    <div className="@container flex flex-col gap-4">
      {header}

      {/* Self Check Result */}
      {checkFailed && !checking ? (
        <Notice role="alert" tone="danger">
          {t('actions.selfCheck')}: {t('common:status.failed')}
        </Notice>
      ) : (
        selfCheck && (
          <Notice role="status" tone={healthy ? 'success' : 'warning'}>
            <span className="font-medium">
              {t('status.systemStatus', { status: healthy ? t('status.healthy') : t('status.unhealthy') })}
            </span>
          </Notice>
        )
      )}

      {/* A disk filling up (D4): above the rest of the dashboard on purpose. */}
      <StorageAlertBanner storage={dashboard?.storage} />
      {dashboard?.total_proxy_hosts === 0 && can('proxy:write') ? <FirstHostCard /> : <AttentionCard />}

      {/* Traffic (24h): neutral numbers; colour only when the error rate is an alarm. */}
      <div className="grid grid-cols-2 gap-3 @4xl:grid-cols-4 @4xl:gap-4">
        <StatCard
          label={t('stats.requests')}
          value={formatNumber(dashboard?.total_requests_24h || 0)}
          caption={t('stats.last24h')}
        />
        <StatCard label={t('stats.bandwidth')} value={bandwidth} unit={bandwidthUnit} caption={t('stats.last24h')} />
        <StatCard
          label={t('stats.avgResponseTime')}
          value={(dashboard?.avg_response_time_24h || 0).toFixed(1)}
          unit="ms"
          caption={t('stats.last24h')}
        />
        <StatCard
          label={
            <span className="inline-flex items-center">
              {t('stats.errorRate')}
              <HelpTip contentKey="stats.errorRateHelp" ns="dashboard" />
            </span>
          }
          value={
            <StatLink to={links.logs({ status_classes: ['4xx', '5xx'] })} label={t('links.errorRate', { value: errorRate.toFixed(2) })}>
              {errorRate.toFixed(2)}
            </StatLink>
          }
          unit="%"
          tone={errorRateHigh ? 'warning' : 'default'}
          badge={errorRateHigh && <Badge tone="warning">{t('common:status.warning')}</Badge>}
          caption={t('stats.last24h')}
        />
      </div>

      <div className="grid items-stretch gap-4 @4xl:grid-cols-2">
        <SecurityCard dashboard={dashboard} links={links} />
        {dashboard?.system_health && (
          <HostResourcesSection
            systemHealth={dashboard.system_health}
            storage={dashboard.storage}
            showCharts={showCharts}
            onToggleCharts={() => setShowCharts((v) => !v)}
            chartsId={chartsId}
          />
        )}
      </div>
      {dashboard?.system_health && <HostHistoryCharts id={chartsId} hidden={!showCharts} />}

      {/* Container Resources - Collapsible */}
      {containerStats && containerStats.containers && containerStats.containers.length > 0 && (
        <ContainerStatsSection containerStats={containerStats} />
      )}

      <TopLists dashboard={dashboard} links={links} />

      <GeoSection geoIPStats={geoIPStats} geoIPLoading={geoIPLoading} dashboard={dashboard} links={links} />
    </div>
  );
}
