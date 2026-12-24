import { useId, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { fetchCloudflareTunnel, fetchTunnelStatus } from '../../api/cloudflare-tunnel';
import { usePermissions } from '../../hooks/usePermissions';
import type { TunnelStatus } from '../../types/cloudflare-tunnel';
import { Badge, Card, IconChevronDown, Meter, cx, type BadgeTone } from '../ui';
import { formatBytes } from './format';

// Tones mirror settings/CloudflareTunnelSettings.tsx so the dashboard row and
// the settings page read as the same status.
const tunnelTones: Record<TunnelStatus['state'], BadgeTone> = {
  disabled: 'neutral',
  starting: 'warning',
  connected: 'success',
  error: 'danger',
};

/** "↓ 4.01 MB ↑ 59.9 MB": wraps between the two halves, never inside one. */
function InOut({ down, up }: { down: number; up: number }) {
  return (
    <span className="flex flex-wrap gap-x-2.5 text-caption text-fg tabular-nums">
      <span className="whitespace-nowrap">↓ {formatBytes(down)}</span>
      <span className="whitespace-nowrap">↑ {formatBytes(up)}</span>
    </span>
  );
}

export default function ContainerStatsSection({ containerStats }: {
  containerStats: {
    containers: Array<{
      container_id: string;
      container_name: string;
      cpu_percent: number;
      memory_usage: number;
      memory_limit: number;
      memory_percent: number;
      net_i: number;
      net_o: number;
      block_i: number;
      block_o: number;
      status: string;
    }>;
    volumes?: Array<{
      name: string;
      driver: string;
      size: number;
      size_human: string;
    }>;
    total_cpu_percent: number;
    total_memory_usage: number;
    total_memory_limit: number;
    total_volume_size?: number;
    container_count: number;
    healthy_count: number;
  }
}) {
  const { t } = useTranslation(['dashboard', 'settings']);
  const [isExpanded, setIsExpanded] = useState(false);
  const panelId = useId();

  // The tunnel lives under settings, so a role without settings:read would get a
  // 403 per dashboard render for a chip it is never shown. (#222)
  const { can } = usePermissions();
  const maySeeTunnel = can('settings:read');

  // Same query keys as the settings page so both share one cache entry.
  const { data: tunnelSettings } = useQuery({
    queryKey: ['cloudflare-tunnel'],
    queryFn: fetchCloudflareTunnel,
    enabled: maySeeTunnel,
  });

  // Poll the connector status only while the tunnel is enabled server-side.
  const { data: tunnelStatus } = useQuery({
    queryKey: ['cloudflare-tunnel-status'],
    queryFn: fetchTunnelStatus,
    refetchInterval: 15000,
    enabled: maySeeTunnel && tunnelSettings?.enabled === true,
  });

  // Right after enabling, the status endpoint reports "starting" anyway.
  const tunnelState: TunnelStatus['state'] = tunnelStatus?.state ?? 'starting';
  const tunnelLabel =
    tunnelState === 'connected'
      ? `${t('settings:cloudflareTunnel.status.connected')} (${tunnelStatus?.connections ?? 0})`
      : t(`settings:cloudflareTunnel.status.${tunnelState}`);

  const allRunning = containerStats.healthy_count === containerStats.container_count;
  const hasVolumes = containerStats.total_volume_size !== undefined && containerStats.total_volume_size > 0;
  const storageLabel = t('containers.storage');

  return (
    <Card as="section" padding="none" aria-label={t('containers.title')}>
      {/* The collapsed row states the current values, so nobody has to open it to know. */}
      <button
        type="button"
        onClick={() => setIsExpanded(!isExpanded)}
        aria-expanded={isExpanded}
        aria-controls={panelId}
        className="flex w-full items-center justify-between gap-4 rounded-card px-6 py-5 text-start transition-[background-color] duration-150 ease-out hover:bg-hover"
      >
        <span className="flex min-w-0 flex-col gap-1">
          <span className="text-title-2 text-fg">{t('containers.title')}</span>
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-fg-muted">
            <span className={cx('inline-flex items-center gap-1.5 font-semibold', allRunning ? 'text-success' : 'text-warning')}>
              <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
              {t('containers.running', { healthy: containerStats.healthy_count, total: containerStats.container_count })}
            </span>
            <span className="tabular-nums">{t('containers.cpu')}: {containerStats.total_cpu_percent.toFixed(1)}%</span>
            <span className="tabular-nums">{t('containers.memory')}: {formatBytes(containerStats.total_memory_usage)}</span>
            {hasVolumes && (
              <span className="tabular-nums">{storageLabel}: {formatBytes(containerStats.total_volume_size!)}</span>
            )}
          </span>
        </span>
        <IconChevronDown
          className={cx('text-fg-subtle transition-transform duration-150 motion-reduce:transition-none', isExpanded && 'rotate-180')}
        />
      </button>

      <div id={panelId} hidden={!isExpanded}>
        <ul className="flex flex-col border-t border-subtle px-2 py-2">
          {containerStats.containers.map((container) => {
            const running = container.status === 'running';
            const volumeMap: Record<string, string> = {
              'npg-db': 'npg_postgres_data',
              'npg-proxy': 'npg_nginx_data',
              'npg-api': 'npg_api_data',
              'npg-ui': 'npg_ui_data',
              'npg-valkey': 'npg_valkey_data',
            };
            const volume = containerStats.volumes?.find((v) => v.name === volumeMap[container.container_name]);
            return (
              <li key={container.container_id} className="@container flex flex-col gap-3 rounded-control px-4 py-3.5">
                <div className="flex items-center justify-between gap-3">
                  <span className="min-w-0 truncate font-semibold text-fg" title={container.container_name}>
                    {container.container_name}
                  </span>
                  <Badge tone={running ? 'success' : 'danger'} dot title={container.status}>
                    {running ? t('containers.stateRunning') : t('containers.stateStopped')}
                  </Badge>
                </div>
                <div className="grid grid-cols-1 gap-x-6 gap-y-3 text-sm @xl:grid-cols-2 @4xl:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)_minmax(0,0.7fr)_minmax(0,1.1fr)_minmax(0,1.1fr)]">
                  {/* detail="" keeps CPU in the same stacked layout as memory. */}
                  <Meter label={t('containers.cpu')} value={container.cpu_percent} detail="" />
                  <Meter
                    label={t('containers.memory')}
                    value={container.memory_percent}
                    detail={`${formatBytes(container.memory_usage)} / ${formatBytes(container.memory_limit)}`}
                  />
                  {/* Three short figures side by side; on wide rows they join the parent grid. */}
                  <div className="grid grid-cols-3 gap-x-4 @xl:col-span-2 @4xl:contents">
                    <div className="flex flex-col gap-0.5">
                      <span className="text-caption text-fg-subtle">{storageLabel}</span>
                      <span className="text-caption text-fg tabular-nums">
                        {volume ? (volume.size_human || formatBytes(volume.size)) : '-'}
                      </span>
                    </div>
                    <div className="flex flex-col gap-0.5">
                      <span className="text-caption text-fg-subtle">{t('containers.networkIo')}</span>
                      <InOut down={container.net_i} up={container.net_o} />
                    </div>
                    <div className="flex flex-col gap-0.5">
                      <span className="text-caption text-fg-subtle">{t('containers.blockIo')}</span>
                      <InOut down={container.block_i} up={container.block_o} />
                    </div>
                  </div>
                </div>
              </li>
            );
          })}
          {tunnelSettings?.enabled && (
            <li className="flex items-center justify-between gap-3 rounded-control px-4 py-3.5">
              <span className="font-semibold text-fg">{t('containers.cloudflareTunnel')}</span>
              <Badge tone={tunnelTones[tunnelState]} dot>
                {tunnelLabel}
              </Badge>
            </li>
          )}
        </ul>
        <div className="flex flex-wrap justify-between gap-2 border-t border-subtle px-6 py-3.5 text-caption text-fg-subtle tabular-nums">
          <span>{t('containers.totalCpu')} {containerStats.total_cpu_percent.toFixed(1)}%</span>
          <span>{t('containers.totalMemory')} {formatBytes(containerStats.total_memory_usage)}</span>
          {hasVolumes && <span>{storageLabel}: {formatBytes(containerStats.total_volume_size!)}</span>}
        </div>
      </div>
    </Card>
  );
}
