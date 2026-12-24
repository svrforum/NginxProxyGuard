import type { TFunction } from 'i18next';
import { useTranslation } from 'react-i18next';
import type { StorageStatus } from '../../types/storage';
import { Button, Card, CardHeader, IconBox, IconCpu, IconPulse, IconServer, Meter, cx } from '../ui';
import { diskTone, formatBytes, formatUsedTotal, toneFill, toneText, usageTone } from './format';

function formatUptime(seconds: number, t: TFunction): string {
  if (!seconds || seconds === 0) return '-';
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days > 0) return t('hostResources.uptimeDays', { days, hours, minutes });
  if (hours > 0) return t('hostResources.uptimeHours', { hours, minutes });
  return t('hostResources.uptimeMinutes', { minutes });
}

function usedTotal(used: number, total: number) {
  return <span title={`${formatBytes(used)} / ${formatBytes(total)}`}>{formatUsedTotal(used, total)}</span>;
}

export interface SystemHealthSummary {
  cpu_usage: number;
  memory_usage: number;
  memory_total: number;
  memory_used: number;
  disk_usage: number;
  disk_total: number;
  disk_used: number;
  disk_path: string;
  uptime_seconds: number;
  hostname: string;
  os: string;
  platform: string;
  kernel_version: string;
  network_in: number;
  network_out: number;
}

export default function HostResourcesSection({
  systemHealth,
  storage,
  showCharts,
  onToggleCharts,
  chartsId,
}: {
  storage?: StorageStatus;
  systemHealth: SystemHealthSummary;
  /** The history charts render in their own card under this one (HostHistoryCharts). */
  showCharts: boolean;
  onToggleCharts: () => void;
  chartsId: string;
}) {
  const { t } = useTranslation('dashboard');
  // The tile shows the primary disk (the database's, else Docker's); the
  // other filesystems are listed under it.
  const primaryDisk = storage?.filesystems.find((f) => f.roles.includes('db'))
    ?? storage?.filesystems.find((f) => f.roles.includes('docker'));
  const otherDisks = (storage?.filesystems ?? []).filter((f) => f.key !== primaryDisk?.key).slice(0, 3);
  const cpu = systemHealth.cpu_usage || 0;
  const memory = systemHealth.memory_usage || 0;
  const disk = systemHealth.disk_usage || 0;
  const diskLevel = diskTone(disk, storage?.thresholds);

  const meta = [
    systemHealth.hostname,
    systemHealth.platform && <span key="platform" className="capitalize">{systemHealth.platform}</span>,
    systemHealth.uptime_seconds > 0 && `${t('hostResources.uptime')}: ${formatUptime(systemHealth.uptime_seconds, t)}`,
  ].filter(Boolean);

  return (
    <Card as="section" aria-label={t('hostResources.title')} className="flex flex-col gap-3.5">
      <CardHeader
        title={t('hostResources.title')}
        description={
          meta.length > 0 && (
            <span className="flex flex-wrap gap-x-3">
              {meta.map((part, i) => (
                <span key={i} className="min-w-0 break-all">
                  {part}
                </span>
              ))}
            </span>
          )
        }
        action={
          <Button
            variant="ghost"
            size="sm"
            leadingIcon={<IconPulse />}
            aria-expanded={showCharts}
            aria-controls={chartsId}
            onClick={onToggleCharts}
          >
            {showCharts ? t('hostResources.hideCharts') : t('hostResources.showCharts')}
          </Button>
        }
      />

      <Meter label="CPU" icon={<IconCpu />} value={cpu} tone={usageTone(cpu)} detail="" />
      <Meter
        label={t('hostResources.memory')}
        icon={<IconServer />}
        value={memory}
        tone={usageTone(memory)}
        detail={usedTotal(systemHealth.memory_used || 0, systemHealth.memory_total || 0)}
      />
      <div className="flex flex-col gap-1.5">
        <Meter
          data-testid="disk-usage-bar"
          data-tone={diskLevel}
          label={t('hostResources.disk')}
          icon={<IconBox />}
          value={disk}
          tone={diskLevel}
          detail={usedTotal(systemHealth.disk_used || 0, systemHealth.disk_total || 0)}
        />
        {systemHealth.disk_path && systemHealth.disk_path !== '/' && (
          <p className="min-w-0 break-all font-mono text-caption text-fg-subtle">{systemHealth.disk_path}</p>
        )}
        {/* Other disks NPG writes to, when they are separate. At most five
            roles exist and the list is capped anyway (unbounded lists in a
            card cell broke layouts before). */}
        {otherDisks.length > 0 && (
          <ul className="flex flex-col gap-2 pt-1" data-testid="disk-other-filesystems">
            {otherDisks.map((f) => {
              const tone = diskTone(f.used_percent, storage?.thresholds);
              return (
                <li key={f.key} className="flex flex-col gap-1 text-caption">
                  <div className="flex justify-between gap-2">
                    <span className="min-w-0 truncate text-fg-muted" title={f.path}>
                      {f.roles.map((r) => t(`storage.roles.${r}`, { defaultValue: r })).join(', ')}
                    </span>
                    <span className={cx('font-semibold tabular-nums', toneText[tone])}>{f.used_percent.toFixed(1)}%</span>
                  </div>
                  <div className="h-1 overflow-hidden rounded-full bg-chip">
                    <div className={cx('h-full rounded-full', toneFill[tone])} style={{ width: `${Math.min(f.used_percent, 100)}%` }} />
                  </div>
                </li>
              );
            })}
          </ul>
        )}
        {storage && !storage.database.measured && (
          <p className="text-caption text-warning" data-testid="disk-db-not-measured">
            {t('storage.dbNotMeasured', { reason: t(`storage.dbReason.${storage.database.reason || 'db_container_not_found'}`) })}
          </p>
        )}
        {storage?.stalled && storage.stalled.length > 0 && (
          <p className="break-all text-caption text-warning" data-testid="disk-stalled">
            {t('storage.stalled', {
              disks: storage.stalled.slice(0, 3).map((d) => `${t(`storage.roles.${d.role}`, { defaultValue: d.role })} (${d.path})`).join(', '),
            })}
          </p>
        )}
      </div>

      {/* Network I/O since boot, as the reference's split row. */}
      <div className="mt-auto flex flex-wrap items-center justify-between gap-x-4 gap-y-1 border-t border-subtle pt-3.5 text-sm">
        <span className="font-medium text-fg-muted">{t('hostResources.network')}</span>
        <span className="flex flex-wrap gap-x-4 gap-y-1 text-fg-muted">
          <span>
            <span aria-hidden="true">↓ </span>
            {t('hostResources.networkIn')}{' '}
            <b className="font-semibold text-fg tabular-nums">{formatBytes(systemHealth.network_in || 0)}</b>
          </span>
          <span>
            <span aria-hidden="true">↑ </span>
            {t('hostResources.networkOut')}{' '}
            <b className="font-semibold text-fg tabular-nums">{formatBytes(systemHealth.network_out || 0)}</b>
          </span>
        </span>
      </div>
    </Card>
  );
}
