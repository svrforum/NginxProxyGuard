// Number formatting shared by the dashboard cards (was copied into each file).

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

/** formatBytes split for a StatCard: ["214.95", "KB"]. */
export function splitBytes(bytes: number): [string, string] {
  const [value, unit = ''] = formatBytes(bytes).split(' ');
  return [value, unit];
}

/**
 * "7.3 / 14.9 GB": both sides in the total's unit, one decimal below 100,
 * none above, so the pair fits the meter's detail column. The exact
 * formatBytes pair goes in the element's title.
 */
export function formatUsedTotal(used: number, total: number): string {
  if (!total) return `${formatBytes(used)} / ${formatBytes(total)}`;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(sizes.length - 1, Math.floor(Math.log(total) / Math.log(1024)));
  const unit = Math.pow(1024, i);
  const fmt = (v: number) => {
    const n = v / unit;
    return n >= 100 ? n.toFixed(0) : n.toFixed(1);
  };
  return `${fmt(used)} / ${fmt(total)} ${sizes[i]}`;
}

export function formatNumber(num: number): string {
  if (num >= 1000000) return (num / 1000000).toFixed(1) + 'M';
  if (num >= 1000) return (num / 1000).toFixed(1) + 'K';
  return num.toString();
}

export type UsageTone = 'accent' | 'warning' | 'danger';

/** CPU and memory: warning from 70%, danger from 90% (the lines the bars always used). */
export function usageTone(percent: number): UsageTone {
  if (percent >= 90) return 'danger';
  if (percent >= 70) return 'warning';
  return 'accent';
}

/**
 * Disks follow the server's alert lines (85/90 by default), so a bar turns
 * when an alert would, not at the CPU/memory lines.
 */
export function diskTone(percent: number, thresholds?: { warn_percent: number; critical_percent: number }): UsageTone {
  if (percent >= (thresholds?.critical_percent ?? 90)) return 'danger';
  if (percent >= (thresholds?.warn_percent ?? 85)) return 'warning';
  return 'accent';
}

export const toneText: Record<UsageTone, string> = {
  accent: 'text-fg',
  warning: 'text-warning',
  danger: 'text-danger',
};

export const toneFill: Record<UsageTone, string> = {
  accent: 'bg-accent',
  warning: 'bg-warning',
  danger: 'bg-danger',
};
