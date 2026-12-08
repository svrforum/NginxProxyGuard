import type { Log } from '../types';

interface GeoIPBadgeProps {
  log: Log;
}

export function GeoIPBadge({ log }: GeoIPBadgeProps) {
  if (!log.geo_country_code) return <span className="text-fg-subtle">-</span>;

  return (
    <span
      className="font-mono text-caption font-medium text-fg-muted"
      title={`${log.geo_country || log.geo_country_code} ${log.geo_org ? `(${log.geo_org})` : ''}`}
    >
      {log.geo_country_code}
    </span>
  );
}
