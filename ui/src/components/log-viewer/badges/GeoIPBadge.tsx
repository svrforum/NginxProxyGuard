import { useTranslation } from 'react-i18next';
import type { Log } from '../types';

interface GeoIPBadgeProps {
  log: Log;
}

export function GeoIPBadge({ log }: GeoIPBadgeProps) {
  const { t } = useTranslation('common');
  const code = log.geo_country_code;
  // nginx writes "--" when GeoIP has no answer (a private address, an unknown
  // range). Every table shows that, and a missing code, as one muted dash.
  if (!code || code === '--') {
    const unknown = t('status.unknown');
    // role="img" names the dash without an sr-only span, whose absolute box would
    // escape the table's scroll box and widen the page.
    return (
      <span role="img" aria-label={unknown} title={unknown} className="text-fg-subtle">
        –
      </span>
    );
  }

  return (
    <span
      className="font-mono text-caption font-medium text-fg-muted"
      title={`${log.geo_country || code} ${log.geo_org ? `(${log.geo_org})` : ''}`}
    >
      {code}
    </span>
  );
}
