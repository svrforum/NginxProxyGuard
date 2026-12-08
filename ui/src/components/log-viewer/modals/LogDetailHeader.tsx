import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import type { Log } from '../../../types/log';
import { formatLogTime } from '../../../utils/logTime';
import { Button, IconBan, Section } from '../../ui';
import { DetailGrid, DetailItem } from './DetailParts';

interface LogDetailSummaryProps {
  log: Log;
  /** Opens the ban form (disabled, with banTitle saying why, when the role may not ban). */
  onBanClick: () => void;
  canBan: boolean;
  banTitle?: string;
  banOpen: boolean;
  children?: ReactNode;
}

/** When, who and where: the first fields of every log type, in the same order. */
export function LogDetailSummary({ log, onBanClick, canBan, banTitle, banOpen, children }: LogDetailSummaryProps) {
  const { t, i18n } = useTranslation('logs');

  return (
    <Section>
      {/* The host gets the widest column: names like a-long-service.example.com otherwise break in three. */}
      <DetailGrid columns="sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1.6fr)_auto]">
        <DetailItem label={t('detail.timestamp')} className="tabular-nums">
          {formatLogTime(log.timestamp, i18n.language)}
        </DetailItem>
        <DetailItem label={t('detail.clientIP')} mono copy={log.client_ip || undefined}>
          {log.client_ip || '-'}
        </DetailItem>
        <DetailItem label={t('detail.host')} copy={log.host || undefined} className="col-span-2 wrap-anywhere sm:col-span-1">
          {log.host || '-'}
        </DetailItem>
        {(log.log_type === 'access' || log.log_type === 'stream') && (
          <DetailItem label={t('detail.port')} mono>
            {log.server_port ?? '-'}
          </DetailItem>
        )}
      </DetailGrid>
      {log.client_ip && (
        <div>
          <Button
            size="sm"
            variant="danger"
            leadingIcon={<IconBan />}
            aria-expanded={banOpen}
            onClick={onBanClick}
            disabled={!canBan}
            title={banTitle}
          >
            {t('banIP.button')}
          </Button>
        </div>
      )}
      {children}
    </Section>
  );
}

// GeoIP section - shared presentation
export function LogDetailGeoIP({ log }: { log: Log }) {
  const { t } = useTranslation('logs');
  // nginx writes "--" when GeoIP has no answer, as for a private address. That
  // is no country.
  const code = log.geo_country_code;
  const known = !!code && /^[A-Za-z]{2}$/.test(code);
  if (!known && !log.geo_city && !log.geo_asn && !log.geo_org) return null;
  return (
    <Section title={t('detail.geoLocation')} level={4}>
      <DetailGrid>
        <DetailItem label={t('detail.country')}>
          {log.geo_country ? `${log.geo_country}${known ? ` (${code.toUpperCase()})` : ''}` : known ? code.toUpperCase() : '-'}
        </DetailItem>
        {log.geo_city && <DetailItem label={t('detail.city')}>{log.geo_city}</DetailItem>}
        {log.geo_asn && (
          <DetailItem label={t('detail.asn')} mono>
            {log.geo_asn}
          </DetailItem>
        )}
        {log.geo_org && (
          <DetailItem label={t('detail.organization')} className="col-span-2 sm:col-span-1">
            {log.geo_org}
          </DetailItem>
        )}
      </DetailGrid>
    </Section>
  );
}
