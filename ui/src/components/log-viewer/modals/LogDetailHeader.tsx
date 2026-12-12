import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import type { BannedIP } from '../../../api/banned-ips';
import type { Log } from '../../../types/log';
import { formatLogTime } from '../../../utils/logTime';
import { Button, IconBan, Section } from '../../ui';
import { BannedIPPanel, UnnamedBanNote } from './BannedIPPanel';
import { DetailGrid, DetailItem } from './DetailParts';

interface LogDetailSummaryProps {
  log: Log;
  /** Opens the ban form (disabled, with banTitle saying why, when the role may not ban). */
  onBanClick: () => void;
  canBan: boolean;
  banTitle?: string;
  banOpen: boolean;
  /** Active bans of the client address; while `bansKnown` is false neither the bans nor the ban button show. */
  bans: BannedIP[];
  bansKnown: boolean;
  /** The ban lookup ran and answered (false for a role that may not read bans). */
  bansChecked: boolean;
  /** This request's proxy host, once known; a per-host ban covers it only when it is this one. */
  hostId?: string;
  onLeave: (to: string) => void;
  onBanResult: (result: { tone: 'success' | 'danger'; text: string }) => void;
  children?: ReactNode;
}

/** When, who and where: the first fields of every log type, in the same order. */
export function LogDetailSummary({
  log, onBanClick, canBan, banTitle, banOpen, bans, bansKnown, bansChecked, hostId, onLeave, onBanResult, children,
}: LogDetailSummaryProps) {
  const { t, i18n } = useTranslation('logs');
  // Refused as banned, yet no ban names the address: say what can cover it
  // rather than suggest banning an address that is already refused.
  const unnamedBan = log.block_reason === 'banned_ip' && bansChecked && bans.length === 0;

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
      {/* A banned address shows its bans and how to lift them; banning it
          again is offered only while no ban covers this request's host. */}
      {log.client_ip && bans.length > 0 && (
        <BannedIPPanel ip={log.client_ip} hostId={hostId} bans={bans} onLeave={onLeave} onResult={onBanResult} />
      )}
      {log.client_ip && unnamedBan && <UnnamedBanNote onLeave={onLeave} />}
      {log.client_ip && bansKnown && !bans.some((b) => !b.proxy_host_id || b.proxy_host_id === hostId) && (
        <div>
          <Button
            size="sm"
            variant={unnamedBan ? 'secondary' : 'danger'}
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
