import { useTranslation } from 'react-i18next';
import type { DashboardSummary } from '../../types/settings';
import { Card, CardHeader, cx } from '../ui';
import { formatNumber } from './format';
import type { DashboardLinks } from './links';
import { StatLink } from './StatLink';

/**
 * Blocked requests of the last 24 hours, with a stacked bar of what blocked
 * them. WAF, rate limit and bot filter are parts of the total; whatever is
 * left (geo, access lists, banned IPs, URI and exploit rules …) is "other".
 * The banned IP count is a current number, not a share of the requests, so it
 * stands with the headline figures instead of in the bar.
 */
export default function SecurityCard({ dashboard, links }: { dashboard?: DashboardSummary; links: DashboardLinks }) {
  const { t } = useTranslation('dashboard');
  const blocked = dashboard?.blocked_requests_24h || 0;
  const parts = [
    { key: 'waf', label: t('security.wafBlocked'), value: dashboard?.waf_blocked_24h || 0, swatch: 'bg-series-1' },
    { key: 'rate', label: t('security.rateLimited'), value: dashboard?.rate_limited_24h || 0, swatch: 'bg-series-2' },
    { key: 'bot', label: t('security.botsBlocked'), value: dashboard?.bot_blocked_24h || 0, swatch: 'bg-series-3' },
  ];
  // The WAF figure comes from ModSecurity's own rows and can count a request
  // another feature blocked first, so the parts may add up to more than the
  // total; the bar then spans the parts and "other" is 0.
  const named = parts.reduce((sum, p) => sum + p.value, 0);
  const segments = [
    ...parts,
    { key: 'other', label: t('topLists.categories.other'), value: Math.max(0, blocked - named), swatch: 'bg-data-4' },
  ];
  const whole = Math.max(blocked, named);
  const barLabel = `${t('stats.blockedRequests')}: ${segments.map((s) => `${s.label} ${s.value}`).join(', ')}`;

  const blockedIps = dashboard?.blocked_unique_ips_24h || 0;
  const banned = dashboard?.banned_ips || 0;
  // Each figure opens its list. The log viewer cannot be pre-filtered to
  // blocked requests from its URL, so both log links open the same 24 hours.
  const headline = [
    {
      key: 'requests',
      label: t('stats.blockedRequests'),
      value: formatNumber(blocked),
      to: links.logs({ block_reason: 'blocked' }),
      linkLabel: t('links.blockedRequests', { count: blocked }),
    },
    {
      key: 'ips',
      label: t('stats.blockedIps'),
      value: String(blockedIps),
      to: links.logs({ block_reason: 'blocked' }),
      linkLabel: t('links.blockedIps', { count: blockedIps }),
    },
    {
      key: 'banned',
      label: t('security.bannedIps'),
      value: String(banned),
      to: links.bannedIps,
      linkLabel: t('links.bannedIps', { count: banned }),
    },
  ];

  return (
    <Card as="section" aria-label={t('security.title')} className="@container flex flex-col gap-[18px]">
      <CardHeader title={t('security.title')} />
      <dl className="flex flex-wrap gap-x-10 gap-y-3">
        {headline.map((item) => (
          <div key={item.key} className="flex flex-col-reverse">
            <dt className="text-sm font-medium text-fg-muted">{item.label}</dt>
            <dd className="text-display text-fg tabular-nums">
              <StatLink to={item.to} label={item.linkLabel}>
                {item.value}
              </StatLink>
            </dd>
          </div>
        ))}
      </dl>
      <div role="img" aria-label={barLabel} className="flex h-2.5 gap-0.5 overflow-hidden rounded-full bg-chip">
        {whole > 0 &&
          segments
            .filter((s) => s.value > 0)
            .map((s) => <span key={s.key} className={cx('block h-full', s.swatch)} style={{ width: `${(s.value / whole) * 100}%` }} />)}
      </div>
      <ul className="grid grid-cols-2 gap-3 @sm:grid-cols-4">
        {segments.map((s) => (
          <li key={s.key} className="flex flex-col gap-0.5 text-caption text-fg-muted">
            <b className="text-[1.0625rem] leading-[1.3] font-bold text-fg tabular-nums">{formatNumber(s.value)}</b>
            <span className="flex items-center">
              <span aria-hidden="true" className={cx('me-1.5 inline-block size-2 shrink-0 rounded-[2px]', s.swatch)} />
              {s.label}
            </span>
          </li>
        ))}
      </ul>
    </Card>
  );
}
