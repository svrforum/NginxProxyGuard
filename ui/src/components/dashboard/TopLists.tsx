import { useMemo, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import type { DashboardSummary, UserAgentStat } from '../../types/settings';
import { Badge, Card, CardHeader, Switch, type BadgeTone } from '../ui';
import { formatNumber } from './format';

const SHOW_LOCAL_IPS_KEY = 'npg_dashboard_local_ips';

function readShowLocalIPs(): boolean {
  try {
    return localStorage.getItem(SHOW_LOCAL_IPS_KEY) === '1';
  } catch {
    return false;
  }
}

// Categories are kinds, not states: all neutral, except a bot already judged
// malicious.
const categoryTone = (category: UserAgentStat['category']): BadgeTone => (category === 'bad_bot' ? 'danger' : 'neutral');

function RankCard({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) {
  return (
    <Card as="section" aria-label={title} className="flex flex-col gap-3">
      <CardHeader title={title} action={action} />
      {children}
    </Card>
  );
}

/** Name left (truncated, full value in the tooltip), number right. */
function RankRow({ name, title, extra, value, mono = false }: {
  name: ReactNode;
  title?: string;
  extra?: ReactNode;
  value: ReactNode;
  mono?: boolean;
}) {
  return (
    <li className="flex min-h-[34px] items-center justify-between gap-3">
      <span className="flex min-w-0 items-center gap-2">
        <span className={mono ? 'min-w-0 truncate font-mono text-sm text-fg' : 'min-w-0 truncate text-fg'} title={title}>
          {name}
        </span>
        {extra}
      </span>
      <span className="shrink-0 font-bold text-fg tabular-nums">{value}</span>
    </li>
  );
}

function Empty() {
  const { t } = useTranslation('dashboard');
  return <p className="py-2 text-sm text-fg-subtle">{t('topLists.noData')}</p>;
}

export default function TopLists({ dashboard }: { dashboard?: DashboardSummary }) {
  const { t } = useTranslation('dashboard');

  // Local addresses come as a list of their own; adding them to Top IPs is a
  // per-browser choice (#380).
  const [showLocalIPs, setShowLocalIPs] = useState(readShowLocalIPs);
  const toggleLocalIPs = (on: boolean) => {
    setShowLocalIPs(on);
    try {
      localStorage.setItem(SHOW_LOCAL_IPS_KEY, on ? '1' : '0');
    } catch {
      // Storage blocked: the choice lasts until the page reloads.
    }
  };
  const topIPs = useMemo(() => {
    const ips = (dashboard?.top_ips ?? []).map((ip) => ({ ...ip, local: false }));
    if (!showLocalIPs) return ips;
    const local = (dashboard?.top_private_ips ?? []).map((ip) => ({ ...ip, local: true }));
    return [...ips, ...local].sort((a, b) => b.count - a.count);
  }, [dashboard?.top_ips, dashboard?.top_private_ips, showLocalIPs]);

  const topHosts = dashboard?.top_hosts ?? [];
  const topAgents = dashboard?.top_user_agents ?? [];
  const expiring = dashboard?.expiring_certificates || 0;

  return (
    <div className="grid gap-4 @2xl:grid-cols-2 @6xl:grid-cols-4">
      <RankCard title={t('topLists.hostsTitle')}>
        {topHosts.length > 0 ? (
          <ul className="flex flex-col gap-0.5">
            {topHosts.slice(0, 5).map((host, i) => (
              <RankRow key={i} name={host.domain} title={host.domain} value={formatNumber(host.requests)} />
            ))}
          </ul>
        ) : (
          <Empty />
        )}
      </RankCard>

      <RankCard
        title={t('topLists.ipsTitle')}
        action={<Switch checked={showLocalIPs} onChange={toggleLocalIPs} label={t('topLists.showLocalIPs')} className="text-sm" />}
      >
        {topIPs.length > 0 ? (
          <ul className="flex flex-col gap-0.5">
            {topIPs.slice(0, 5).map((ip, i) => (
              <RankRow
                key={i}
                mono
                name={ip.ip}
                title={ip.ip}
                extra={ip.local && <Badge>{t('topLists.localBadge')}</Badge>}
                value={formatNumber(ip.count)}
              />
            ))}
          </ul>
        ) : (
          <Empty />
        )}
      </RankCard>

      <RankCard title={t('hosts.title')}>
        <ul className="flex flex-col gap-0.5">
          <RankRow
            name={t('hosts.proxyHosts')}
            value={`${dashboard?.active_proxy_hosts || 0} / ${dashboard?.total_proxy_hosts || 0}`}
          />
          <RankRow name={t('hosts.redirectHosts')} value={dashboard?.total_redirect_hosts || 0} />
          <RankRow name={t('hosts.certificates')} value={dashboard?.total_certificates || 0} />
          {expiring > 0 && (
            <RankRow
              name={<Badge tone="warning" dot>{t('hosts.expiringSoon')}</Badge>}
              value={<span className="text-warning">{expiring}</span>}
            />
          )}
        </ul>
      </RankCard>

      <RankCard title={t('topLists.userAgentsTitle')}>
        {topAgents.length > 0 ? (
          <ul className="flex flex-col gap-0.5">
            {topAgents.slice(0, 5).map((ua, i) => (
              <RankRow
                key={i}
                name={<span className="text-sm">{ua.user_agent}</span>}
                title={ua.user_agent}
                extra={<Badge tone={categoryTone(ua.category)}>{t(`topLists.categories.${ua.category}`, { defaultValue: ua.category })}</Badge>}
                value={formatNumber(ua.count)}
              />
            ))}
          </ul>
        ) : (
          <Empty />
        )}
      </RankCard>
    </div>
  );
}
