import { useState, type ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { getAttention } from '../../api/host-monitor';
import { usePermissions } from '../../hooks/usePermissions';
import { DATE, HOUR_MINUTE, formatDateTime } from '../../utils/dateTime';
import { OfferedLink } from '../common/OfferedLink';
import { Badge, Button, IconCheckCircle, Notice, Section } from '../ui';
import { formatNumber } from './format';

const DAY_MS = 24 * 60 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;
/** Rows of one kind before the rest folds: one dead server can stand behind twenty sites. */
const FOLD_AFTER = 5;

interface Row {
  key: string;
  tone: 'danger' | 'warning' | 'accent';
  kind: string;
  title: ReactNode;
  detail: string;
  to: string;
}

/**
 * What needs the operator now, above every number: sites that do not answer,
 * certificates about to expire, a failed backup, far more blocks than usual.
 * With nothing to do it is one quiet line, so that its rows stand out. The line
 * names what was checked: a role may not see all of it.
 */
export default function AttentionCard() {
  const { t, i18n } = useTranslation(['dashboard', 'common']);
  const { can } = usePermissions();
  const [unfolded, setUnfolded] = useState(false);
  const { data, dataUpdatedAt, isError, refetch } = useQuery({ queryKey: ['attention'], queryFn: getAttention, refetchInterval: 60_000, retry: 1 });
  if (!data) {
    return isError ? (
      <Notice
        role="alert"
        tone="warning"
        action={<Button size="sm" variant="secondary" onClick={() => refetch()}>{t('common:buttons.retry')}</Button>}
      >
        {t('attention.loadFailed')}
      </Notice>
    ) : null;
  }

  const when = (value: string) => formatDateTime(value, { ...DATE, ...HOUR_MINUTE }, i18n.language);
  const shown = unfolded ? Infinity : FOLD_AFTER;
  const folded = Math.max(0, data.down_hosts.length - shown) + Math.max(0, data.certificates.length - shown);
  const rows: Row[] = [
    ...(data.proxy_down
      ? [{ key: 'proxy', tone: 'danger' as const, kind: t('attention.kinds.down'), title: t('attention.proxyDown'), detail: `${t('attention.reasons.proxy_stopped')} · ${t('attention.since', { time: when(data.proxy_down) })}`, to: '/logs/system' }]
      : []),
    ...data.down_hosts.slice(0, shown).map((h): Row => ({
      key: `host-${h.proxy_host_id}`,
      tone: 'danger',
      kind: t('attention.kinds.down'),
      title: h.domain,
      detail: [t(`attention.reasons.${h.reason}`), h.backend, t('attention.since', { time: when(h.since) })].filter(Boolean).join(' · '),
      to: `/proxy-hosts/${h.proxy_host_id}`,
    })),
    ...(data.backup_failed
      ? [{ key: 'backup', tone: 'danger' as const, kind: t('attention.kinds.backup'), title: t('attention.backupFailed'), detail: when(data.backup_failed), to: '/settings/backups' }]
      : []),
    ...data.certificates.slice(0, shown).map((c): Row => {
      const days = c.expires_at ? Math.ceil((new Date(c.expires_at).getTime() - dataUpdatedAt) / DAY_MS) : undefined;
      const expiry = days === undefined ? '' : days <= 0 ? t('attention.expired') : t('attention.expiresIn', { count: days });
      return {
        key: `cert-${c.id}`,
        tone: days !== undefined && days <= 3 ? 'danger' : 'warning',
        kind: t('attention.kinds.certificate'),
        title: c.domain,
        // Without an expiry date it was never issued: the site has no HTTPS yet.
        detail: [c.failed ? t(expiry ? 'attention.renewalFailed' : 'attention.issueFailed') : '', expiry].filter(Boolean).join(' · '),
        to: '/certificates/list',
      };
    }),
    ...(data.blocks
      ? [{
          key: 'blocks',
          tone: 'warning' as const,
          kind: t('attention.kinds.blocks'),
          title: t('attention.surge', { count: data.blocks.last_hour, formatted: formatNumber(data.blocks.last_hour) }),
          detail: t('attention.usual', { count: data.blocks.usual, formatted: formatNumber(data.blocks.usual) }),
          to: `/logs/access?${new URLSearchParams({ start_time: new Date(dataUpdatedAt - HOUR_MS).toISOString(), block_reason: 'blocked' })}`,
        }]
      : []),
    ...(data.recorded
      ? [{
          key: 'recorded',
          tone: 'accent' as const,
          kind: t('attention.kinds.recorded'),
          title: data.recorded.count > 1 ? t('attention.recordedMany', { domain: data.recorded.domain, count: data.recorded.count - 1 }) : data.recorded.domain,
          detail: t('attention.recorded'),
          to: `/waf/recorded?host=${data.recorded.proxy_host_id}`,
        }]
      : []),
  ];

  if (rows.length === 0) {
    const checked = [
      data.monitoring && t('attention.checked.hosts'),
      can('certificate:read') && t('attention.checked.certificates'),
      can('backup:read') && t('attention.checked.backups'),
    ].filter(Boolean);
    return (
      <p role="status" data-testid="attention-clear" className="flex items-start gap-2 px-1 text-sm text-fg-muted">
        <IconCheckCircle size={16} className="mt-0.5 shrink-0 text-success" aria-hidden="true" />
        <span>
          {checked.length > 0 && t('attention.clear', { checked: checked.join(', ') })}{' '}
          {!data.monitoring && t('attention.unwatched')}
        </span>
      </p>
    );
  }
  return (
    <Section title={t('attention.title')} data-testid="attention">
      <ul className="flex flex-col divide-y divide-subtle">
        {rows.map((row) => (
          <li key={row.key} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 py-3 first:pt-0 last:pb-0">
            <div className="min-w-0 flex-1 basis-60">
              <p className="flex flex-wrap items-center gap-2">
                <Badge tone={row.tone}>{row.kind}</Badge>
                <span className="min-w-0 font-medium [overflow-wrap:anywhere] text-fg">{row.title}</span>
              </p>
              {row.detail && <p className="mt-1 text-caption break-words text-fg-muted">{row.detail}</p>}
            </div>
            <OfferedLink to={row.to} className="text-sm">{t('attention.open')}</OfferedLink>
          </li>
        ))}
      </ul>
      {(folded > 0 || unfolded) && (
        <Button variant="ghost" size="sm" aria-expanded={unfolded} onClick={() => setUnfolded((v) => !v)} className="mt-1 self-start">
          {unfolded ? t('attention.less') : t('attention.more', { count: folded })}
        </Button>
      )}
    </Section>
  );
}
