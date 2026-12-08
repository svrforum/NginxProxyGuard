import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { Certificate, CertificateLinkedHost } from '../../types/certificate';
import { CloudflareProxyBadge } from '../common/listui';
import { Badge, IconAlert, Spinner, type BadgeTone } from '../ui';

// Small pieces of a certificate row. Only the issuance state and the expiry
// carry a colour, and each says its state in words as well.

const statusTones: Record<Certificate['status'], BadgeTone> = {
  issued: 'success',
  pending: 'accent',
  renewing: 'accent',
  expired: 'danger',
  error: 'danger',
};

export function StatusBadge({ status }: { status: Certificate['status'] }) {
  const { t } = useTranslation('certificates');
  const busy = status === 'pending' || status === 'renewing';
  return (
    <Badge tone={statusTones[status] ?? 'neutral'} dot={!busy}>
      {busy && <Spinner size={12} />}
      {t(`certStatuses.${status}`)}
    </Badge>
  );
}

export function ProviderBadge({ provider }: { provider: Certificate['provider'] }) {
  const { t } = useTranslation('certificates');
  return <Badge>{t(`certProviders.${provider}`)}</Badge>;
}

/** Days until expiry: below 0 "expired", within a week danger, within 30 days warning. */
function expiryTone(days: number): BadgeTone {
  if (days < 0) return 'danger';
  if (days <= 7) return 'danger';
  if (days <= 30) return 'warning';
  return 'success';
}

/**
 * "364 days" / "12 days" / "Expired". The alert icon on the near ones keeps
 * them apart from the rest without relying on colour.
 */
export function ExpiryBadge({ days, title }: { days?: number; title?: string }) {
  const { t } = useTranslation('certificates');
  if (days === undefined) return null;
  const tone = expiryTone(days);
  return (
    <Badge tone={tone} title={title} className="tabular-nums">
      {tone !== 'success' && <IconAlert size={12} strokeWidth={2.25} />}
      {days < 0 ? t('certStatuses.expired') : t('list.days', { count: days })}
    </Badge>
  );
}

const moreToggle = 'rounded-badge text-caption font-medium text-accent hover:underline';

/** First domain in full (wrapping, never cut), the rest behind "+N more". */
export function DomainCell({ domains }: { domains: string[] }) {
  const { t } = useTranslation('certificates');
  const [expanded, setExpanded] = useState(false);

  return (
    <div className="flex min-w-0 flex-col items-start gap-0.5">
      <span className="text-[0.9375rem] leading-[1.35] font-semibold break-all text-fg">{domains[0]}</span>
      {expanded &&
        domains.slice(1).map((d, i) => (
          <span key={`${i}-${d}`} className="text-sm break-all text-fg-muted">
            {d}
          </span>
        ))}
      {domains.length > 1 && (
        <button type="button" onClick={() => setExpanded((v) => !v)} aria-expanded={expanded} className={moreToggle}>
          {expanded ? t('list.collapse') : t('list.more', { count: domains.length - 1 })}
        </button>
      )}
    </div>
  );
}

const LINKED_HOSTS_VISIBLE = 3;

/** Hosts using the certificate. A disabled host says so in words, not with a grey dot. */
export function LinkedHostsCell({ hosts, label }: { hosts?: CertificateLinkedHost[]; label?: string }) {
  const { t } = useTranslation(['certificates', 'common']);
  const [expanded, setExpanded] = useState(false);

  if (!hosts?.length) return null;

  const visible = expanded ? hosts : hosts.slice(0, LINKED_HOSTS_VISIBLE);
  const hiddenCount = hosts.length - visible.length;

  return (
    <span className="inline-flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
      {label && <span className="text-fg-subtle">{label}</span>}
      {visible.map((h, i) => (
        <span key={`${h.kind}-${i}`} className="inline-flex min-w-0 items-center gap-1.5">
          <span className="max-w-[16rem] truncate text-fg-muted" title={h.domains.join(', ')}>
            {h.domains[0]}
          </span>
          {/* A redirect host blocks the delete exactly like a proxy host does,
              so it has to be visible as one — and distinguishable, or the row
              sends you looking on the wrong page for something to unassign. */}
          {h.kind === 'redirect' && <Badge>{t('list.redirectHost')}</Badge>}
          {!h.enabled && <span className="text-fg-subtle">({t('common:status.inactive')})</span>}
          {h.cloudflare_proxied && <CloudflareProxyBadge title={t('list.cloudflareProxied')} />}
        </span>
      ))}
      {hiddenCount > 0 && (
        <button type="button" onClick={() => setExpanded(true)} className={moreToggle}>
          {t('list.more', { count: hiddenCount })}
        </button>
      )}
      {expanded && hosts.length > LINKED_HOSTS_VISIBLE && (
        <button type="button" onClick={() => setExpanded(false)} className={moreToggle}>
          {t('list.collapse')}
        </button>
      )}
    </span>
  );
}
