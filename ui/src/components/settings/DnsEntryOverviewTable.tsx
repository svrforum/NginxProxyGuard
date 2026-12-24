import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { DNSEntryOverviewEntry, DNSEntryUse } from '../../types/dnsEntries';
import { DnsStatusBadge } from '../common/dns/DnsStatusBadge';
import { formatDnsTime } from '../common/dns/dnsName';
import { Badge, Button } from '../ui';
import { confirmListOf, splitUses } from './dnsEntryOverview';

interface DnsEntryOverviewTableProps {
  entries: DNSEntryOverviewEntry[];
  /** The caller may confirm through an access list (access:write). */
  canConfirm: boolean;
  /** Opens "Allow again" for a name, through the given access list. */
  onConfirm: (hostname: string, listId: string) => void;
}

// A name can carry many addresses and many uses: show a few and count the
// rest so one row cannot stretch the table (memory: unbounded list in card UI).
const VISIBLE_ADDRESSES = 4;
const VISIBLE_USES = 3;

const chip = 'rounded-badge px-1.5 py-0.5 text-caption';

/** Whether the element is wider than its box, kept current as either changes size. */
function useOverflowsX<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [overflows, setOverflows] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return undefined;
    const check = () => setOverflows(el.scrollWidth > el.clientWidth + 1);
    check();
    const observer = new ResizeObserver(check);
    observer.observe(el);
    if (el.firstElementChild) observer.observe(el.firstElementChild);
    return () => observer.disconnect();
  }, []);
  return [ref, overflows] as const;
}

/**
 * Every domain in use: where it is used, its state, the
 * addresses nginx allows, warnings, hosts where it skips a login, and
 * "Allow again" for a name in review.
 */
export default function DnsEntryOverviewTable({ entries, canConfirm, onConfirm }: DnsEntryOverviewTableProps) {
  const { t, i18n } = useTranslation('dnsEntries');
  const time = (iso: string | null) => formatDnsTime(iso, i18n.language);
  const [scrollerRef, overflows] = useOverflowsX<HTMLDivElement>();
  // "Access list: A", "Priority allow: host.example.com". A global list's use
  // has no name (owner "global") and the global trusted list's no owner, so
  // their chips carry the kind alone (#320). The blocked paths of all hosts
  // apply to every host; the other two global lists are only defaults.
  const labelOfUse = (use: DNSEntryUse) => {
    const kind = t(`overview.useKinds.${use.kind}`, { defaultValue: use.kind });
    if (use.owner_name) return t('overview.use', { kind, name: use.owner_name });
    if (use.owner_id !== 'global') return kind;
    return t(use.kind === 'uri_block' ? 'overview.useGlobal' : 'overview.useDefault', { kind });
  };

  // The table scrolls sideways inside its card when the card is narrower than
  // it. That scroll is said out loud (a phone hides scrollbars), the domain
  // column stays put while the rest moves, and the box takes keyboard focus so
  // arrow keys reach the hidden columns. "relative" keeps the header's sr-only
  // label (absolutely positioned) in that scroll box: without it the label's
  // containing block is the page, which then scrolls sideways on a phone.
  return (
    <div className="flex flex-col gap-2">
      {overflows && (
        <p data-testid="dns-overview-scroll-hint" className="text-caption text-fg-muted">
          {t('overview.scrollHint')}
        </p>
      )}
    <div
      ref={scrollerRef}
      className="relative overflow-x-auto rounded-control"
      tabIndex={overflows ? 0 : undefined}
      role={overflows ? 'region' : undefined}
      aria-label={overflows ? t('overview.title') : undefined}
    >
      <table className="w-full min-w-[48rem] text-sm">
        <thead>
          <tr className="border-b border-subtle text-start text-label font-semibold text-fg-muted">
            <th scope="col" className="sticky start-0 z-[1] bg-surface px-3 py-2 text-start">{t('overview.columns.name')}</th>
            <th scope="col" className="px-3 py-2 text-start">{t('overview.columns.uses')}</th>
            <th scope="col" className="px-3 py-2 text-start">{t('overview.columns.status')}</th>
            <th scope="col" className="px-3 py-2 text-start">{t('overview.columns.addresses')}</th>
            <th scope="col" className="px-3 py-2 text-start">{t('overview.columns.warnings')}</th>
            <th scope="col" className="px-3 py-2">
              <span className="sr-only">{t('overview.columns.actions')}</span>
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-subtle">
          {entries.map((entry) => {
            const addresses = entry.addresses ?? [];
            const pending = entry.pending_addresses ?? [];
            const warnings = entry.warnings ?? [];
            const { shown, rest } = splitUses(entry.uses, VISIBLE_USES);
            const listId = confirmListOf(entry);
            const pendingText =
              pending.slice(0, VISIBLE_ADDRESSES).join(', ') +
              (pending.length > VISIBLE_ADDRESSES ? ` ${t('list.more', { count: pending.length - VISIBLE_ADDRESSES })}` : '');
            return (
              <tr key={entry.hostname} data-testid="dns-overview-row" data-hostname={entry.hostname} className="align-top">
                <td className="sticky start-0 z-[1] w-48 max-w-48 bg-surface px-3 py-3">
                  <span className="block font-mono text-sm [overflow-wrap:anywhere] text-fg">{entry.hostname}</span>
                  {entry.canonical_name && entry.canonical_name !== entry.hostname && (
                    <span className="mt-1 block text-caption [overflow-wrap:anywhere] text-fg-muted">
                      {t('list.canonical', { name: entry.canonical_name })}
                    </span>
                  )}
                  <span className="mt-1 block text-caption text-fg-subtle">
                    {entry.last_checked_at
                      ? t('list.checkedAt', { time: time(entry.last_checked_at) })
                      : t('list.neverChecked')}
                  </span>
                </td>

                <td className="px-3 py-3">
                  <div className="flex flex-wrap gap-1">
                    {shown.map((use) => (
                      <span
                        key={use.scope}
                        className={`${chip} bg-accent-subtle text-accent`}
                      >
                        {labelOfUse(use)}
                      </span>
                    ))}
                    {rest.length > 0 && (
                      <span
                        className="text-caption text-fg-muted"
                        title={rest.map(labelOfUse).join(', ')}
                      >
                        {t('list.more', { count: rest.length })}
                      </span>
                    )}
                    {entry.hidden_uses > 0 && (
                      <span
                        className={`${chip} bg-chip text-fg-muted`}
                        title={t('overview.hiddenUsesHelp')}
                      >
                        {t('overview.hiddenUses', { count: entry.hidden_uses })}
                      </span>
                    )}
                    {shown.length === 0 && entry.hidden_uses === 0 && (
                      <span className="text-caption text-fg-muted">{t('overview.noUses')}</span>
                    )}
                  </div>
                </td>

                <td className="px-3 py-3">
                  <DnsStatusBadge status={entry} />
                  {entry.status === 'needs_review' && entry.review_reason && (
                    <p className="mt-1 text-caption text-warning">
                      {t(`review.${entry.review_reason}`, {
                        from: entry.canonical_name || '-',
                        to: entry.observed_canonical_name || '-',
                      })}
                    </p>
                  )}
                  {entry.blocked_reason && (
                    <p
                      className={`mt-1 text-caption ${entry.revoke_pending ? 'text-danger' : 'text-warning'}`}
                    >
                      {t('list.notAppliedBecause', {
                        reason: t(`blocked.${entry.blocked_reason}`, { defaultValue: entry.blocked_reason }),
                      })}
                      {entry.blocking_file && (
                        <span className="ms-1 font-mono">{t('blocked.file', { file: entry.blocking_file })}</span>
                      )}
                    </p>
                  )}
                  {!entry.blocked_reason && !entry.applied && !entry.revoke_pending && addresses.length > 0 && (
                    <p className="mt-1 text-caption text-fg-muted">{t('list.notApplied')}</p>
                  )}
                  {entry.status === 'stale' && entry.stale_until && (
                    <p className="mt-1 text-caption text-warning">
                      {t('list.staleUntil', { time: time(entry.stale_until) })}
                    </p>
                  )}
                  {entry.error_code && (
                    <p className="mt-1 text-caption text-fg-muted">
                      {t('list.lastError', {
                        code: t(`errorCodes.${entry.error_code}`, { defaultValue: entry.error_code }),
                      })}
                    </p>
                  )}
                </td>

                <td className="px-3 py-3">
                  {addresses.length > 0 ? (
                    <div className="flex flex-wrap items-center gap-1">
                      {addresses.slice(0, VISIBLE_ADDRESSES).map((address) => (
                        <span
                          key={address}
                          className={`${chip} bg-chip font-mono text-fg`}
                        >
                          {address}
                        </span>
                      ))}
                      {addresses.length > VISIBLE_ADDRESSES && (
                        <span
                          className="text-caption text-fg-muted"
                          title={addresses.slice(VISIBLE_ADDRESSES).join(', ')}
                        >
                          {t('list.more', { count: addresses.length - VISIBLE_ADDRESSES })}
                        </span>
                      )}
                    </div>
                  ) : (
                    <span className="text-caption text-fg-muted">{t('list.noAddresses')}</span>
                  )}
                  {pending.length > 0 && (
                    <p className="mt-1 text-caption text-warning">
                      {entry.next_apply_at
                        ? t('list.pendingAt', { time: time(entry.next_apply_at), addresses: pendingText })
                        : t('list.pending', { addresses: pendingText })}
                    </p>
                  )}
                </td>

                <td className="px-3 py-3">
                  <div className="flex flex-wrap gap-1">
                    {warnings.map((warning) => (
                      <Badge key={warning} tone="warning" title={t(`warningHelp.${warning}`, { defaultValue: '' })}>
                        {t(`warnings.${warning}`, { defaultValue: warning })}
                      </Badge>
                    ))}
                    {entry.login_bypass_hosts > 0 && (
                      <Badge data-testid="dns-login-bypass" tone="danger" title={t('overview.loginBypassHelp')}>
                        {t('overview.loginBypass', { count: entry.login_bypass_hosts })}
                      </Badge>
                    )}
                    {warnings.length === 0 && entry.login_bypass_hosts === 0 && (
                      <span className="text-caption text-fg-subtle">-</span>
                    )}
                  </div>
                </td>

                <td className="px-3 py-3 text-end">
                  {canConfirm && entry.status === 'needs_review' && listId && (
                    <Button size="sm" variant="primary" className="whitespace-nowrap" onClick={() => onConfirm(entry.hostname, listId)}>
                      {t('actions.confirm')}
                    </Button>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
    </div>
  );
}
