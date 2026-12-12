import { useTranslation } from 'react-i18next';
import type { DNSEntryStatus } from '../../../types/dnsEntries';
import { Badge, type BadgeTone } from '../../ui';

const TONES: Record<string, BadgeTone> = {
  ok: 'success',
  pending: 'neutral',
  stale: 'warning',
  expired: 'danger',
  rejected: 'danger',
  not_found: 'danger',
  needs_review: 'warning',
};

function Pill({ tone, label, title, status }: { tone: BadgeTone; label: string; title?: string; status?: string }) {
  return (
    <Badge tone={tone} dot title={title} data-status={status} className="rounded-full">
      {label}
    </Badge>
  );
}

/**
 * The state of one domain entry, plus a grey pill when the feature is off and a
 * red one while a removed address is still allowed by the running nginx.
 */
export function DnsStatusBadge({ status }: { status: DNSEntryStatus | null }) {
  const { t } = useTranslation('dnsEntries');
  if (!status) {
    return <Pill tone="neutral" label={t('status.unknown')} status="unknown" />;
  }
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <Pill
        tone={TONES[status.status] ?? 'neutral'}
        label={t(`status.${status.status}`, { defaultValue: status.status })}
        status={status.status}
      />
      {status.disabled && <Pill tone="neutral" label={t('status.disabled')} title={t('status.disabledHelp')} />}
      {status.revoke_pending && <Pill tone="danger" label={t('status.revokePending')} title={t('status.revokePendingHelp')} />}
    </span>
  );
}
