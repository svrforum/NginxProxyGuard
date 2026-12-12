import { useTranslation } from 'react-i18next';
import type { DNSHostRef } from '../../../types/dnsEntries';

interface DnsLoginBypassWarningProps {
  /** Hosts with a login that use the list; null when the caller may not read hosts. */
  hosts?: DNSHostRef[] | null;
  /** How many such hosts there are. Nothing renders at 0 unless forThisHost. */
  count?: number;
  /** In the host form the host being edited is the one at risk, so no host list is shown. */
  forThisHost?: boolean;
}

const VISIBLE_HOSTS = 5;

/**
 * "These domains skip the login": a satisfy-any access list with domain entries
 * lets a client at a domain's address past a host's ForwardAuth or auth_basic
 * (#320). Shown in the list editor, the host form and the overview.
 */
export function DnsLoginBypassWarning({ hosts, count = 0, forThisHost = false }: DnsLoginBypassWarningProps) {
  const { t } = useTranslation('dnsEntries');
  if (!forThisHost && count <= 0) return null;
  const listed = hosts ?? [];
  const shown = listed.slice(0, VISIBLE_HOSTS);
  return (
    <div role="note" className="rounded-control bg-warning-subtle px-3.5 py-3 text-warning">
      <p className="text-sm font-semibold">{t('loginBypass.title')}</p>
      <p className="mt-1 text-caption text-fg-muted">{forThisHost ? t('loginBypass.host') : t('loginBypass.list')}</p>
      {!forThisHost &&
        (shown.length > 0 ? (
          <ul className="mt-1.5 flex flex-wrap gap-1.5">
            {shown.map((host) => (
              <li key={host.id} className="break-all rounded-badge bg-surface px-1.5 py-0.5 font-mono text-caption text-fg">
                {host.domain}
              </li>
            ))}
            {listed.length > shown.length && (
              <li className="text-caption text-fg-muted">{t('loginBypass.more', { count: listed.length - shown.length })}</li>
            )}
          </ul>
        ) : (
          <p className="mt-1 text-caption text-fg-muted">{t('loginBypass.count', { count })}</p>
        ))}
    </div>
  );
}
