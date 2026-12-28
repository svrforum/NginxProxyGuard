import { useTranslation } from 'react-i18next';
import { IconBan } from '../../ui';

interface BannedIPBadgeProps {
  ip?: string;
  isBanned?: boolean;
}

/**
 * Client IP on one line: long addresses (IPv6) are cut with the full value in the title. A banned
 * one has a sign after it, not the word, which left no room for the address in a log table.
 */
export function BannedIPBadge({ ip, isBanned }: BannedIPBadgeProps) {
  const { t } = useTranslation('logs');

  if (!ip) return <span className="text-fg-subtle">-</span>;

  const ipClassName = 'min-w-0 truncate font-mono text-caption';

  if (isBanned) {
    return (
      <span className="flex min-w-0 items-center gap-1 text-danger" title={`${ip} · ${t('badges.banned')}`}>
        <span className={ipClassName}>{ip}</span>
        <IconBan size={14} label={t('badges.banned')} />
      </span>
    );
  }

  return (
    <span className={`block ${ipClassName} text-fg`} title={ip}>
      {ip}
    </span>
  );
}
