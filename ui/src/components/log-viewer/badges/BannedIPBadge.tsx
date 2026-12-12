import { useTranslation } from 'react-i18next';
import { Badge } from '../../ui';

interface BannedIPBadgeProps {
  ip?: string;
  isBanned?: boolean;
}

/** Client IP on one line: long addresses (IPv6) are cut with the full value in the title. */
export function BannedIPBadge({ ip, isBanned }: BannedIPBadgeProps) {
  const { t } = useTranslation('logs');

  if (!ip) return <span className="text-fg-subtle">-</span>;

  const ipClassName = 'min-w-0 truncate font-mono text-caption';

  if (isBanned) {
    return (
      <span className="flex min-w-0 items-center gap-1.5" title={ip}>
        <span className={`${ipClassName} text-danger`}>{ip}</span>
        <Badge tone="danger">{t('badges.banned', { defaultValue: 'Banned' })}</Badge>
      </span>
    );
  }

  return (
    <span className={`block ${ipClassName} text-fg`} title={ip}>
      {ip}
    </span>
  );
}
