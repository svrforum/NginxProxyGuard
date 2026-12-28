import { useTranslation } from 'react-i18next';
import { Badge } from '../../ui';
import type { BlockReason, BotCategory } from '../types';

interface BlockReasonBadgeProps {
  reason?: BlockReason;
  category?: BotCategory;
  /** For the narrow column of the log table; the tooltip has the full name. */
  short?: boolean;
}

const reasonKeys: Record<string, string> = {
  waf: 'reasons.waf',
  bot_filter: 'reasons.botFilter',
  rate_limit: 'reasons.rateLimit',
  geo_block: 'reasons.geoBlock',
  banned_ip: 'reasons.bannedIp',
  exploit_block: 'reasons.exploitBlock',
  uri_block: 'reasons.uriBlock',
  cloud_provider_challenge: 'reasons.cloudChallenge',
  cloud_provider_block: 'reasons.cloudBlock',
  access_denied: 'reasons.accessDenied',
  filter_subscription: 'reasons.filterSubscription',
};

const shortKeys: Record<string, string> = {
  waf: 'reasons.wafShort',
  exploit_block: 'reasons.exploitBlockShort',
  uri_block: 'reasons.uriBlockShort',
  filter_subscription: 'reasons.filterSubscriptionShort',
};

const categoryKeys: Record<string, string> = {
  bad_bot: 'bots.badBot',
  ai_bot: 'bots.aiBot',
  suspicious: 'bots.suspicious',
  search_engine: 'bots.searchEngine',
  custom: 'bots.custom',
};

/** Every block reason is the same danger badge; the word says which one. */
export function BlockReasonBadge({ reason, category, short }: BlockReasonBadgeProps) {
  const { t } = useTranslation('logs');
  if (!reason || reason === 'none') return null;

  const label = reasonKeys[reason] ? t(reasonKeys[reason]) : reason;
  const categoryLabel = category ? ` (${categoryKeys[category] ? t(categoryKeys[category]) : category})` : '';

  return (
    <Badge tone="danger" title={`${label}${categoryLabel}`}>
      <span className="truncate">{short && shortKeys[reason] ? t(shortKeys[reason]) : label}</span>
    </Badge>
  );
}
