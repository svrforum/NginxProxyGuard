import { useTranslation } from 'react-i18next';
import { Badge } from '../../ui';
import type { LogType } from '../types';

interface LogTypeBadgeProps {
  type: LogType;
}

/** Each log under the name of its page. */
const nameKeys: Record<LogType, string> = {
  access: 'subTabs.logs.access',
  error: 'subTabs.logs.error',
  modsec: 'subTabs.logs.wafEvents',
  stream: 'subTabs.logs.stream',
};

export function LogTypeBadge({ type }: LogTypeBadgeProps) {
  const { t } = useTranslation('navigation');
  return <Badge tone={type === 'error' || type === 'modsec' ? 'danger' : 'neutral'}>{t(nameKeys[type])}</Badge>;
}
