import { Badge } from '../../ui';
import type { LogType } from '../types';

interface LogTypeBadgeProps {
  type: LogType;
}

export function LogTypeBadge({ type }: LogTypeBadgeProps) {
  return <Badge tone={type === 'error' || type === 'modsec' ? 'danger' : 'neutral'}>{type}</Badge>;
}
