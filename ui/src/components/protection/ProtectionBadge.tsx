import { useTranslation } from 'react-i18next'
import type { HostProtection } from '../../types/protection'
import { Badge, type BadgeProps } from '../ui'
import { levelText, protectionText } from './protectionText'

/** What a host is protected with. Green only for what blocks now. */
export function ProtectionBadge({ protection, className }: { protection: HostProtection } & Pick<BadgeProps, 'className'>) {
  const { t } = useTranslation('protection')
  return (
    <Badge tone={protection.waf === 'blocking' ? 'success' : protection.waf === 'log_only' ? 'accent' : 'neutral'} className={className} title={protectionText(t, protection)}>
      {levelText(t, protection)}
    </Badge>
  )
}
