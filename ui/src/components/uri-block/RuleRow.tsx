import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { URIMatchType } from '../../types/security'
import { Badge } from '../ui'

/** Exact / prefix / regex as a neutral badge: the kind of match, not a state. */
export function MatchTypeBadge({ matchType }: { matchType: URIMatchType | string }) {
  const { t } = useTranslation('waf')
  const known = matchType === 'exact' || matchType === 'prefix' || matchType === 'regex'
  return <Badge className="shrink-0">{known ? t(`uriBlock.matchTypes.${matchType}`) : matchType}</Badge>
}

interface RuleRowProps {
  matchType: URIMatchType
  pattern: string
  description?: string
  enabled: boolean
  /** Badges after the description ("new"). */
  badges?: ReactNode
  /** Controls on the right: the rule's allowed IPs and its delete button. */
  children?: ReactNode
}

/** One URI block rule: how it matches, the pattern, what it is for, and its controls. */
export function RuleRow({ matchType, pattern, description, enabled, badges, children }: RuleRowProps) {
  const { t } = useTranslation(['waf', 'common'])
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-2 py-2.5">
      <div className={`flex min-w-0 flex-1 basis-64 items-center gap-2.5 ${enabled ? '' : 'opacity-60'}`}>
        <MatchTypeBadge matchType={matchType} />
        <code className="min-w-0 truncate font-mono text-[0.8125rem] text-fg" title={pattern}>
          {pattern}
        </code>
        {description && (
          <span className="min-w-0 truncate text-sm text-fg-subtle" title={description}>
            {description}
          </span>
        )}
        {!enabled && <Badge className="shrink-0">{t('common:status.disabled')}</Badge>}
        {badges}
      </div>
      {children}
    </li>
  )
}
