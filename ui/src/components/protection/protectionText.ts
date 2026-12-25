import type { TFunction } from 'i18next'
import type { HostProtection, ProtectionFilter } from '../../types/protection'

/** "Normal · Log only": the level of a host and what its WAF does. */
export const levelText = (t: TFunction, p: HostProtection): string =>
  [t(`protection:level.${p.level}.name`), p.waf !== 'off' && t(`protection:mode.${p.waf}`)].filter(Boolean).join(' · ')

/** The values of a level that has no name of its own; empty for the others. */
export const customValues = (t: TFunction, p: HostProtection): string =>
  p.level === 'custom' && p.waf !== 'off' ? t('protection:values', { sensitivity: p.sensitivity, score: p.score }) : ''

/** Both, for a place with room for one line only. */
export function protectionText(t: TFunction, p: HostProtection): string {
  const values = customValues(t, p)
  return levelText(t, p) + (values && ` (${values})`)
}

/** The name of one choice of the filter by protection. */
export const protectionFilterText = (t: TFunction, f: ProtectionFilter): string =>
  t(f === 'log_only' || f === 'blocking' ? `protection:mode.${f}` : `protection:level.${f}.name`)
