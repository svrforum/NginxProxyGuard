import type { TFunction } from 'i18next'

/** "3시간 전" for a past time. The caller loads the namespace waf. */
export function relativeTime(time: string, t: TFunction): string {
  const minutes = Math.floor((Date.now() - new Date(time).getTime()) / 60_000)
  if (minutes < 1) return t('waf:bannedIp.time.justNow')
  if (minutes < 60) return t('waf:bannedIp.time.minutesAgo', { count: minutes })
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return t('waf:bannedIp.time.hoursAgo', { count: hours })
  return t('waf:bannedIp.time.daysAgo', { count: Math.floor(hours / 24) })
}
