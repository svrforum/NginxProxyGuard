import type { TFunction } from 'i18next'
import type { HTTPSPlan } from '../../types/proxy-host'
import { DATE, formatDateTime } from '../../utils/dateTime'

/** What will happen about HTTPS, in one or two sentences. */
export function planText(t: TFunction<'proxyHost'>, plan: HTTPSPlan, language: string): string {
  const say = (key: string, values?: Record<string, string>) => t(`add.plan.${key}`, values ?? {})
  const parts: string[] = []
  switch (plan.method) {
    case 'existing':
      parts.push(
        plan.certificate?.name
          ? say(plan.certificate.expires_at ? 'existing' : 'existingNoDate', {
              name: plan.certificate.name,
              date: plan.certificate.expires_at ? formatDateTime(plan.certificate.expires_at, DATE, language) : '',
            })
          : say('existingUnnamed'),
      )
      break
    case 'dns':
      parts.push(say('dns', { provider: plan.dns_provider?.name ?? '' }))
      break
    case 'self_signed':
      parts.push(say('tunnel'))
      break
    case 'none':
      parts.push(say(plan.reason ?? 'not_public'))
      break
    default:
      parts.push(say('web'))
  }
  if (plan.staging) parts.push(say('staging'))
  return parts.join(' ')
}
