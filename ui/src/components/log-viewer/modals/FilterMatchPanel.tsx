import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { matchFilterSubscriptions } from '../../../api/filter-subscriptions'
import type { Log } from '../../../types/log'
import { Badge, Section } from '../../ui'

/**
 * Which subscription blocked this request (#230).
 *
 * A filter_subscription block in the access log says only THAT a list matched.
 * nginx resolves every subscribed range through one shared radix tree, so it
 * cannot say which list a hit came from — and the operator was left disabling
 * subscriptions one at a time until the block stopped.
 *
 * The answer is looked up here rather than tagged onto the request: it costs
 * nothing per request, and it works on log rows that were written before this
 * existed.
 */
export function FilterMatchPanel({ log }: { log: Log }) {
  const { t } = useTranslation('logs')

  const { data, isLoading, isError } = useQuery({
    queryKey: ['filter-match', log.client_ip, log.http_user_agent],
    queryFn: () => matchFilterSubscriptions(log.client_ip ?? '', log.http_user_agent ?? ''),
    enabled: !!(log.client_ip || log.http_user_agent),
    staleTime: 60_000,
  })

  const matches = [...(data?.ip_matches ?? []), ...(data?.user_agent_matches ?? [])]
  const active = matches.filter((m) => m.enabled)
  const inactive = matches.filter((m) => !m.enabled)

  return (
    <Section level={4} title={t('filterMatch.title')}>
      {isLoading && <p className="text-sm text-fg-muted">{t('filterMatch.loading')}</p>}
      {isError && <p className="text-sm text-danger">{t('filterMatch.failed')}</p>}

      {!isLoading && !isError && active.length === 0 && (
        // A block with no live match is worth saying out loud: the list was
        // probably edited or the entry excluded after the request was refused.
        <p className="text-sm text-fg-muted">{t('filterMatch.none')}</p>
      )}

      {active.length > 0 && (
        <ul className="flex flex-col gap-1.5">
          {active.map((m) => (
            <li key={`${m.subscription_id}-${m.matched_value}`} className="flex flex-wrap items-center gap-2 text-sm">
              <span className="font-medium text-fg">{m.subscription_name}</span>
              <Badge className="font-mono">{m.matched_value}</Badge>
              {m.reason && <span className="text-caption text-fg-muted">{m.reason}</span>}
            </li>
          ))}
        </ul>
      )}

      {inactive.length > 0 && (
        <p className="text-caption text-fg-muted">
          {t('filterMatch.alsoDisabled', { names: inactive.map((m) => m.subscription_name).join(', ') })}
        </p>
      )}
    </Section>
  )
}

export default FilterMatchPanel
