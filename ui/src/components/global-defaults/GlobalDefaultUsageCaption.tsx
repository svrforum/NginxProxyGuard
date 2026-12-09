import { useQuery } from '@tanstack/react-query'
import { Trans, useTranslation } from 'react-i18next'
import {
  GLOBAL_DEFAULTS_USAGE_KEY,
  fetchGlobalDefaultsUsage,
  type GlobalDefaultFeature,
} from '../../api/global-defaults-usage'
import { usePermissions } from '../../hooks/usePermissions'

const number = <strong className="font-semibold text-fg tabular-nums" />

/**
 * One quiet line under a global default's page header: how many proxy hosts
 * follow this default, how many run their own settings, and how many turned it
 * off. The line's height is kept while it loads; it is left out when the counts
 * cannot be read.
 */
export function GlobalDefaultUsageCaption({ feature }: { feature: GlobalDefaultFeature }) {
  const { t } = useTranslation('waf')
  const { can, isLoading: permissionsLoading } = usePermissions()
  const allowed = !permissionsLoading && can('waf:read')
  const { data, isError } = useQuery({
    queryKey: GLOBAL_DEFAULTS_USAGE_KEY,
    queryFn: fetchGlobalDefaultsUsage,
    enabled: allowed,
  })

  if (isError || (!permissionsLoading && !allowed)) return null
  const usage = data?.[feature]
  if (!usage) {
    return <p aria-hidden="true" className="min-h-[1.45em] text-caption" />
  }
  return (
    <p className="min-h-[1.45em] text-caption text-fg-muted">
      <Trans t={t} i18nKey="globalDefaultsUsage.inherit" count={usage.inherit} components={{ b: number }} />
      {' · '}
      <Trans t={t} i18nKey="globalDefaultsUsage.override" count={usage.override} components={{ b: number }} />
      {usage.disable > 0 && (
        <>
          {' · '}
          <Trans t={t} i18nKey="globalDefaultsUsage.disable" count={usage.disable} components={{ b: number }} />
        </>
      )}
    </p>
  )
}
