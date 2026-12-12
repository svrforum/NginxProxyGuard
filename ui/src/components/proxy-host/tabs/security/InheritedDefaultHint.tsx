import { useQuery } from '@tanstack/react-query'
import { Trans, useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { getGlobalWAF } from '../../../../api/global-waf'
import { getGlobalBotFilter } from '../../../../api/global-bot-filter'
import { getGlobalGeo } from '../../../../api/global-geo'
import { getGlobalCloudProviders } from '../../../../api/global-cloud-providers'
import { getGlobalRateLimit } from '../../../../api/global-rate-limit'
import { getGlobalSecurityHeaders } from '../../../../api/global-security-headers'
import { usePermissions } from '../../../../hooks/usePermissions'
import { IconExternalLink, Skeleton } from '../../../ui'

export type InheritedFeature = 'waf' | 'botFilter' | 'geo' | 'cloud' | 'rateLimit' | 'securityHeaders'

/** What the global default does right now, in words: "켜짐 (차단 모드)". */
type Describe<T> = (data: T, t: TFunction) => string

interface FeatureSpec<T> {
  /** The key the global default's own page reads it under, so both share one cache entry. */
  queryKey: readonly string[]
  queryFn: () => Promise<T>
  /** That page, under 전역 기본값. */
  route: string
  /** Its sidebar name (navigation namespace). */
  pageKey: string
  describe: Describe<T>
}

const on = (t: TFunction, detail?: string) =>
  detail ? t('form.globalDefault.onWith', { detail }) : t('common:status.on')
const off = (t: TFunction) => t('common:status.off')

function spec<T>(s: FeatureSpec<T>): FeatureSpec<unknown> {
  return s as unknown as FeatureSpec<unknown>
}

const FEATURES: Record<InheritedFeature, FeatureSpec<unknown>> = {
  waf: spec({
    queryKey: ['global-waf'],
    queryFn: getGlobalWAF,
    route: '/waf/global-waf',
    pageKey: 'sidebar.items.globalWaf',
    describe: (g, t) =>
      g.enabled ? on(t, t(g.mode === 'detection' ? 'form.globalDefault.wafDetection' : 'form.globalDefault.wafBlocking')) : off(t),
  }),
  botFilter: spec({
    queryKey: ['global-bot-filter'],
    queryFn: getGlobalBotFilter,
    route: '/waf/global-bot-filter',
    pageKey: 'sidebar.items.globalBotFilter',
    describe: (g, t) => (g.enabled ? on(t) : off(t)),
  }),
  geo: spec({
    queryKey: ['global-geo'],
    queryFn: getGlobalGeo,
    route: '/waf/global-geo',
    pageKey: 'sidebar.items.globalGeo',
    describe: (g, t) => {
      if (!g.enabled) return off(t)
      const count = g.countries?.length ?? 0
      return on(t, t(g.mode === 'whitelist' ? 'form.globalDefault.geoAllow' : 'form.globalDefault.geoBlock', { count }))
    },
  }),
  // Cloud blocking has no switch of its own: it is on while it blocks a provider.
  cloud: spec({
    queryKey: ['global-cloud-providers'],
    queryFn: getGlobalCloudProviders,
    route: '/waf/global-cloud',
    pageKey: 'sidebar.items.globalCloud',
    describe: (g, t) => {
      const count = g.blocked_providers?.length ?? 0
      return count > 0 ? on(t, t('form.globalDefault.cloudBlocked', { count })) : off(t)
    },
  }),
  rateLimit: spec({
    queryKey: ['global-rate-limit'],
    queryFn: getGlobalRateLimit,
    route: '/waf/global-rate-limit',
    pageKey: 'sidebar.items.globalRateLimit',
    describe: (g, t) =>
      g.enabled ? on(t, t('form.globalDefault.rateLimit', { rps: g.requests_per_second, burst: g.burst_size })) : off(t),
  }),
  securityHeaders: spec({
    queryKey: ['global-security-headers'],
    queryFn: getGlobalSecurityHeaders,
    route: '/waf/global-security-headers',
    pageKey: 'sidebar.items.globalSecurityHeaders',
    describe: (g, t) => (g.enabled ? on(t) : off(t)),
  }),
}

interface InheritedDefaultHintProps {
  feature: InheritedFeature
  /** Today's sentence ("이 호스트는 전역 WAF 기본값을 사용합니다."), always shown. */
  hint: string
}

/**
 * Under "상속": the sentence that the host follows the global default, and
 * what that default is right now ("전역 기본값: 켜짐 (차단 모드)") with a link
 * to its page. The link opens a new tab, so edits in the host form survive.
 * Only reads (GET) the global default, with the global page's own query key.
 * Nothing shows while it loads (a placeholder keeps the height), and a role
 * without waf:read, or a failed read, keeps the sentence alone.
 */
export function InheritedDefaultHint({ feature, hint }: InheritedDefaultHintProps) {
  const { t } = useTranslation(['proxyHost', 'common', 'navigation'])
  const { can, isLoading: permissionsLoading } = usePermissions()
  const allowed = !permissionsLoading && can('waf:read')
  const def = FEATURES[feature]
  const { data, isError } = useQuery({
    queryKey: def.queryKey,
    queryFn: def.queryFn,
    enabled: allowed,
  })

  const page = `${t('navigation:sidebar.sections.globalDefaults')} › ${t(`navigation:${def.pageKey}`)}`

  return (
    <div className="flex flex-col gap-1">
      <p className="text-caption text-fg-subtle">{hint}</p>
      {allowed && !isError && (
        data === undefined ? (
          <Skeleton className="h-[1.1rem] w-56 max-w-full" />
        ) : (
          <p className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-caption text-fg-muted">
            <span>
              <Trans
                t={t}
                i18nKey="form.globalDefault.value"
                values={{ value: def.describe(data, t) }}
                components={{ b: <strong className="font-semibold text-fg" /> }}
              />
            </span>
            <a
              href={def.route}
              target="_blank"
              rel="noopener"
              aria-label={t('form.globalDefault.openLabel', { page })}
              className="inline-flex items-center gap-1 rounded-badge font-semibold text-accent hover:underline"
            >
              {page}
              <IconExternalLink size={13} />
            </a>
          </p>
        )
      )}
    </div>
  )
}
