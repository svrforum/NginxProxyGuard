import { useState, useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { confirmGlobalRateLimitDNS, getGlobalRateLimit, updateGlobalRateLimit } from '../api/global-rate-limit'
import type { GlobalRateLimit, UpdateGlobalRateLimitRequest } from '../types/security'
import { usePermissions } from '../hooks/usePermissions'
import { RateLimitFields } from './proxy-host/tabs/security/RateLimitFields'
import { dnsNeedsPolling } from './common/dns/dnsName'
import { DNS_POLL_MS, dnsConfigKey, dnsNamesErrorsOf, type DnsNamesError } from './common/dns/dnsListField'
import { GlobalDefaultLayout } from './global-defaults/GlobalDefaultLayout'
import { useSaveFeedback } from './global-defaults/useSaveFeedback'
import { GLOBAL_DEFAULTS_USAGE_KEY } from '../api/global-defaults-usage'

type Draft = UpdateGlobalRateLimitRequest & { enabled: boolean }

const EMPTY: Draft = {
  enabled: false,
  requests_per_second: 50,
  burst_size: 100,
  zone_size: '10m',
  limit_by: 'ip',
  limit_response: 429,
  whitelist_ips: '',
}

function hydrate(g: GlobalRateLimit): Draft {
  return {
    enabled: g.enabled,
    requests_per_second: g.requests_per_second,
    burst_size: g.burst_size,
    zone_size: g.zone_size,
    limit_by: g.limit_by,
    limit_response: g.limit_response,
    whitelist_ips: g.whitelist_ips || '',
    whitelist_hostnames: g.whitelist_hostnames ?? [],
  }
}

export function GlobalRateLimitManager() {
  const { t } = useTranslation('waf')
  const queryClient = useQueryClient()
  // The global default's PUT and its confirm route need waf:write (#320).
  const { can } = usePermissions()
  const readOnly = !can('waf:write')

  const [data, setData] = useState<Draft>(EMPTY)
  const [dirty, setDirty] = useState(false)
  const { feedback, showSuccess, showError, clear } = useSaveFeedback()
  const [nameErrors, setNameErrors] = useState<DnsNamesError[]>([])

  const { data: global, isLoading, isError, refetch } = useQuery({
    queryKey: ['global-rate-limit'],
    queryFn: getGlobalRateLimit,
    // Faster only while an exception domain waits for its answer or for nginx.
    refetchInterval: (query) =>
      dnsNeedsPolling(query.state.data?.whitelist_hostname_status ?? []) ? DNS_POLL_MS : 60000,
  })

  // Copy the record into the draft when it loads and when the default itself
  // changes; a refetch that only moves the domains' state leaves an unsaved
  // edit alone (#320).
  const hydratedKey = useRef<string | null>(null)
  useEffect(() => {
    if (!global) return
    const key = dnsConfigKey(global)
    if (key === hydratedKey.current) return
    hydratedKey.current = key
    setData(hydrate(global))
    setDirty(false)
  }, [global])

  const patch = (p: Partial<Draft>) => {
    setData((prev) => ({ ...prev, ...p }))
    setDirty(true)
    clear()
  }

  const mutation = useMutation({
    mutationFn: (draft: Draft) => updateGlobalRateLimit(draft),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['global-rate-limit'] })
      queryClient.invalidateQueries({ queryKey: GLOBAL_DEFAULTS_USAGE_KEY })
      setDirty(false)
      setNameErrors([])
      showSuccess(t('globalRateLimit.saveSuccess'))
    },
    onError: (err, draft) => {
      // Keep the translated headline; append the server's reason (which names
      // the rejected whitelist entry) so a 400 is actionable, not mute (#263).
      // A refused domain is also marked on its chip (#320).
      setNameErrors(dnsNamesErrorsOf(err, 'whitelist_hostnames', draft.whitelist_hostnames))
      showError(t('globalRateLimit.saveFailed'), err)
    },
  })

  const handleDiscard = () => {
    setData(global ? hydrate(global) : EMPTY)
    setDirty(false)
    setNameErrors([])
  }

  return (
    <GlobalDefaultLayout
      usage="rate_limit"
      title={t('navigation:sidebar.items.globalRateLimit')}
      description={t('globalRateLimit.subtitle')}
      loading={isLoading}
      loadFailed={isError && !global}
      onRetry={() => refetch()}
      readOnly={readOnly}
      card={{
        title: t('globalRateLimit.enableTitle'),
        description: t('globalRateLimit.enableDescription'),
        enabled: { checked: data.enabled, onChange: (enabled) => patch({ enabled }) },
      }}
      info={{ title: t('globalRateLimit.infoTitle'), description: t('globalRateLimit.infoDesc') }}
      save={{
        dirty,
        saving: mutation.isPending,
        onSave: () => mutation.mutate(data),
        onDiscard: handleDiscard,
        unsavedText: t('globalRateLimit.unsavedChanges'),
        feedback,
        onDismissFeedback: clear,
      }}
    >
      {data.enabled && (
        <RateLimitFields
          values={{
            requests_per_second: data.requests_per_second ?? 50,
            burst_size: data.burst_size ?? 100,
            limit_by: data.limit_by ?? 'ip',
            limit_response: data.limit_response ?? 429,
            whitelist_ips: data.whitelist_ips ?? '',
            whitelist_hostnames: data.whitelist_hostnames ?? [],
          }}
          onChange={patch}
          domains={{
            statuses: global?.whitelist_hostname_status,
            canWrite: !readOnly,
            onConfirm: confirmGlobalRateLimitDNS,
            onRefetch: () => queryClient.invalidateQueries({ queryKey: ['global-rate-limit'] }),
            errors: nameErrors,
          }}
        />
      )}
    </GlobalDefaultLayout>
  )
}
