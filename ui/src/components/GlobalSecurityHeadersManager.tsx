import { useState, useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { getGlobalSecurityHeaders, updateGlobalSecurityHeaders, type GlobalSecurityHeaders } from '../api/global-security-headers'
import { SecurityHeadersFields } from './proxy-host/tabs/security/SecurityHeadersFields'
import type { CreateSecurityHeadersRequest } from '../types/security'
import { usePermissions } from '../hooks/usePermissions'
import { GlobalDefaultLayout } from './global-defaults/GlobalDefaultLayout'
import { useSaveFeedback } from './global-defaults/useSaveFeedback'
import { GLOBAL_DEFAULTS_USAGE_KEY } from '../api/global-defaults-usage'

type Draft = CreateSecurityHeadersRequest

const EMPTY: Draft = {
  enabled: false,
  hsts_enabled: true,
  hsts_max_age: 31536000,
  hsts_include_subdomains: true,
  hsts_preload: false,
  x_frame_options: 'SAMEORIGIN',
  x_content_type_options: true,
  x_xss_protection: true,
  referrer_policy: 'strict-origin-when-cross-origin',
  content_security_policy: '',
  permissions_policy: '',
}

function hydrate(g: GlobalSecurityHeaders): Draft {
  return {
    enabled: g.enabled,
    hsts_enabled: g.hsts_enabled,
    hsts_max_age: g.hsts_max_age,
    hsts_include_subdomains: g.hsts_include_subdomains,
    hsts_preload: g.hsts_preload,
    x_frame_options: g.x_frame_options,
    x_content_type_options: g.x_content_type_options,
    x_xss_protection: g.x_xss_protection,
    referrer_policy: g.referrer_policy,
    content_security_policy: g.content_security_policy || '',
    permissions_policy: g.permissions_policy || '',
  }
}

export function GlobalSecurityHeadersManager() {
  const { t } = useTranslation('waf')
  const queryClient = useQueryClient()
  const { can } = usePermissions()
  const readOnly = !can('waf:write')

  const [data, setData] = useState<Draft>(EMPTY)
  const [dirty, setDirty] = useState(false)
  const { feedback, showSuccess, showError, clear } = useSaveFeedback()

  const { data: global, isLoading, isError, refetch } = useQuery({
    queryKey: ['global-security-headers'],
    queryFn: getGlobalSecurityHeaders,
    refetchInterval: 60000,
  })

  useEffect(() => {
    if (global) {
      setData(hydrate(global))
      setDirty(false)
    }
  }, [global])

  const setDataDirty: React.Dispatch<React.SetStateAction<Draft>> = (action) => {
    setData(action)
    setDirty(true)
    clear()
  }

  const mutation = useMutation({
    mutationFn: () => updateGlobalSecurityHeaders(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['global-security-headers'] })
      queryClient.invalidateQueries({ queryKey: GLOBAL_DEFAULTS_USAGE_KEY })
      setDirty(false)
      showSuccess(t('globalSecurityHeaders.saveSuccess'))
    },
    onError: (err) => showError(t('globalSecurityHeaders.saveFailed'), err),
  })

  const handleDiscard = () => {
    setData(global ? hydrate(global) : EMPTY)
    setDirty(false)
  }

  return (
    <GlobalDefaultLayout
      usage="security_headers"
      title={t('navigation:sidebar.items.globalSecurityHeaders')}
      description={t('globalSecurityHeaders.subtitle')}
      loading={isLoading}
      loadFailed={isError && !global}
      onRetry={() => refetch()}
      readOnly={readOnly}
      card={{
        title: t('globalSecurityHeaders.enableTitle'),
        description: t('globalSecurityHeaders.enableDescription'),
        enabled: {
          checked: !!data.enabled,
          onChange: (enabled) => setDataDirty((prev) => ({ ...prev, enabled })),
        },
      }}
      info={{ title: t('globalSecurityHeaders.infoTitle'), description: t('globalSecurityHeaders.infoDesc') }}
      save={{
        dirty,
        saving: mutation.isPending,
        onSave: () => mutation.mutate(),
        onDiscard: handleDiscard,
        unsavedText: t('globalSecurityHeaders.unsavedChanges'),
        feedback,
        onDismissFeedback: clear,
      }}
    >
      {data.enabled && <SecurityHeadersFields data={data} setData={setDataDirty} />}
    </GlobalDefaultLayout>
  )
}
