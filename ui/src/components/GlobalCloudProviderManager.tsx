import { useState, useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { getGlobalCloudProviders, updateGlobalCloudProviders } from '../api/global-cloud-providers'
import { CloudProviderFields } from './proxy-host/tabs/security/CloudProviderFields'
import { usePermissions } from '../hooks/usePermissions'
import { GlobalDefaultLayout } from './global-defaults/GlobalDefaultLayout'
import { useSaveFeedback } from './global-defaults/useSaveFeedback'
import { GLOBAL_DEFAULTS_USAGE_KEY } from '../api/global-defaults-usage'

export function GlobalCloudProviderManager() {
  const { t } = useTranslation('waf')
  const queryClient = useQueryClient()
  const { can } = usePermissions()
  const readOnly = !can('waf:write')

  const [blockedProviders, setBlockedProviders] = useState<string[]>([])
  const [challengeMode, setChallengeMode] = useState(false)
  const [allowSearchBots, setAllowSearchBots] = useState(false)
  const [dirty, setDirty] = useState(false)
  const { feedback, showSuccess, showError, clear } = useSaveFeedback()

  const { data: global, isLoading, isError, refetch } = useQuery({
    queryKey: ['global-cloud-providers'],
    queryFn: getGlobalCloudProviders,
    refetchInterval: 60000,
  })

  useEffect(() => {
    if (global) {
      setBlockedProviders(global.blocked_providers || [])
      setChallengeMode(global.challenge_mode)
      setAllowSearchBots(global.allow_search_bots)
      setDirty(false)
    }
  }, [global])

  const wrap = <T,>(setter: (v: T) => void) => (v: T) => { setter(v); setDirty(true); clear() }

  const mutation = useMutation({
    mutationFn: () => updateGlobalCloudProviders({
      blocked_providers: blockedProviders,
      challenge_mode: challengeMode,
      allow_search_bots: allowSearchBots,
    }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['global-cloud-providers'] })
      queryClient.invalidateQueries({ queryKey: GLOBAL_DEFAULTS_USAGE_KEY })
      setDirty(false)
      showSuccess(t('globalCloudProviders.saveSuccess'))
    },
    onError: (err) => showError(t('globalCloudProviders.saveFailed'), err),
  })

  const handleDiscard = () => {
    setBlockedProviders(global?.blocked_providers || [])
    setChallengeMode(global?.challenge_mode || false)
    setAllowSearchBots(global?.allow_search_bots || false)
    setDirty(false)
  }

  return (
    <GlobalDefaultLayout
      usage="cloud_providers"
      title={t('navigation:sidebar.items.globalCloud')}
      description={t('globalCloudProviders.subtitle')}
      loading={isLoading}
      loadFailed={isError && !global}
      onRetry={() => refetch()}
      readOnly={readOnly}
      // No on/off switch and no heading: the default is on while a provider is selected.
      card={{}}
      info={{ title: t('globalCloudProviders.infoTitle'), description: t('globalCloudProviders.infoDesc') }}
      save={{
        dirty,
        saving: mutation.isPending,
        onSave: () => mutation.mutate(),
        onDiscard: handleDiscard,
        unsavedText: t('globalCloudProviders.unsavedChanges'),
        feedback,
        onDismissFeedback: clear,
      }}
    >
      <CloudProviderFields
        blockedProviders={blockedProviders}
        setBlockedProviders={wrap(setBlockedProviders)}
        challengeMode={challengeMode}
        setChallengeMode={wrap(setChallengeMode)}
        allowSearchBots={allowSearchBots}
        setAllowSearchBots={wrap(setAllowSearchBots)}
      />
    </GlobalDefaultLayout>
  )
}
