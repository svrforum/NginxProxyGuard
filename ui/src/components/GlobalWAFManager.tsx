import { useState, useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { getGlobalWAF, updateGlobalWAF, type GlobalWAF } from '../api/global-waf'
import { usePermissions } from '../hooks/usePermissions'
import { WAFFields } from './proxy-host/tabs/security/WAFFields'
import { GlobalDefaultLayout } from './global-defaults/GlobalDefaultLayout'
import { useSaveFeedback } from './global-defaults/useSaveFeedback'
import { GLOBAL_DEFAULTS_USAGE_KEY } from '../api/global-defaults-usage'

type Draft = {
  enabled: boolean
  mode: string
  paranoia_level: number
  anomaly_threshold: number
}

const EMPTY: Draft = { enabled: false, mode: 'detection', paranoia_level: 1, anomaly_threshold: 5 }

function hydrate(g: GlobalWAF): Draft {
  return {
    enabled: g.enabled,
    mode: g.mode || 'detection',
    paranoia_level: g.paranoia_level || 1,
    anomaly_threshold: g.anomaly_threshold || 5,
  }
}

export function GlobalWAFManager() {
  const { t } = useTranslation('waf')
  const queryClient = useQueryClient()
  const { can } = usePermissions()
  const readOnly = !can('waf:write')

  const [data, setData] = useState<Draft>(EMPTY)
  const [dirty, setDirty] = useState(false)
  const { feedback, showSuccess, showError, clear } = useSaveFeedback(6000)

  const { data: global, isLoading, isError, refetch } = useQuery({
    queryKey: ['global-waf'],
    queryFn: getGlobalWAF,
    refetchInterval: 60000,
  })

  useEffect(() => {
    if (global) {
      setData(hydrate(global))
      setDirty(false)
    }
  }, [global])

  const patch = (p: Partial<Draft>) => {
    setData((prev) => ({ ...prev, ...p }))
    setDirty(true)
    clear()
  }

  const mutation = useMutation({
    mutationFn: () => updateGlobalWAF(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['global-waf'] })
      queryClient.invalidateQueries({ queryKey: GLOBAL_DEFAULTS_USAGE_KEY })
      setDirty(false)
      showSuccess(t('globalWAF.saveSuccess'))
    },
    onError: (err) => showError(t('globalWAF.saveFailed'), err),
  })

  const handleDiscard = () => {
    setData(global ? hydrate(global) : EMPTY)
    setDirty(false)
  }

  return (
    <GlobalDefaultLayout
      usage="waf"
      title={t('navigation:sidebar.items.globalWaf')}
      description={t('globalWAF.subtitle')}
      loading={isLoading}
      loadFailed={isError && !global}
      onRetry={() => refetch()}
      readOnly={readOnly}
      card={{
        title: t('globalWAF.enableTitle'),
        description: t('globalWAF.enableDescription'),
        enabled: { checked: data.enabled, onChange: (enabled) => patch({ enabled }) },
      }}
      info={{ title: t('globalWAF.infoTitle'), description: t('globalWAF.infoDesc') }}
      save={{
        dirty,
        saving: mutation.isPending,
        onSave: () => mutation.mutate(),
        onDiscard: handleDiscard,
        unsavedText: t('globalWAF.unsavedChanges'),
        feedback,
        onDismissFeedback: clear,
      }}
    >
      {data.enabled && (
        <WAFFields
          values={{
            waf_mode: data.mode,
            waf_paranoia_level: data.paranoia_level,
            waf_anomaly_threshold: data.anomaly_threshold,
          }}
          onChange={(p) => patch({
            mode: p.waf_mode ?? data.mode,
            paranoia_level: p.waf_paranoia_level ?? data.paranoia_level,
            anomaly_threshold: p.waf_anomaly_threshold ?? data.anomaly_threshold,
          })}
        />
      )}
    </GlobalDefaultLayout>
  )
}
