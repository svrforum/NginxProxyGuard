import { useState, useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { getGlobalWAF, updateGlobalWAF, type GlobalWAF } from '../api/global-waf'
import { usePermissions } from '../hooks/usePermissions'
import { LevelPicker } from './protection/LevelPicker'
import { levelOf, type LevelValues } from './protection/levels'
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
  const { t } = useTranslation(['waf', 'protection'])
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

  // Exploit blocking has no default for all hosts: a level here is about the WAF.
  const values = (d: Draft): LevelValues => ({
    exploits: true,
    waf: !d.enabled ? 'off' : d.mode === 'detection' ? 'log_only' : 'blocking',
    sensitivity: d.paranoia_level,
    score: d.anomaly_threshold,
  })
  const stored = global && values(hydrate(global))

  return (
    <GlobalDefaultLayout
      usage="waf"
      title={t('navigation:sidebar.items.globalWaf')}
      description={t('globalWAF.subtitle')}
      loading={isLoading}
      loadFailed={isError && !global}
      onRetry={() => refetch()}
      readOnly={readOnly}
      card={{ title: t('protection:kind.attacks'), description: t('protection:page.defaultsHint') }}
      info={t('globalWAF.infoDesc')}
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
      <LevelPicker
        values={values(data)}
        now={stored && { level: levelOf(stored), waf: stored.waf, sensitivity: stored.sensitivity, score: stored.score, block_exploits: true, source: 'default' }}
        onChange={(p) => patch({
          ...(p.waf !== undefined && { enabled: p.waf !== 'off' }),
          ...(p.waf !== undefined && p.waf !== 'off' && { mode: p.waf === 'blocking' ? 'blocking' : 'detection' }),
          ...(p.sensitivity !== undefined && { paranoia_level: p.sensitivity }),
          ...(p.score !== undefined && { anomaly_threshold: p.score }),
        })}
      />
    </GlobalDefaultLayout>
  )
}
