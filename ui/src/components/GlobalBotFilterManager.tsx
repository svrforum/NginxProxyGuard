import { useState, useEffect } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { getGlobalBotFilter, updateGlobalBotFilter, type GlobalBotFilter } from '../api/global-bot-filter'
import { BotFilterFields } from './proxy-host/tabs/security/BotFilterFields'
import { allowedAgentsSaveIssue } from './proxy-host/tabs/security/allowedAgents'
import { usePermissions } from '../hooks/usePermissions'
import { GlobalDefaultLayout } from './global-defaults/GlobalDefaultLayout'
import { useSaveFeedback } from './global-defaults/useSaveFeedback'
import { GLOBAL_DEFAULTS_USAGE_KEY } from '../api/global-defaults-usage'
import { OfferedLink } from './common/OfferedLink'
import { IconInfo } from './ui'

type BotFilterDraft = Omit<GlobalBotFilter, 'id' | 'created_at' | 'updated_at'>

const EMPTY: BotFilterDraft = {
  enabled: false,
  block_bad_bots: true,
  block_ai_bots: false,
  allow_search_engines: true,
  block_suspicious_clients: false,
  custom_blocked_agents: '',
  custom_allowed_agents: '',
  challenge_suspicious: false,
}

function hydrate(g: GlobalBotFilter): BotFilterDraft {
  return {
    enabled: g.enabled,
    block_bad_bots: g.block_bad_bots,
    block_ai_bots: g.block_ai_bots,
    allow_search_engines: g.allow_search_engines,
    block_suspicious_clients: g.block_suspicious_clients,
    custom_blocked_agents: g.custom_blocked_agents || '',
    custom_allowed_agents: g.custom_allowed_agents || '',
    challenge_suspicious: g.challenge_suspicious,
  }
}

export function GlobalBotFilterManager() {
  const { t } = useTranslation('waf')
  const { t: tHost } = useTranslation('proxyHost')
  const queryClient = useQueryClient()
  const { can } = usePermissions()
  const readOnly = !can('waf:write')

  const [data, setData] = useState<BotFilterDraft>(EMPTY)
  const [dirty, setDirty] = useState(false)
  const { feedback, showSuccess, showError, clear } = useSaveFeedback()

  const { data: global, isLoading, isError, refetch } = useQuery({
    queryKey: ['global-bot-filter'],
    queryFn: getGlobalBotFilter,
    refetchInterval: 60000,
  })

  useEffect(() => {
    if (global) {
      setData(hydrate(global))
      setDirty(false)
    }
  }, [global])

  const setDataDirty: React.Dispatch<React.SetStateAction<BotFilterDraft>> = (action) => {
    setData(action)
    setDirty(true)
    clear()
  }

  const mutation = useMutation({
    mutationFn: () => updateGlobalBotFilter(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['global-bot-filter'] })
      queryClient.invalidateQueries({ queryKey: GLOBAL_DEFAULTS_USAGE_KEY })
      setDirty(false)
      showSuccess(t('globalBotFilter.saveSuccess'))
    },
    onError: (err) => {
      // Say why: a 400 names the allowed-agent line the server refused.
      showError(
        err instanceof Error && err.message
          ? t('globalBotFilter.saveFailedWithReason', { reason: err.message })
          : t('globalBotFilter.saveFailed'),
      )
    },
  })

  // The server refuses a changed allowed-agents list with an unusable line
  // (#313), so Save waits until it is fixed.
  const badAllowed = allowedAgentsSaveIssue(data.custom_allowed_agents || '', global?.custom_allowed_agents || '', tHost)
  const badAllowedMessage = badAllowed ? t('globalBotFilter.allowedAgentsInvalid', badAllowed) : null

  const handleDiscard = () => {
    setData(global ? hydrate(global) : EMPTY)
    setDirty(false)
  }

  return (
    <GlobalDefaultLayout
      usage="bot_filter"
      title={t('navigation:sidebar.items.globalBotFilter')}
      description={t('globalBotFilter.subtitle')}
      loading={isLoading}
      loadFailed={isError && !global}
      onRetry={() => refetch()}
      readOnly={readOnly}
      card={{
        title: t('globalBotFilter.enableTitle'),
        description: t('globalBotFilter.enableDescription'),
        enabled: {
          checked: data.enabled,
          onChange: (enabled) => setDataDirty((prev) => ({ ...prev, enabled })),
        },
      }}
      info={{ title: t('globalBotFilter.infoTitle'), description: t('globalBotFilter.infoDesc') }}
      save={{
        dirty,
        saving: mutation.isPending,
        onSave: () => mutation.mutate(),
        onDiscard: handleDiscard,
        unsavedText: t('globalBotFilter.unsavedChanges'),
        blockedReason: badAllowedMessage,
        feedback,
        onDismissFeedback: clear,
      }}
    >
      {/* The bots behind each category are edited elsewhere; say where, on or off. */}
      <p className="flex items-center gap-1.5 text-caption text-fg-subtle">
        <IconInfo size={14} />
        <span>
          <Trans t={t} i18nKey="globalBotFilter.botListsLink" components={{ lists: <OfferedLink to="/settings/botfilter" /> }} />
        </span>
      </p>
      {data.enabled && <BotFilterFields data={data} setData={setDataDirty} />}
    </GlobalDefaultLayout>
  )
}
