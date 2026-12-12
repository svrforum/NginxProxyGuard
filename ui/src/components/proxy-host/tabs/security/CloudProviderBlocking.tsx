import { useState, useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { HelpTip } from '../../../common/HelpTip'
import { InheritOverrideControl, type InheritOverrideValue } from '../../../common/InheritOverrideControl'
import { CloudProviderFields } from './CloudProviderFields'
import { InheritedDefaultHint } from './InheritedDefaultHint'
import { Badge } from '../../../ui'

interface CloudProviderBlockingProps {
  blockedProviders: string[]
  setBlockedProviders: (providers: string[]) => void
  challengeMode: boolean
  setChallengeMode: (enabled: boolean) => void
  allowSearchBots: boolean
  setAllowSearchBots: (enabled: boolean) => void
  cloudDisableGlobal: boolean
  setCloudDisableGlobal: (disabled: boolean) => void
}

export function CloudProviderBlocking({
  blockedProviders,
  setBlockedProviders,
  challengeMode,
  setChallengeMode,
  allowSearchBots,
  setAllowSearchBots,
  cloudDisableGlobal,
  setCloudDisableGlobal,
}: CloudProviderBlockingProps) {
  const { t } = useTranslation('proxyHost')

  // Cloud blocking has no explicit enabled flag — it is "active" when the host
  // blocks any provider. The tri-state is therefore derived, with a local mode
  // to preserve an explicit "override" intent even before the user picks any
  // provider (an empty override otherwise reads back as inherit).
  const [mode, setMode] = useState<InheritOverrideValue>(
    blockedProviders.length > 0 ? 'override' : cloudDisableGlobal ? 'disable' : 'inherit',
  )

  useEffect(() => {
    if (blockedProviders.length > 0) setMode('override')
    else if (cloudDisableGlobal) setMode('disable')
    // Empty + not disabled: leave the current mode so an explicit "override"
    // intent survives until the user picks providers or switches away.
  }, [blockedProviders.length, cloudDisableGlobal])

  const handleModeChange = (value: InheritOverrideValue) => {
    setMode(value)
    if (value === 'override') {
      setCloudDisableGlobal(false)
    } else if (value === 'disable') {
      setBlockedProviders([])
      setChallengeMode(false)
      setAllowSearchBots(false)
      setCloudDisableGlobal(true)
    } else {
      setBlockedProviders([])
      setChallengeMode(false)
      setAllowSearchBots(false)
      setCloudDisableGlobal(false)
    }
  }

  return (
    <>
      <p className="inline-flex items-center text-caption text-fg-subtle">
        {t('form.security.cloudProvider.description', 'Block traffic from known cloud service providers')}
        <HelpTip contentKey="help.security.cloudProvider" />
      </p>

      <InheritOverrideControl
        value={mode}
        onChange={handleModeChange}
        label={t('form.security.cloudProvider.title', 'Cloud Provider Blocking')}
      />

      {mode === 'inherit' && (
        <InheritedDefaultHint feature="cloud" hint={t('form.security.cloudProvider.inheritHint')} />
      )}
      {mode === 'disable' && (
        <p className="text-caption text-fg-subtle">{t('form.security.cloudProvider.disableHint')}</p>
      )}

      {mode === 'override' && (
        <>
          {blockedProviders.length > 0 && (
            <p>
              <Badge>{blockedProviders.length} selected</Badge>
            </p>
          )}
          <CloudProviderFields
            blockedProviders={blockedProviders}
            setBlockedProviders={setBlockedProviders}
            challengeMode={challengeMode}
            setChallengeMode={setChallengeMode}
            allowSearchBots={allowSearchBots}
            setAllowSearchBots={setAllowSearchBots}
          />
        </>
      )}
    </>
  )
}
