import type { BotFilterState } from '../../types'
import { useTranslation, Trans } from 'react-i18next'
import { HelpTip } from '../../../common/HelpTip'
import { InheritOverrideControl, type InheritOverrideValue } from '../../../common/InheritOverrideControl'
import { BotFilterFields } from './BotFilterFields'
import { InheritedDefaultHint } from './InheritedDefaultHint'
import { IconInfo } from '../../../ui'

interface BotFilterSettingsProps {
  botFilterData: BotFilterState
  setBotFilterData: React.Dispatch<React.SetStateAction<BotFilterState>>
}

export function BotFilterSettings({ botFilterData, setBotFilterData }: BotFilterSettingsProps) {
  const { t } = useTranslation('proxyHost')

  // Tri-state derived from bot-filter state (mirrors GeoIPSettings):
  //   enabled=true         → override (host uses its own bot filter)
  //   disableGlobal=true   → disable  (host has no bot filter at all)
  //   otherwise            → inherit  (host uses the global default)
  const mode: InheritOverrideValue = botFilterData.enabled
    ? 'override'
    : botFilterData.disableGlobal
      ? 'disable'
      : 'inherit'

  const handleModeChange = (value: InheritOverrideValue) => {
    if (value === 'override') {
      setBotFilterData((prev) => ({ ...prev, enabled: true, disableGlobal: false }))
    } else if (value === 'disable') {
      setBotFilterData((prev) => ({ ...prev, enabled: false, disableGlobal: true }))
    } else {
      setBotFilterData((prev) => ({ ...prev, enabled: false, disableGlobal: false }))
    }
  }

  return (
    <>
      <div className="flex items-center gap-1">
        <div className="min-w-0 flex-1">
          <InheritOverrideControl value={mode} onChange={handleModeChange} label={t('form.security.botFilter.title')} />
        </div>
        <HelpTip contentKey="help.security.botFilter" />
      </div>

      {mode === 'inherit' && (
        <InheritedDefaultHint feature="botFilter" hint={t('form.security.botFilter.inheritHint')} />
      )}
      {mode === 'disable' && (
        <p className="text-caption text-fg-subtle">{t('form.security.botFilter.disableHint')}</p>
      )}

      {mode === 'override' && (
        <>
          {/* Settings link */}
          <p className="flex items-center gap-1.5 text-caption text-fg-subtle">
            <IconInfo size={14} />
            <span>
              <Trans
                ns="proxyHost"
                i18nKey="form.security.botFilter.settingsLink"
                components={{ 1: <span className="font-semibold text-fg-muted" /> }}
              />
            </span>
          </p>
          <BotFilterFields data={botFilterData} setData={setBotFilterData} />
        </>
      )}
    </>
  )
}
