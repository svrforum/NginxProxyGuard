import type { CreateProxyHostRequest } from '../../../../types/proxy-host'
import { useTranslation } from 'react-i18next'
import { HelpTip } from '../../../common/HelpTip'
import { InheritOverrideControl, type InheritOverrideValue } from '../../../common/InheritOverrideControl'
import { WAFFields } from './WAFFields'
import { InheritedDefaultHint } from './InheritedDefaultHint'

interface WAFSettingsProps {
  formData: CreateProxyHostRequest
  setFormData: React.Dispatch<React.SetStateAction<CreateProxyHostRequest>>
}

export function WAFSettings({ formData, setFormData }: WAFSettingsProps) {
  const { t } = useTranslation('proxyHost')

  // Tri-state (#198 slice 6):
  //   waf_use_global=true          → inherit  (host follows the global WAF default)
  //   waf_use_global=false + on    → override (host uses its own mode/paranoia)
  //   waf_use_global=false + off   → disable  (WAF off regardless of the global default)
  const mode: InheritOverrideValue = formData.waf_use_global
    ? 'inherit'
    : formData.waf_enabled
      ? 'override'
      : 'disable'

  const handleModeChange = (value: InheritOverrideValue) => {
    if (value === 'override') {
      setFormData((prev) => ({ ...prev, waf_use_global: false, waf_enabled: true }))
    } else if (value === 'disable') {
      setFormData((prev) => ({ ...prev, waf_use_global: false, waf_enabled: false }))
    } else {
      setFormData((prev) => ({ ...prev, waf_use_global: true }))
    }
  }

  return (
    <>
      <p className="inline-flex items-center text-caption text-fg-subtle">
        {t('form.waf.description')}
        <HelpTip contentKey="help.security.waf" />
      </p>

      <InheritOverrideControl value={mode} onChange={handleModeChange} label={t('form.waf.title')} />

      {mode === 'inherit' && <InheritedDefaultHint feature="waf" hint={t('form.waf.inheritHint')} />}
      {mode === 'disable' && (
        <p className="text-caption text-fg-subtle">{t('form.waf.disableHint')}</p>
      )}

      {mode === 'override' && (
        <WAFFields
          values={{
            waf_mode: formData.waf_mode ?? 'blocking',
            waf_paranoia_level: formData.waf_paranoia_level ?? 1,
            waf_anomaly_threshold: formData.waf_anomaly_threshold ?? 5,
          }}
          onChange={(patch) => setFormData((prev) => ({ ...prev, ...patch } as CreateProxyHostRequest))}
        />
      )}
    </>
  )
}
