import type { GeoDataState } from '../../types'
import { useTranslation } from 'react-i18next'
import { HelpTip } from '../../../common/HelpTip'
import { InheritOverrideControl, type InheritOverrideValue } from '../../../common/InheritOverrideControl'
import { GeoRestrictionFields } from './GeoRestrictionFields'
import { InheritedDefaultHint } from './InheritedDefaultHint'
import { Badge, IconGlobe } from '../../../ui'

interface GeoIPSettingsProps {
  geoData: GeoDataState
  setGeoData: React.Dispatch<React.SetStateAction<GeoDataState>>
  geoSearchTerm: string
  setGeoSearchTerm: (value: string) => void
  geoipStatus: { status: string; enabled?: boolean; country_db?: boolean } | undefined
  countryCodes: Record<string, string> | undefined
}

export function GeoIPSettings({
  geoData,
  setGeoData,
  geoSearchTerm,
  setGeoSearchTerm,
  geoipStatus,
  countryCodes,
}: GeoIPSettingsProps) {
  const { t } = useTranslation('proxyHost')
  // GeoIP is available if enabled=true and country_db exists, or if status is 'active'
  const isGeoIPAvailable = geoipStatus?.status === 'active' || (geoipStatus?.enabled && geoipStatus?.country_db)

  if (!isGeoIPAvailable) {
    return (
      <div className="flex items-center gap-3 rounded-control bg-well px-4 py-3.5">
        <IconGlobe size={24} className="text-fg-subtle" />
        <div className="min-w-0">
          <span className="block text-sm font-semibold text-fg">{t('form.security.geoip.notAvailable')}</span>
          <p className="text-caption text-fg-subtle">{t('form.security.geoip.notAvailableDescription')}</p>
        </div>
      </div>
    )
  }

  // Tri-state derived from geo state:
  //   enabled=true         → override (host uses its own geo config)
  //   disableGlobal=true   → disable  (host has no geo at all)
  //   otherwise            → inherit  (host uses the global default)
  const mode: InheritOverrideValue = geoData.enabled
    ? 'override'
    : geoData.disableGlobal
      ? 'disable'
      : 'inherit'

  const handleModeChange = (value: InheritOverrideValue) => {
    if (value === 'override') {
      setGeoData((prev) => ({ ...prev, enabled: true, disableGlobal: false }))
    } else if (value === 'disable') {
      setGeoData((prev) => ({ ...prev, enabled: false, disableGlobal: true }))
    } else {
      setGeoData((prev) => ({ ...prev, enabled: false, disableGlobal: false }))
    }
  }

  return (
    <>
      <div className="flex items-center gap-1">
        <div className="min-w-0 flex-1">
          <InheritOverrideControl value={mode} onChange={handleModeChange} label={t('form.security.geoip.title')} />
        </div>
        <HelpTip contentKey="help.security.geoip" />
      </div>

      {mode === 'inherit' && <InheritedDefaultHint feature="geo" hint={t('form.security.geoip.inheritHint')} />}
      {mode === 'disable' && (
        <p className="text-caption text-fg-subtle">{t('form.security.geoip.disableHint')}</p>
      )}

      {mode === 'override' && (
        <>
          {geoData.countries.length > 0 && (
            <p>
              <Badge>
                {t(geoData.mode === 'whitelist' ? 'form.globalDefault.geoAllow' : 'form.globalDefault.geoBlock', { count: geoData.countries.length })}
              </Badge>
            </p>
          )}
          <GeoRestrictionFields
            geoData={geoData}
            setGeoData={setGeoData}
            geoSearchTerm={geoSearchTerm}
            setGeoSearchTerm={setGeoSearchTerm}
            countryCodes={countryCodes}
          />
        </>
      )}
    </>
  )
}
