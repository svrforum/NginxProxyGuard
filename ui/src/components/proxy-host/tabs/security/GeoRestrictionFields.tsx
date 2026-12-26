import { useId } from 'react'
import type { GeoDataState } from '../../types'
import { useTranslation } from 'react-i18next'
import { useCountryName } from '../../../../utils/countryName'
import { Button, Checkbox, Chip, IconX, RadioCard, SearchInput } from '../../../ui'
import { OptionCheckbox } from '../../OptionCheckbox'

interface GeoRestrictionFieldsProps {
  geoData: GeoDataState
  setGeoData: React.Dispatch<React.SetStateAction<GeoDataState>>
  geoSearchTerm: string
  setGeoSearchTerm: (value: string) => void
  countryCodes: Record<string, string> | undefined
}

/**
 * The shared GeoIP restriction editor body: mode selection, challenge mode,
 * private-IP/search-bot bypass toggles, and the country search + picker.
 * Extracted from the per-host GeoIPSettings so the same UI can be reused by
 * the global GeoIP default manager without duplication.
 */
export function GeoRestrictionFields({
  geoData,
  setGeoData,
  geoSearchTerm,
  setGeoSearchTerm,
  countryCodes,
}: GeoRestrictionFieldsProps) {
  const { t } = useTranslation('proxyHost')
  const countryName = useCountryName()
  const fid = useId()

  // The API names countries in English; both names find a country.
  const search = geoSearchTerm.trim().toLowerCase()
  const matches = countryCodes
    ? Object.entries(countryCodes).filter(
        ([code, name]) =>
          [code, name, countryName(code, name)].some((text) => text.toLowerCase().includes(search)),
      )
    : []
  const addCountries = (codes: string[]) =>
    setGeoData((prev) => ({ ...prev, countries: [...new Set([...prev.countries, ...codes])] }))

  const presets: Array<{ label: string; codes: string[] }> = [
    { label: t('form.security.geoip.korea'), codes: ['KR'] },
    { label: t('form.security.geoip.highRisk'), codes: ['CN', 'RU', 'KP', 'IR'] },
    { label: t('form.security.geoip.majorMarkets'), codes: ['US', 'CA', 'GB', 'DE', 'FR', 'JP', 'AU', 'KR'] },
    {
      label: t('form.security.geoip.euCountries'),
      codes: ['AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE'],
    },
    { label: t('form.security.geoip.asiaPacific'), codes: ['CN', 'JP', 'KR', 'TW', 'HK', 'SG', 'TH', 'VN', 'MY', 'ID', 'PH', 'IN'] },
  ]

  return (
    <div className="flex flex-col gap-4">
      {/* Mode Selection */}
      <div className="flex min-w-0 flex-col gap-1.5">
        <span id={`${fid}-mode`} className="text-label text-fg-muted">{t('form.security.geoip.mode')}</span>
        {/* RadioCard keeps `relative` on its label: the sr-only radio sat far
            off, and clicking a choice scrolled the dialog out of view (#410). */}
        <div role="radiogroup" aria-labelledby={`${fid}-mode`} className="grid grid-cols-2 gap-2.5">
          <RadioCard
            name="geo_mode"
            value="blacklist"
            checked={geoData.mode === 'blacklist'}
            onChange={() => setGeoData((prev) => ({ ...prev, mode: 'blacklist' }))}
            title={t('form.security.geoip.modeBlock')}
            description={t('form.security.geoip.modeBlockDescription')}
          />
          <RadioCard
            name="geo_mode"
            value="whitelist"
            checked={geoData.mode === 'whitelist'}
            onChange={() => setGeoData((prev) => ({ ...prev, mode: 'whitelist' }))}
            title={t('form.security.geoip.modeAllow')}
            description={t('form.security.geoip.modeAllowDescription')}
          />
        </div>
      </div>

      <div className="grid gap-x-7 gap-y-3.5 sm:grid-cols-2">
        {/* Challenge Mode */}
        <OptionCheckbox
          id={`${fid}-challenge`}
          checked={geoData.challenge_mode ?? false}
          onChange={(checked) => setGeoData((prev) => ({ ...prev, challenge_mode: checked }))}
          title={t('form.security.geoip.challengeMode')}
          description={t('form.security.geoip.challengeModeDescription')}
        />

        {/* Allow Private IPs */}
        <OptionCheckbox
          id={`${fid}-private`}
          checked={geoData.allow_private_ips ?? true}
          onChange={(checked) => setGeoData((prev) => ({ ...prev, allow_private_ips: checked }))}
          title={t('form.security.geoip.allowPrivateIPs')}
          description={t('form.security.geoip.allowPrivateIPsDescription')}
        />

        {/* Allow Search Bots */}
        <OptionCheckbox
          id={`${fid}-search-bots`}
          checked={geoData.allow_search_bots ?? false}
          onChange={(checked) => setGeoData((prev) => ({ ...prev, allow_search_bots: checked }))}
          title={t('form.security.geoip.allowSearchBots')}
          description={t('form.security.geoip.allowSearchBotsDescription')}
        />
      </div>

      {/* Country Search & Quick Actions */}
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label htmlFor={`${fid}-country-search`} className="text-label text-fg-muted">
            {t('form.security.geoip.searchCountries')}
          </label>
          <div className="flex gap-1">
            <Button size="sm" variant="ghost" onClick={() => addCountries(matches.map(([code]) => code))}>
              {geoSearchTerm ? t('form.security.geoip.selectFiltered') : t('common:buttons.selectAll')}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setGeoData((prev) => ({ ...prev, countries: [] }))}>
              {t('form.security.geoip.clearAll')}
            </Button>
          </div>
        </div>
        <SearchInput
          id={`${fid}-country-search`}
          value={geoSearchTerm}
          onChange={(e) => setGeoSearchTerm(e.target.value)}
          placeholder={t('form.security.geoip.searchPlaceholder')}
        />

        {/* Quick Presets */}
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="me-1 text-caption text-fg-subtle">{t('form.security.geoip.quickAdd')}:</span>
          {presets.map((preset) => (
            <Chip key={preset.codes.join()} onClick={() => addCountries(preset.codes)}>
              + {preset.label}
            </Chip>
          ))}
        </div>
      </div>

      {/* Selected Countries */}
      {geoData.countries.length > 0 && (
        <div className="flex min-w-0 flex-col gap-1.5">
          <span className="text-label text-fg-muted">
            {t('form.security.geoip.selectedCountries')} ({geoData.countries.length})
          </span>
          <div className="flex flex-wrap gap-1.5">
            {geoData.countries.map((code) => (
              <Chip
                key={code}
                trailingIcon={<IconX />}
                onClick={() =>
                  setGeoData((prev) => ({
                    ...prev,
                    countries: prev.countries.filter((c) => c !== code),
                  }))
                }
              >
                {code} {countryCodes?.[code] ? `- ${countryName(code, countryCodes[code])}` : ''}
              </Chip>
            ))}
          </div>
        </div>
      )}

      {/* Country List */}
      <div className="max-h-48 overflow-y-auto rounded-control border border-subtle p-2">
        <div className="grid grid-cols-2 gap-0.5">
          {matches.slice(0, 50).map(([code, name]) => (
            <Checkbox
              key={code}
              checked={geoData.countries.includes(code)}
              onChange={(e) => {
                const checked = e.target.checked
                setGeoData((prev) => ({
                  ...prev,
                  countries: checked ? [...prev.countries, code] : prev.countries.filter((c) => c !== code),
                }))
              }}
              className="min-w-0 rounded-control-sm px-1.5 py-1 hover:bg-hover"
              label={<span className="block truncate text-caption text-fg-muted">{code} - {countryName(code, name)}</span>}
            />
          ))}
        </div>
        {geoSearchTerm && countryCodes && matches.length === 0 && (
          <p className="py-4 text-center text-sm text-fg-subtle">{t('form.security.geoip.noCountries')}</p>
        )}
      </div>
    </div>
  )
}
