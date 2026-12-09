import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { HelpTip } from '../../../common/HelpTip'
import { api } from '../../../../api/client'
import { useId } from 'react'
import { Button, Checkbox, Chip, Spinner } from '../../../ui'
import { OptionCheckbox } from '../../OptionCheckbox'

interface CloudProviderSummary {
  slug: string
  name: string
  region: string
  description?: string
  ip_count: number
  enabled: boolean
}

interface CloudProvidersByRegion {
  us: CloudProviderSummary[]
  eu: CloudProviderSummary[]
  cn: CloudProviderSummary[]
  kr: CloudProviderSummary[]
}

interface CloudProviderFieldsProps {
  blockedProviders: string[]
  setBlockedProviders: (providers: string[]) => void
  challengeMode: boolean
  setChallengeMode: (enabled: boolean) => void
  allowSearchBots: boolean
  setAllowSearchBots: (enabled: boolean) => void
}

const QUICK_PRESETS = {
  majorClouds: ['aws', 'gcp', 'azure', 'oracle', 'alibaba'],
  budgetVps: ['digitalocean', 'linode', 'vultr', 'hetzner', 'contabo', 'ovh'],
  asiaProviders: ['alibaba', 'tencent', 'huawei', 'naver', 'kt', 'smileserv'],
}

/**
 * The cloud-provider blocking fields (challenge mode, allow search bots, and the
 * regioned provider selector), shared by the per-host CloudProviderBlocking
 * (override mode) and the GlobalCloudProviderManager. The enable/inherit wrapper
 * is the parent's responsibility.
 */
export function CloudProviderFields({
  blockedProviders,
  setBlockedProviders,
  challengeMode,
  setChallengeMode,
  allowSearchBots,
  setAllowSearchBots,
}: CloudProviderFieldsProps) {
  const { t } = useTranslation('proxyHost')
  const fid = useId()

  const { data: providers, isLoading } = useQuery({
    queryKey: ['cloud-providers-by-region'],
    queryFn: async () => api.get<CloudProvidersByRegion>('/api/v1/cloud-providers/by-region'),
  })

  const toggleProvider = (slug: string) => {
    if (blockedProviders.includes(slug)) {
      setBlockedProviders(blockedProviders.filter((s) => s !== slug))
    } else {
      setBlockedProviders([...blockedProviders, slug])
    }
  }

  const toggleAllInRegion = (region: keyof CloudProvidersByRegion) => {
    if (!providers) return
    const regionSlugs = providers[region].map((p) => p.slug)
    const allSelected = regionSlugs.every((slug) => blockedProviders.includes(slug))
    if (allSelected) {
      setBlockedProviders(blockedProviders.filter((s) => !regionSlugs.includes(s)))
    } else {
      setBlockedProviders([...new Set([...blockedProviders, ...regionSlugs])])
    }
  }

  const clearAll = () => setBlockedProviders([])

  const selectAll = () => {
    if (!providers) return
    setBlockedProviders([
      ...providers.us.map((p) => p.slug),
      ...providers.eu.map((p) => p.slug),
      ...providers.cn.map((p) => p.slug),
      ...providers.kr.map((p) => p.slug),
    ])
  }

  const applyPreset = (slugs: string[]) => setBlockedProviders([...new Set([...blockedProviders, ...slugs])])

  if (isLoading) {
    return (
      <p className="flex items-center gap-2 py-2 text-sm text-fg-subtle">
        <Spinner size={18} />
        {t('common:status.loading')}
      </p>
    )
  }

  if (!providers || (providers.us.length === 0 && providers.eu.length === 0 && providers.cn.length === 0 && providers.kr.length === 0)) {
    return null
  }

  const presets: Array<{ slugs: string[]; label: string }> = [
    { slugs: QUICK_PRESETS.majorClouds, label: t('form.security.cloudProvider.majorClouds', 'Major Clouds') },
    { slugs: QUICK_PRESETS.budgetVps, label: t('form.security.cloudProvider.budgetVps', 'Budget VPS') },
    { slugs: QUICK_PRESETS.asiaProviders, label: t('form.security.cloudProvider.asiaProviders', 'Asian Clouds') },
  ]

  return (
    <div className="flex flex-col gap-4">
      <div className="grid gap-x-7 gap-y-3.5 sm:grid-cols-2">
        {/* Challenge Mode */}
        <OptionCheckbox
          id={`${fid}-challenge`}
          checked={challengeMode}
          onChange={setChallengeMode}
          title={t('form.security.cloudProvider.challengeMode', 'Challenge Mode')}
          titleExtra={<HelpTip contentKey="help.security.cloudProviderChallenge" />}
          description={t('form.security.cloudProvider.challengeModeDescription', 'Show CAPTCHA verification instead of blocking')}
        />

        {/* Allow Search Bots */}
        <OptionCheckbox
          id={`${fid}-search-bots`}
          checked={allowSearchBots}
          onChange={setAllowSearchBots}
          title={t('form.security.cloudProvider.allowSearchBots', 'Allow Search Bots')}
          titleExtra={<HelpTip contentKey="help.security.cloudProviderAllowSearchBots" />}
          description={t('form.security.cloudProvider.allowSearchBotsDescription', 'Allow search engine bots (Google, Bing, etc.) to bypass cloud blocking')}
        />
      </div>

      {/* Quick Actions */}
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-label text-fg-muted">
            {t('form.security.cloudProvider.selectProviders', 'Select Providers')}
          </span>
          <div className="flex gap-1">
            <Button size="sm" variant="ghost" onClick={selectAll}>
              {t('common:buttons.selectAll', 'Select All')}
            </Button>
            <Button size="sm" variant="ghost" onClick={clearAll}>
              {t('common:buttons.clearAll', 'Clear All')}
            </Button>
          </div>
        </div>

        {/* Quick Add Presets */}
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="me-1 text-caption text-fg-subtle">{t('form.security.cloudProvider.quickAdd', 'Quick Add')}:</span>
          {presets.map((preset) => (
            <Chip key={preset.label} onClick={() => applyPreset(preset.slugs)}>
              + {preset.label}
            </Chip>
          ))}
        </div>
      </div>

      {/* Provider List */}
      <div className="max-h-64 overflow-y-auto rounded-control border border-subtle p-2">
        {(['us', 'eu', 'cn', 'kr'] as const).map((region) => {
          const regionProviders = providers[region]
          if (regionProviders.length === 0) return null
          const regionSlugs = regionProviders.map((p) => p.slug)
          const allSelected = regionSlugs.every((slug) => blockedProviders.includes(slug)) && regionSlugs.length > 0
          return (
            <div key={region} className="mb-2 last:mb-0">
              <div className="mb-1 flex items-center justify-between rounded-control-sm bg-well px-2.5 py-1">
                <span className="text-micro text-fg-muted">{t(`form.security.cloudProvider.regions.${region}`)}</span>
                <button
                  type="button"
                  onClick={() => toggleAllInRegion(region)}
                  className="rounded-badge px-1 text-micro text-accent hover:underline"
                >
                  {allSelected ? t('common:buttons.deselectAll') : t('common:buttons.selectAll')}
                </button>
              </div>
              <div className="grid grid-cols-1 gap-0.5 sm:grid-cols-2">
                {regionProviders.map((provider) => {
                  const isSelected = blockedProviders.includes(provider.slug)
                  return (
                    <Checkbox
                      key={provider.slug}
                      checked={isSelected}
                      onChange={() => toggleProvider(provider.slug)}
                      className="rounded-control-sm px-1.5 py-1 hover:bg-hover"
                      label={
                        <span className="block min-w-0">
                          <span className={`block text-caption ${isSelected ? 'font-semibold text-fg' : 'text-fg-muted'}`}>
                            {provider.name}
                          </span>
                          <span className="block text-micro font-normal text-fg-subtle tabular-nums">
                            {provider.ip_count.toLocaleString()} IPs
                          </span>
                        </span>
                      }
                    />
                  )
                })}
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
