import { useTranslation } from 'react-i18next'
import { Field, Section, Select, Switch } from '../../../ui'
import type { BasicPartProps } from './types'

// DDNS only supports providers whose A record can be updated programmatically.
const DDNS_SUPPORTED_PROVIDER_TYPES = ['cloudflare', 'duckdns', 'dynu', 'infomaniak']

interface DdnsSectionProps extends BasicPartProps {
  dnsProviders: Array<{ id: string; name: string; provider_type: string }>
}

/** DDNS auto-registration: on/off, the provider, and Cloudflare's proxy switch. */
export function DdnsSection({ formData, setFormData, errors, setErrors, dnsProviders }: DdnsSectionProps) {
  const { t } = useTranslation('proxyHost')

  const ddnsProviders = dnsProviders.filter((p) =>
    DDNS_SUPPORTED_PROVIDER_TYPES.includes(p.provider_type)
  )
  const ddnsEnabled = !!formData.ddns_enabled
  const selectedDdnsProvider = ddnsProviders.find((p) => p.id === formData.ddns_provider_id)
  const ddnsIsCloudflare = selectedDdnsProvider?.provider_type === 'cloudflare'
  const ddnsProxied = !!formData.ddns_proxied

  return (
    <Section
      title={t('form.basic.ddnsAutoRegister')}
      description={t('form.basic.ddnsAutoRegisterDescription')}
      action={
        <Switch
          checked={ddnsEnabled}
          aria-label={t('form.basic.ddnsAutoRegister')}
          onChange={(enabled) => {
            setFormData(prev => ({
              ...prev,
              ddns_enabled: enabled,
              // Clear the provider when turning DDNS off.
              ddns_provider_id: enabled ? prev.ddns_provider_id : undefined,
            }))
            setErrors(prev => {
              const { ddns_provider_id: _removed, ...rest } = prev
              return rest
            })
          }}
        />
      }
    >
      {ddnsEnabled && (
        <>
          <Field
            label={t('form.basic.ddnsProvider')}
            error={errors.ddns_provider_id}
            hint={
              <>
                {ddnsProviders.length === 0 ? (
                  <span className="text-warning">{t('form.basic.ddnsNoProviders')}</span>
                ) : (
                  t('form.basic.ddnsProviderHint')
                )}
                <span className="mt-1 block">{t('form.basic.ddnsStatusHint')}</span>
              </>
            }
          >
            <Select
              value={formData.ddns_provider_id || ''}
              onChange={(e) => {
                const value = e.target.value || undefined
                setFormData(prev => ({ ...prev, ddns_provider_id: value }))
                if (value) {
                  setErrors(prev => {
                    const { ddns_provider_id: _removed, ...rest } = prev
                    return rest
                  })
                }
              }}
              disabled={ddnsProviders.length === 0}
            >
              <option value="">{t('form.basic.ddnsSelectProvider')}</option>
              {ddnsProviders.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.provider_type})
                </option>
              ))}
            </Select>
          </Field>
          {ddnsIsCloudflare && (
            <div className="flex items-center justify-between gap-4">
              <div className="min-w-0">
                <h4 className="text-sm font-semibold text-fg">{t('form.basic.ddnsProxied')}</h4>
                <p className="mt-0.5 text-caption text-fg-subtle">{t('form.basic.ddnsProxiedHint')}</p>
              </div>
              <Switch
                checked={ddnsProxied}
                aria-label={t('form.basic.ddnsProxied')}
                onChange={() => setFormData(prev => ({ ...prev, ddns_proxied: !prev.ddns_proxied }))}
              />
            </div>
          )}
        </>
      )}
    </Section>
  )
}
