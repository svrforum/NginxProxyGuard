import { useId } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { CreateProxyHostRequest } from '../../../types/proxy-host'
import type { FormErrors } from '../types'
import { useTranslation } from 'react-i18next'
import { fetchProxyHostGroups } from '../../../api/proxy-hosts'
import { HelpTip } from '../../common/HelpTip'
import { TagInput } from '../TagInput'
import { Button, IconButton, IconPlus, IconTrash, Input, Notice, RadioCard, Section } from '../../ui'
import { StreamListenerSection } from './basic/StreamListenerSection'
import { ForwardSection } from './basic/ForwardSection'
import { DdnsSection } from './basic/DdnsSection'

interface BasicTabFullProps {
  formData: CreateProxyHostRequest
  setFormData: React.Dispatch<React.SetStateAction<CreateProxyHostRequest>>
  portInput: string
  setPortInput: (value: string) => void
  errors: FormErrors
  setErrors: React.Dispatch<React.SetStateAction<FormErrors>>
  addDomain: () => void
  removeDomain: (index: number) => void
  updateDomain: (index: number, value: string) => void
  availableCerts: Array<{
    id: string
    domain_names: string[]
    provider: string
    status: string
  }>
  dnsProviders: Array<{
    id: string
    name: string
    provider_type: string
  }>
}

export function BasicTabContent({
  formData,
  setFormData,
  portInput,
  setPortInput,
  errors,
  setErrors,
  addDomain,
  removeDomain,
  updateDomain,
  availableCerts,
  dnsProviders,
}: BasicTabFullProps) {
  const { t } = useTranslation('proxyHost')
  // Ids that tie each label to its field and each error to the field it is about.
  const fid = useId()
  // Tags already in use elsewhere, offered as datalist suggestions so the same
  // label is reused rather than re-spelled.
  const { data: groups } = useQuery({
    queryKey: ['proxy-host-groups'],
    queryFn: fetchProxyHostGroups,
    staleTime: 30_000,
  })
  const tagSuggestions = groups?.tags.map((g) => g.name) ?? []
  const isStream = formData.proxy_type === 'stream'

  const switchProxyType = (proxyType: 'http' | 'stream') => {
    setFormData((prev) => {
      if (proxyType === 'stream') {
        const protocol = prev.stream_protocol || 'tcp'
        return {
          ...prev,
          proxy_type: 'stream',
          forward_scheme: protocol,
          ssl_enabled: false,
          ssl_force_https: false,
          ssl_http2: false,
          ssl_http3: false,
          certificate_id: undefined,
          allow_websocket_upgrade: false,
          cache_enabled: false,
          block_exploits: false,
          waf_enabled: false,
          access_list_id: undefined,
          auth_provider_id: undefined,
          auth_bypass_paths: [],
        }
      }
      return {
        ...prev,
        proxy_type: 'http',
        forward_scheme: prev.forward_scheme === 'https' ? 'https' : 'http',
      }
    })
  }

  const clearPortError = (field: 'forward_port' | 'stream_listen_port') => {
    setErrors(prev => {
      const { [field]: _removed, ...rest } = prev
      return rest
    })
  }

  const sourceLabel = isStream ? t('form.basic.streamNames') : t('form.basic.domainNames')
  const sourcePlaceholder = isStream ? t('form.basic.streamNamePlaceholder') : t('form.basic.domainPlaceholder')

  return (
    <>
      <Section>
        <div role="radiogroup" aria-labelledby={`${fid}-mode`} className="flex min-w-0 flex-col gap-1.5">
          <span id={`${fid}-mode`} className="text-label text-fg-muted">
            {t('form.basic.proxyMode')}
          </span>
          <div className="grid grid-cols-2 gap-2.5">
            {[
              { id: 'http' as const, label: t('form.basic.httpMode'), desc: t('form.basic.httpModeDescription') },
              { id: 'stream' as const, label: t('form.basic.streamMode'), desc: t('form.basic.streamModeDescription') },
            ].map((mode) => (
              <RadioCard
                key={mode.id}
                name={`${fid}-proxy-type`}
                value={mode.id}
                checked={formData.proxy_type === mode.id}
                onChange={() => switchProxyType(mode.id)}
                title={mode.label}
                description={mode.desc}
              />
            ))}
          </div>
        </div>

        {isStream && (
          <Notice tone="warning">
            <p className="font-semibold">{t('form.basic.streamSecurityNoticeTitle', { defaultValue: 'Stream 모드 보안 안내' })}</p>
            <p className="mt-0.5 text-caption">{t('form.basic.streamSecurityNoticeBody', { defaultValue: 'TCP/UDP stream 호스트는 HTTP 프로토콜이 없어 ModSecurity(WAF), exploit 차단, bot filter, URI 차단, rate limit, access list는 적용되지 않습니다. IP 기반 보안(banned IPs, fail2ban, GeoIP)만 stream에 효과가 있습니다.' })}</p>
          </Notice>
        )}

        <div className="flex min-w-0 flex-col gap-1.5">
          <label htmlFor={`${fid}-domain-0`} className="inline-flex items-center text-label text-fg-muted">
            {sourceLabel}
            <HelpTip contentKey="help.domainNames" />
          </label>
          {formData.domain_names.map((domain, index) => (
            <div key={index} className="flex gap-2">
              <Input
                id={`${fid}-domain-${index}`}
                type="text"
                value={domain}
                aria-label={index > 0 ? sourceLabel : undefined}
                aria-invalid={index === 0 && !!errors.domain_names}
                aria-describedby={index === 0 && errors.domain_names ? `${fid}-domain-err` : undefined}
                onChange={(e) => updateDomain(index, e.target.value)}
                placeholder={sourcePlaceholder}
                className="flex-1"
              />
              {formData.domain_names.length > 1 && (
                <IconButton
                  variant="ghost"
                  icon={<IconTrash />}
                  onClick={() => removeDomain(index)}
                  aria-label={t('common:buttons.remove')}
                  title={t('common:buttons.remove')}
                />
              )}
            </div>
          ))}
          {errors.domain_names && (
            <p id={`${fid}-domain-err`} className="text-caption text-danger">{errors.domain_names}</p>
          )}
          <div>
            <Button variant="ghost" size="sm" leadingIcon={<IconPlus />} onClick={addDomain} className="-ms-2.5">
              {isStream ? t('form.basic.addStreamName') : t('form.basic.addDomain')}
            </Button>
          </div>
        </div>

        <div className="flex min-w-0 flex-col gap-1.5">
          <label htmlFor={`${fid}-tags`} className="text-label text-fg-muted">
            {t('form.basic.tags')}
          </label>
          <TagInput
            id={`${fid}-tags`}
            value={formData.tags ?? []}
            onChange={(tags) => setFormData((prev) => ({ ...prev, tags }))}
            suggestions={tagSuggestions}
          />
        </div>
      </Section>

      {isStream && (
        <StreamListenerSection
          formData={formData}
          setFormData={setFormData}
          portInput={portInput}
          errors={errors}
          setErrors={setErrors}
          availableCerts={availableCerts}
          clearPortError={clearPortError}
        />
      )}

      <ForwardSection
        formData={formData}
        setFormData={setFormData}
        portInput={portInput}
        setPortInput={setPortInput}
        errors={errors}
        setErrors={setErrors}
        clearPortError={clearPortError}
      />

      <DdnsSection formData={formData} setFormData={setFormData} errors={errors} setErrors={setErrors} dnsProviders={dnsProviders} />
    </>
  )
}
