import { useId } from 'react'
import type { CreateProxyHostRequest } from '../../../types/proxy-host'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { HelpTip } from '../../common/HelpTip'
import { getGlobalSettings } from '../../../api/settings'
import { usePermissions } from '../../../hooks/usePermissions'
import { Field, Input, Notice, Section, Select } from '../../ui'
import { OptionCheckbox } from '../OptionCheckbox'

interface PerformanceTabProps {
  formData: CreateProxyHostRequest
  setFormData: React.Dispatch<React.SetStateAction<CreateProxyHostRequest>>
}

export function PerformanceTabContent({ formData, setFormData }: PerformanceTabProps) {
  const { t } = useTranslation('proxyHost')
  const fid = useId()
  const { can } = usePermissions()
  // nginx stores nothing in the cache while buffering is off. A proxy_buffering
  // line anywhere in the advanced config makes the template leave the host
  // value out; only a line outside every block reaches "location /", and
  // without one the global value applies. nginx reads on/off in any case.
  const advancedConfig = formData.advanced_config ?? ''
  let advancedTopLevel = advancedConfig
  while (/\{[^{}]*\}/.test(advancedTopLevel)) advancedTopLevel = advancedTopLevel.replace(/\{[^{}]*\}/g, '')
  const advancedBuffering = advancedTopLevel.match(/^\s*proxy_buffering\s+(on|off)\s*;/im)?.[1].toLowerCase()
  const hostBuffering = /^\s*proxy_buffering\s/m.test(advancedConfig) ? '' : formData.proxy_buffering
  // Roles that cannot read settings just do not get the warning for the
  // global case.
  const { data: globalSettings } = useQuery({
    queryKey: ['globalSettings'],
    queryFn: getGlobalSettings,
    enabled: !!formData.cache_enabled && !advancedBuffering && !hostBuffering && can('settings:read'),
  })
  const cacheBlockedBy = !formData.cache_enabled
    ? null
    : advancedBuffering
      ? (advancedBuffering === 'off' ? 'advanced' : null)
      : hostBuffering
        ? (hostBuffering === 'off' ? 'host' : null)
        : (globalSettings?.proxy_buffering === 'off' ? 'global' : null)
  const help = (key: string) => <HelpTip contentKey={key} />
  const labelWithHelp = (text: string, key: string) => (
    <span className="inline-flex items-center">
      {text}
      {help(key)}
    </span>
  )
  const example = (values: string) => (
    <span className="whitespace-nowrap">
      {t('form.performance.proxySettings.example')} {values}
    </span>
  )

  return (
    <>
      {/* Caching */}
      <Section>
        <OptionCheckbox
          id={`${fid}-cache`}
          checked={formData.cache_enabled ?? false}
          onChange={(checked) => setFormData((prev) => ({ ...prev, cache_enabled: checked }))}
          title={t('form.performance.cache.enabled')}
          titleExtra={help('help.performance.cache')}
          description={t('form.performance.cache.description')}
        />
        {formData.cache_enabled && (
          <div className="flex flex-col gap-4 border-t border-subtle pt-4 sm:ms-8">
            {/* Static Only Toggle */}
            <OptionCheckbox
              id={`${fid}-static-only`}
              checked={formData.cache_static_only ?? true}
              onChange={(checked) => setFormData((prev) => ({ ...prev, cache_static_only: checked }))}
              title={t('form.performance.cache.staticOnly')}
              titleExtra={help('help.performance.cacheStaticOnly')}
              description={t('form.performance.cache.staticOnlyDesc')}
            />

            {/* Cache TTL */}
            <Field label={labelWithHelp(t('form.performance.cache.ttl'), 'help.performance.cacheTTL')}>
              <Select
                value={formData.cache_ttl || '7d'}
                onChange={(e) => setFormData((prev) => ({ ...prev, cache_ttl: e.target.value }))}
              >
                <option value="30m">{t('form.performance.cache.ttl30m')}</option>
                <option value="1h">{t('form.performance.cache.ttl1h')}</option>
                <option value="6h">{t('form.performance.cache.ttl6h')}</option>
                <option value="1d">{t('form.performance.cache.ttl1d')}</option>
                <option value="7d">{t('form.performance.cache.ttl7d')}</option>
                <option value="30d">{t('form.performance.cache.ttl30d')}</option>
              </Select>
            </Field>

            {cacheBlockedBy && (
              <Notice tone="warning" data-testid="cache-buffering-warning">
                <p className="font-semibold">{t('form.performance.cache.bufferingOffTitle')}</p>
                <p className="mt-0.5 text-caption">{t(`form.performance.cache.bufferingOff_${cacheBlockedBy}`)}</p>
              </Notice>
            )}

            {/* Cache Info */}
            <div className="rounded-control bg-well px-3.5 py-3 text-caption text-fg-muted">
              <p className="mb-1 font-semibold text-fg">{t('form.performance.cache.info')}</p>
              <ul className="list-inside list-disc space-y-0.5">
                <li>{formData.cache_static_only
                  ? t('form.performance.cache.infoStaticOnly')
                  : t('form.performance.cache.infoAll')}</li>
                <li>{t('form.performance.cache.infoTTL')} {t(`form.performance.cache.ttl${formData.cache_ttl || '7d'}`, { defaultValue: formData.cache_ttl })}</li>
                <li>{t('form.performance.cache.infoHeader')}</li>
              </ul>
            </div>
          </div>
        )}
      </Section>

      {/* WebSocket */}
      <Section>
        <OptionCheckbox
          id={`${fid}-websocket`}
          checked={formData.allow_websocket_upgrade ?? false}
          onChange={(checked) => setFormData((prev) => ({ ...prev, allow_websocket_upgrade: checked }))}
          title={t('form.basic.websocket')}
          titleExtra={help('help.performance.websocket')}
          description={t('form.basic.websocketDescription')}
        />
      </Section>

      {/* Proxy Settings Override */}
      <Section
        title={labelWithHelp(t('form.performance.proxySettings.title'), 'help.performance.proxyOverride')}
        description={t('form.performance.proxySettings.description')}
      >
        {/* Client Max Body Size */}
        <Field
          label={labelWithHelp(t('form.performance.proxySettings.clientMaxBodySize'), 'help.performance.clientMaxBodySize')}
          hint={t('form.performance.proxySettings.clientMaxBodySizeDesc')}
        >
          {(control) => (
            <div className="flex items-center gap-3">
              <Input
                {...control}
                type="text"
                value={formData.client_max_body_size || ''}
                onChange={(e) => setFormData((prev) => ({ ...prev, client_max_body_size: e.target.value }))}
                placeholder={t('form.performance.proxySettings.useGlobal')}
                className="flex-1"
              />
              <span className="text-caption text-fg-subtle">{example('100m, 1g, 0')}</span>
            </div>
          )}
        </Field>

        {/* Proxy Max Temp File Size */}
        <Field
          label={labelWithHelp(t('form.performance.proxySettings.proxyMaxTempFileSize'), 'help.performance.proxyMaxTempFileSize')}
          hint={t('form.performance.proxySettings.proxyMaxTempFileSizeDesc')}
        >
          {(control) => (
            <div className="flex items-center gap-3">
              <Input
                {...control}
                type="text"
                value={formData.proxy_max_temp_file_size || ''}
                onChange={(e) => setFormData((prev) => ({ ...prev, proxy_max_temp_file_size: e.target.value }))}
                placeholder={t('form.performance.proxySettings.useGlobal')}
                className="flex-1"
              />
              <span className="text-caption text-fg-subtle">{example('1024m, 0')}</span>
            </div>
          )}
        </Field>

        {/* Proxy Buffering */}
        <Field
          label={labelWithHelp(t('form.performance.proxySettings.proxyBuffering'), 'help.performance.proxyBuffering')}
          hint={t('form.performance.proxySettings.proxyBufferingDesc')}
        >
          <Select
            value={formData.proxy_buffering || ''}
            onChange={(e) => setFormData((prev) => ({ ...prev, proxy_buffering: e.target.value }))}
          >
            <option value="">{t('form.performance.proxySettings.useGlobal')}</option>
            <option value="on">{t('form.performance.proxySettings.bufferingOn')}</option>
            <option value="off">{t('form.performance.proxySettings.bufferingOff')}</option>
          </Select>
        </Field>

        {/* Proxy Request Buffering */}
        <Field
          label={labelWithHelp(t('form.performance.proxySettings.proxyRequestBuffering'), 'help.performance.proxyRequestBuffering')}
          hint={t('form.performance.proxySettings.proxyRequestBufferingDesc')}
        >
          <Select
            value={formData.proxy_request_buffering || ''}
            onChange={(e) => setFormData((prev) => ({ ...prev, proxy_request_buffering: e.target.value }))}
          >
            <option value="">{t('form.performance.proxySettings.useGlobal')}</option>
            <option value="on">{t('form.performance.proxySettings.requestBufferingOn')}</option>
            <option value="off">{t('form.performance.proxySettings.requestBufferingOff')}</option>
          </Select>
        </Field>

        {/* Info box */}
        <div className="rounded-control bg-well px-3.5 py-3 text-caption text-fg-muted">
          <p className="mb-1 font-semibold text-fg">
            {t('form.performance.proxySettings.infoTitle')}
          </p>
          <ul className="list-inside list-disc space-y-0.5">
            <li>{t('form.performance.proxySettings.infoUpload')}</li>
            <li>{t('form.performance.proxySettings.infoDownload')}</li>
            <li>{t('form.performance.proxySettings.infoStreaming')}</li>
            <li>{t('form.performance.proxySettings.infoRequestBuffering')}</li>
          </ul>
        </div>
      </Section>
    </>
  )
}
