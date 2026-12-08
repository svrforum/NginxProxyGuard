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
      {t('form.performance.proxySettings.example', 'e.g.')} {values}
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
              title={t('form.performance.cache.staticOnly', 'Static Assets Only')}
              titleExtra={help('help.performance.cacheStaticOnly')}
              description={t('form.performance.cache.staticOnlyDesc', 'Only cache static files (js, css, images, fonts). API paths are always excluded.')}
            />

            {/* Cache TTL */}
            <Field label={labelWithHelp(t('form.performance.cache.ttl', 'Cache Duration'), 'help.performance.cacheTTL')}>
              <Select
                value={formData.cache_ttl || '7d'}
                onChange={(e) => setFormData((prev) => ({ ...prev, cache_ttl: e.target.value }))}
              >
                <option value="30m">{t('form.performance.cache.ttl30m', '30 minutes')}</option>
                <option value="1h">{t('form.performance.cache.ttl1h', '1 hour')}</option>
                <option value="6h">{t('form.performance.cache.ttl6h', '6 hours')}</option>
                <option value="1d">{t('form.performance.cache.ttl1d', '1 day')}</option>
                <option value="7d">{t('form.performance.cache.ttl7d', '7 days')}</option>
                <option value="30d">{t('form.performance.cache.ttl30d', '30 days')}</option>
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
              <p className="mb-1 font-semibold text-fg">{t('form.performance.cache.info', 'Cache behavior:')}</p>
              <ul className="list-inside list-disc space-y-0.5">
                <li>{formData.cache_static_only
                  ? t('form.performance.cache.infoStaticOnly', 'Only static assets (js, css, images, fonts) will be cached')
                  : t('form.performance.cache.infoAll', 'All responses except /api/* paths will be cached')}</li>
                <li>{t('form.performance.cache.infoTTL', 'Cache duration:')} {formData.cache_ttl || '7d'}</li>
                <li>{t('form.performance.cache.infoHeader', 'X-Cache-Status header shows HIT/MISS')}</li>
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
        title={labelWithHelp(t('form.performance.proxySettings.title', 'Proxy Settings Override'), 'help.performance.proxyOverride')}
        description={t('form.performance.proxySettings.description', 'Override global settings for this host. Leave empty to use global values.')}
      >
        {/* Client Max Body Size */}
        <Field
          label={labelWithHelp(t('form.performance.proxySettings.clientMaxBodySize', 'Client Max Body Size'), 'help.performance.clientMaxBodySize')}
          hint={t('form.performance.proxySettings.clientMaxBodySizeDesc', 'Maximum allowed size of client request body. Use 0 for unlimited.')}
        >
          {(control) => (
            <div className="flex items-center gap-3">
              <Input
                {...control}
                type="text"
                value={formData.client_max_body_size || ''}
                onChange={(e) => setFormData((prev) => ({ ...prev, client_max_body_size: e.target.value }))}
                placeholder={t('form.performance.proxySettings.useGlobal', 'Use global setting')}
                className="flex-1"
              />
              <span className="text-caption text-fg-subtle">{example('100m, 1g, 0')}</span>
            </div>
          )}
        </Field>

        {/* Proxy Max Temp File Size */}
        <Field
          label={labelWithHelp(t('form.performance.proxySettings.proxyMaxTempFileSize', 'Proxy Max Temp File Size'), 'help.performance.proxyMaxTempFileSize')}
          hint={t('form.performance.proxySettings.proxyMaxTempFileSizeDesc', 'Maximum size of temp file for buffering. Set to 0 to disable temp files (responses use memory buffers only).')}
        >
          {(control) => (
            <div className="flex items-center gap-3">
              <Input
                {...control}
                type="text"
                value={formData.proxy_max_temp_file_size || ''}
                onChange={(e) => setFormData((prev) => ({ ...prev, proxy_max_temp_file_size: e.target.value }))}
                placeholder={t('form.performance.proxySettings.useGlobal', 'Use global setting')}
                className="flex-1"
              />
              <span className="text-caption text-fg-subtle">{example('1024m, 0')}</span>
            </div>
          )}
        </Field>

        {/* Proxy Buffering */}
        <Field
          label={labelWithHelp(t('form.performance.proxySettings.proxyBuffering', 'Proxy Buffering'), 'help.performance.proxyBuffering')}
          hint={t('form.performance.proxySettings.proxyBufferingDesc', 'Disable buffering for real-time streaming or very large file transfers.')}
        >
          <Select
            value={formData.proxy_buffering || ''}
            onChange={(e) => setFormData((prev) => ({ ...prev, proxy_buffering: e.target.value }))}
          >
            <option value="">{t('form.performance.proxySettings.useGlobal', 'Use global setting')}</option>
            <option value="on">{t('form.performance.proxySettings.bufferingOn', 'On (buffer responses)')}</option>
            <option value="off">{t('form.performance.proxySettings.bufferingOff', 'Off (stream directly)')}</option>
          </Select>
        </Field>

        {/* Proxy Request Buffering */}
        <Field
          label={labelWithHelp(t('form.performance.proxySettings.proxyRequestBuffering', 'Proxy Request Buffering'), 'help.performance.proxyRequestBuffering')}
          hint={t('form.performance.proxySettings.proxyRequestBufferingDesc', 'Disable request buffering to stream uploads directly without creating temp files. Recommended for large file uploads (10GB+).')}
        >
          <Select
            value={formData.proxy_request_buffering || ''}
            onChange={(e) => setFormData((prev) => ({ ...prev, proxy_request_buffering: e.target.value }))}
          >
            <option value="">{t('form.performance.proxySettings.useGlobal', 'Use global setting')}</option>
            <option value="on">{t('form.performance.proxySettings.requestBufferingOn', 'On (buffer entire request)')}</option>
            <option value="off">{t('form.performance.proxySettings.requestBufferingOff', 'Off (stream to upstream)')}</option>
          </Select>
        </Field>

        {/* Info box */}
        <div className="rounded-control bg-well px-3.5 py-3 text-caption text-fg-muted">
          <p className="mb-1 font-semibold text-fg">
            {t('form.performance.proxySettings.infoTitle', 'Large file transfer tips:')}
          </p>
          <ul className="list-inside list-disc space-y-0.5">
            <li>{t('form.performance.proxySettings.infoUpload', 'For large uploads: increase client_max_body_size (e.g., 10g or 0 for unlimited)')}</li>
            <li>{t('form.performance.proxySettings.infoDownload', 'For large downloads: set proxy_max_temp_file_size to 0')}</li>
            <li>{t('form.performance.proxySettings.infoStreaming', 'For streaming: set proxy_buffering to off')}</li>
            <li>{t('form.performance.proxySettings.infoRequestBuffering', 'For large uploads (10GB+): set proxy_request_buffering to off and client_max_body_size to 0')}</li>
          </ul>
        </div>
      </Section>
    </>
  )
}
