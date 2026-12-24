import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { usePermissions } from '../../../../hooks/usePermissions'
import type { StreamProtocol } from '../../../../types/proxy-host'
import { formatHostPort } from '../../../common/hostPort'
import { Field, IconChevronRight, Input, Notice, Section, Select } from '../../../ui'
import { OptionCheckbox } from '../../OptionCheckbox'
import type { BasicPartProps } from './types'

interface StreamListenerSectionProps extends BasicPartProps {
  portInput: string
  availableCerts: Array<{ id: string; domain_names: string[]; provider: string; status: string }>
  clearPortError: (field: 'forward_port' | 'stream_listen_port') => void
}

/** A TCP/UDP stream host's listener: protocol, address, TLS mode, PROXY protocol and timeouts. */
export function StreamListenerSection({
  formData,
  setFormData,
  portInput,
  errors,
  setErrors,
  availableCerts,
  clearPortError,
}: StreamListenerSectionProps) {
  const { t } = useTranslation('proxyHost')
  const canReadCerts = usePermissions().can('certificate:read')
  const fid = useId()
  const streamProtocol = formData.stream_protocol || 'tcp'
  const isUdp = streamProtocol === 'udp'

  const updateStreamProtocol = (protocol: StreamProtocol) => {
    setFormData((prev) => ({
      ...prev,
      stream_protocol: protocol,
      forward_scheme: protocol,
      // UDP supports neither passthrough (ssl_preread) nor TLS termination —
      // reset the TLS mode to 'none' (clear preread, ssl_enabled and cert).
      stream_ssl_preread: protocol === 'udp' ? false : prev.stream_ssl_preread,
      ssl_enabled: protocol === 'udp' ? false : prev.ssl_enabled,
      certificate_id: protocol === 'udp' ? undefined : prev.certificate_id,
      stream_accept_proxy_protocol: protocol === 'udp' ? false : prev.stream_accept_proxy_protocol,
      stream_send_proxy_protocol: protocol === 'udp' ? false : prev.stream_send_proxy_protocol,
    }))
  }

  // Stream TLS mode is derived from the existing fields (no new model field):
  // ssl_enabled => 'terminate', stream_ssl_preread => 'passthrough', else 'none'.
  const streamTlsMode: 'none' | 'passthrough' | 'terminate' =
    formData.ssl_enabled ? 'terminate' : (formData.stream_ssl_preread ? 'passthrough' : 'none')
  const setStreamTlsMode = (mode: 'none' | 'passthrough' | 'terminate') => {
    setFormData((prev) => ({
      ...prev,
      stream_ssl_preread: mode === 'passthrough',
      ssl_enabled: mode === 'terminate',
      certificate_id: mode === 'terminate' ? prev.certificate_id : undefined,
    }))
  }

  const updateNumberField = (
    field: 'stream_listen_port' | 'stream_proxy_connect_timeout' | 'stream_proxy_timeout',
    value: string,
  ) => {
    if (value === '' || /^\d+$/.test(value)) {
      setFormData((prev) => ({ ...prev, [field]: value === '' ? 0 : parseInt(value, 10) }))
    }
  }

  const validateListenPort = () => {
    const port = Number(formData.stream_listen_port || 0)
    if (port < 1 || port > 65535) {
      setErrors(prev => ({ ...prev, stream_listen_port: t('validation.portRange') }))
    } else {
      clearPortError('stream_listen_port')
    }
  }

  const listenHostDisplay = formData.stream_listen_host?.trim() || '*'
  const listenPortDisplay = formData.stream_listen_port || '??'

  return (
    <Section title={t('form.basic.streamListener')}>
      <p className="flex flex-wrap items-center gap-2 text-sm">
        <code className="max-w-full truncate rounded-control-sm bg-chip px-2 py-1 font-mono text-[0.8125rem] text-fg">
          {streamProtocol}://{listenHostDisplay}:{listenPortDisplay}
        </code>
        <IconChevronRight size={16} className="text-fg-subtle" />
        <code className="max-w-full truncate rounded-control-sm bg-chip px-2 py-1 font-mono text-[0.8125rem] text-fg">
          {streamProtocol}://{formatHostPort(formData.forward_host || 'host', portInput || '??')}
        </code>
      </p>

      <div className="grid grid-cols-12 gap-3">
        <Field label={t('form.basic.streamProtocol')} className="col-span-12 sm:col-span-3">
          <Select value={streamProtocol} onChange={(e) => updateStreamProtocol(e.target.value as StreamProtocol)}>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </Select>
        </Field>
        <Field label={t('form.basic.streamListenHost')} error={errors.stream_listen_host} className="col-span-12 sm:col-span-6">
          <Input
            type="text"
            value={formData.stream_listen_host || ''}
            onChange={(e) => {
              setFormData((prev) => ({ ...prev, stream_listen_host: e.target.value }))
              // The error (from Next or Save) goes once the address is edited.
              if (errors.stream_listen_host) setErrors(({ stream_listen_host: _removed, ...rest }) => rest)
            }}
            placeholder="0.0.0.0"
          />
        </Field>
        <Field label={t('form.basic.streamListenPort')} error={errors.stream_listen_port} className="col-span-12 sm:col-span-3">
          <Input
            type="text"
            inputMode="numeric"
            value={formData.stream_listen_port || ''}
            onChange={(e) => updateNumberField('stream_listen_port', e.target.value)}
            onBlur={validateListenPort}
            placeholder="5432"
            className="text-center font-mono"
          />
        </Field>
      </div>

      <Field label={t('form.stream.tlsMode.label')} hint={t('form.stream.tlsMode.help')}>
        <Select
          value={streamTlsMode}
          disabled={isUdp}
          onChange={(e) => setStreamTlsMode(e.target.value as 'none' | 'passthrough' | 'terminate')}
        >
          <option value="none">{t('form.stream.tlsMode.none')}</option>
          <option value="passthrough">{t('form.stream.tlsMode.passthrough')}</option>
          <option value="terminate">{t('form.stream.tlsMode.terminate')}</option>
        </Select>
      </Field>

      {/* Without certificate:read there is no list to choose from; the host keeps its certificate. */}
      {streamTlsMode === 'terminate' && !canReadCerts && <Notice>{t('common:noPermission')}</Notice>}
      {streamTlsMode === 'terminate' && canReadCerts && (
        <Field label={t('form.stream.tlsMode.certLabel')} error={errors.certificate_id}>
          <Select
            value={formData.certificate_id || ''}
            onChange={(e) =>
              setFormData((prev) => ({
                ...prev,
                certificate_id: e.target.value || undefined,
              }))
            }
          >
            <option value="">{t('form.ssl.selectCertificate')}</option>
            {availableCerts.map((cert) => (
              <option key={cert.id} value={cert.id}>
                {cert.domain_names.join(', ')} ({cert.provider})
              </option>
            ))}
          </Select>
        </Field>
      )}
      {streamTlsMode === 'terminate' && canReadCerts && availableCerts.length === 0 && (
        <Notice tone="warning">{t('form.ssl.noCertificate')}</Notice>
      )}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <OptionCheckbox
          id={`${fid}-accept-pp`}
          checked={!!formData.stream_accept_proxy_protocol}
          disabled={isUdp}
          onChange={(checked) => setFormData((prev) => ({ ...prev, stream_accept_proxy_protocol: checked }))}
          title={t('form.basic.streamAcceptProxyProtocol')}
          description={t('form.basic.streamAcceptProxyProtocolDescription')}
        />
        <OptionCheckbox
          id={`${fid}-send-pp`}
          checked={!!formData.stream_send_proxy_protocol}
          disabled={isUdp}
          onChange={(checked) => setFormData((prev) => ({ ...prev, stream_send_proxy_protocol: checked }))}
          title={t('form.basic.streamSendProxyProtocol')}
          description={t('form.basic.streamSendProxyProtocolDescription')}
        />
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field label={t('form.basic.streamConnectTimeout')}>
          <Input
            type="text"
            inputMode="numeric"
            value={formData.stream_proxy_connect_timeout || ''}
            onChange={(e) => updateNumberField('stream_proxy_connect_timeout', e.target.value)}
            placeholder={t('form.basic.defaultValue')}
          />
        </Field>
        <Field label={t('form.basic.streamProxyTimeout')}>
          <Input
            type="text"
            inputMode="numeric"
            value={formData.stream_proxy_timeout || ''}
            onChange={(e) => updateNumberField('stream_proxy_timeout', e.target.value)}
            placeholder={t('form.basic.defaultValue')}
          />
        </Field>
      </div>
    </Section>
  )
}
