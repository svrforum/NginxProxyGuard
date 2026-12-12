import { useId } from 'react'
import type { CreateProxyHostRequest } from '../../../types/proxy-host'
import type { CreateCertificateRequest } from '../../../types/certificate'
import type { CertificateState } from '../types'
import { useTranslation } from 'react-i18next'
import { usePermissions } from '../../../hooks/usePermissions'
import { HelpTip } from '../../common/HelpTip'
import { KeyTypeSelect } from '../../certificate/KeyTypeSelect'
import {
  Badge,
  Checkbox,
  EmptyState,
  Field,
  IconLock,
  Input,
  Notice,
  RadioCard,
  Section,
  SegmentedControl,
  Select,
  Spinner,
  Switch,
} from '../../ui'
import { OptionCheckbox } from '../OptionCheckbox'

interface DNSProvider {
  id: string
  name: string
  provider_type: string
}

interface SSLTabProps {
  formData: CreateProxyHostRequest
  setFormData: React.Dispatch<React.SetStateAction<CreateProxyHostRequest>>
  certState: CertificateState
  setCertMode: (mode: 'select' | 'create') => void
  setNewCertData: React.Dispatch<React.SetStateAction<CreateCertificateRequest>>
  errors: Record<string, string | undefined>
  availableCerts: Array<{
    id: string
    domain_names: string[]
    provider: string
    status: string
  }>
  pendingCerts: Array<{
    id: string
    domain_names: string[]
    provider: string
    status: string
  }>
  dnsProviders: DNSProvider[]
}

export function SSLTabContent({
  formData,
  setFormData,
  certState,
  setCertMode,
  setNewCertData,
  errors,
  availableCerts,
  pendingCerts,
  dnsProviders,
}: SSLTabProps) {
  const { t } = useTranslation('proxyHost')
  const fid = useId()
  // Without certificate:read the list is not fetched: say so where the choice
  // would be. The host's certificate stays as it is on save.
  const canReadCerts = usePermissions().can('certificate:read')
  const { mode: certMode, data: newCertData, creating: certCreating, error: certError, success: certSuccess, progress: certProgress, elapsedTime: certElapsedTime } = certState

  return (
    <>
      {/* SSL Enable Toggle */}
      <Section
        title={
          <span className="inline-flex items-center">
            {t('form.ssl.enabled')}
            <HelpTip contentKey="help.ssl.enabled" />
          </span>
        }
        description={t('form.ssl.enabledDescription')}
        action={
          <Switch
            checked={formData.ssl_enabled ?? false}
            aria-label={t('form.ssl.enabled')}
            onChange={(enabled) => {
              setFormData(prev => ({
                ...prev,
                ssl_enabled: enabled,
                ssl_http2: enabled ? true : prev.ssl_http2,
              }))
            }}
          />
        }
      />

      {formData.ssl_enabled && (
        <>
          {/* Certificate Selection/Creation */}
          <Section
            title={
              <span className="inline-flex items-center">
                {t('form.ssl.certificate')}
                <HelpTip contentKey="help.ssl.certificate" />
              </span>
            }
            action={canReadCerts && (
              <SegmentedControl
                size="sm"
                aria-label={t('form.ssl.certificate')}
                value={certMode}
                options={[
                  { value: 'select', label: t('form.ssl.existingCertificate') },
                  { value: 'create', label: `+ ${t('form.ssl.createCertificate')}` },
                ]}
                onChange={(mode) => {
                  setCertMode(mode)
                  if (mode === 'create') {
                    setNewCertData(prev => ({
                      ...prev,
                      domain_names: formData.domain_names.filter(d => d.trim())
                    }))
                  }
                }}
              />
            )}
          >
            {!canReadCerts ? (
              <>
                <Notice>{t('common:noPermission')}</Notice>
                {errors.certificate_id && <p className="text-caption text-danger">{errors.certificate_id}</p>}
              </>
            ) : certMode === 'select' ? (
              <>
                <Field error={errors.certificate_id}>
                  <Select
                    id={`${fid}-certificate`}
                    aria-label={t('form.ssl.certificate')}
                    value={formData.certificate_id || ''}
                    onChange={(e) =>
                      setFormData((prev) => ({
                        ...prev,
                        certificate_id: e.target.value || undefined,
                      }))
                    }
                  >
                    <option value="">{t('form.ssl.selectCertificate')}...</option>
                    {availableCerts.map((cert) => (
                      <option key={cert.id} value={cert.id}>
                        {cert.domain_names.join(', ')} ({cert.provider})
                      </option>
                    ))}
                  </Select>
                </Field>
                {availableCerts.length === 0 && !pendingCerts.length && (
                  <Notice tone="warning">{t('form.ssl.noCertificate')}</Notice>
                )}
                {pendingCerts.length > 0 && (
                  <Notice tone="info" icon={<Spinner size={18} />}>
                    {t('form.ssl.pendingCertificates')} ({pendingCerts.length})
                  </Notice>
                )}
              </>
            ) : (
              <>
                {/* Certificate Type Selection */}
                <div role="radiogroup" aria-labelledby={`${fid}-provider`} className="flex min-w-0 flex-col gap-1.5">
                  <span id={`${fid}-provider`} className="text-label text-fg-muted">{t('form.ssl.certificateProvider')}</span>
                  <div className="grid grid-cols-2 gap-2.5">
                    <RadioCard
                      name={`${fid}-cert-provider`}
                      value="letsencrypt"
                      checked={newCertData.provider === 'letsencrypt'}
                      onChange={() => setNewCertData(prev => ({ ...prev, provider: 'letsencrypt' }))}
                      title="Let's Encrypt"
                      description="Free, auto-renew"
                    />
                    <RadioCard
                      name={`${fid}-cert-provider`}
                      value="selfsigned"
                      checked={newCertData.provider === 'selfsigned'}
                      onChange={() => setNewCertData(prev => ({ ...prev, provider: 'selfsigned' }))}
                      title="Self-Signed"
                      description="For testing"
                    />
                  </div>
                </div>

                {/* Domains to cover */}
                <div className="flex min-w-0 flex-col gap-1.5">
                  <span className="text-label text-fg-muted">Domains (from above)</span>
                  <div className="flex flex-wrap gap-1.5">
                    {newCertData.domain_names.length > 0 ? (
                      newCertData.domain_names.map((domain, i) => (
                        <Badge key={i} className="max-w-full">
                          <span className="truncate" title={domain}>{domain}</span>
                        </Badge>
                      ))
                    ) : (
                      <span className="text-caption text-fg-subtle">Add domains in the Basic tab first</span>
                    )}
                  </div>
                </div>

                {/* Let's Encrypt specific options */}
                {newCertData.provider === 'letsencrypt' && (
                  <>
                    {/* DNS Provider */}
                    {dnsProviders.some((p) => p.provider_type !== 'infomaniak') && (
                      <Field
                        label={`${t('form.ssl.dnsProvider')} (${t('form.ssl.dnsChallenge')})`}
                        hint="Use DNS challenge for wildcard certs or when port 80 isn't accessible"
                      >
                        <Select
                          value={newCertData.dns_provider_id || ''}
                          onChange={(e) =>
                            setNewCertData((prev) => ({
                              ...prev,
                              dns_provider_id: e.target.value || undefined,
                            }))
                          }
                        >
                          <option value="">{t('form.ssl.httpChallenge')}</option>
                          {dnsProviders.filter((p) => p.provider_type !== 'infomaniak').map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name} ({p.provider_type})
                            </option>
                          ))}
                        </Select>
                      </Field>
                    )}

                    <KeyTypeSelect
                      compact
                      value={newCertData.key_type}
                      onChange={(keyType) => setNewCertData((prev) => ({ ...prev, key_type: keyType }))}
                    />

                    {/* Auto-renew */}
                    <Checkbox
                      label={<span className="text-sm">Auto-renew before expiry</span>}
                      checked={newCertData.auto_renew}
                      onChange={(e) =>
                        setNewCertData((prev) => ({
                          ...prev,
                          auto_renew: e.target.checked,
                        }))
                      }
                    />
                  </>
                )}

                {/* Self-signed validity */}
                {newCertData.provider === 'selfsigned' && (
                  <Field label="Validity (days)">
                    <Input
                      type="number"
                      value={newCertData.validity_days || 365}
                      onChange={(e) =>
                        setNewCertData((prev) => ({
                          ...prev,
                          validity_days: parseInt(e.target.value) || 365,
                        }))
                      }
                      min={1}
                      max={3650}
                    />
                  </Field>
                )}

                {/* Certificate issuance progress */}
                {certCreating && certProgress && (
                  <div role="status" className="flex flex-col gap-3 rounded-control bg-well p-4">
                    <div className="flex items-center gap-3">
                      <Spinner size={20} className="text-accent" />
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-semibold text-fg">{certProgress}</p>
                        <p className="mt-0.5 text-caption text-fg-muted">
                          {newCertData.provider === 'letsencrypt'
                            ? 'Let\'s Encrypt is validating your domain. This usually takes 10-30 seconds.'
                            : 'Generating self-signed certificate...'}
                        </p>
                      </div>
                    </div>
                    {/* Progress bar */}
                    <div className="h-2 overflow-hidden rounded-full bg-control">
                      <div
                        className="h-full rounded-full bg-accent transition-[width] duration-500 ease-out"
                        style={{ width: `${Math.min((certElapsedTime / 30) * 100, 95)}%` }}
                      />
                    </div>
                    <p className="text-center text-caption text-fg-subtle tabular-nums">
                      Elapsed: {certElapsedTime}s (timeout: 120s)
                    </p>
                  </div>
                )}

                {certError && <Notice tone="danger" role="alert">{certError}</Notice>}
                {certSuccess && <Notice tone="success" role="status">{certSuccess}</Notice>}

                {/* Info message - only show when not creating */}
                {!certCreating && (
                  <Notice tone="info">
                    {newCertData.provider === 'letsencrypt'
                      ? 'Let\'s Encrypt certificate will be issued when you click "Create Proxy Host". This may take 10-30 seconds.'
                      : 'Certificate will be created when you click "Create Proxy Host".'}
                  </Notice>
                )}
              </>
            )}
          </Section>

          {/* SSL Options */}
          <Section>
            <div className="grid gap-4 sm:grid-cols-2">
              <OptionCheckbox
                id={`${fid}-force-https`}
                checked={formData.ssl_force_https ?? false}
                onChange={(checked) => setFormData((prev) => ({ ...prev, ssl_force_https: checked }))}
                title={t('form.ssl.forceHttps')}
                titleExtra={<HelpTip contentKey="help.ssl.forceHttps" />}
                description={t('form.ssl.forceHttpsDescription')}
              />
              <OptionCheckbox
                id={`${fid}-http2`}
                checked={formData.ssl_http2 ?? false}
                onChange={(checked) => setFormData((prev) => ({ ...prev, ssl_http2: checked }))}
                title={t('form.ssl.http2')}
                titleExtra={<HelpTip contentKey="help.ssl.http2" />}
                description={t('form.ssl.http2Description')}
              />
            </div>
            <OptionCheckbox
              id={`${fid}-http3`}
              checked={formData.ssl_http3 ?? false}
              onChange={(checked) => setFormData((prev) => ({ ...prev, ssl_http3: checked }))}
              title={t('form.ssl.http3')}
              titleExtra={
                <>
                  <HelpTip contentKey="help.ssl.http3" />
                  <Badge>Fast</Badge>
                </>
              }
              description={t('form.ssl.http3Description')}
            />
            {formData.ssl_http3 && (
              <p className="rounded-control bg-well px-3.5 py-2.5 text-caption text-fg-muted">
                HTTP/3 uses QUIC protocol over UDP port 443. The Alt-Svc header will be sent to advertise HTTP/3 support to browsers.
              </p>
            )}
          </Section>
        </>
      )}

      {!formData.ssl_enabled && (
        <Section>
          <EmptyState icon={<IconLock />} title={t('form.ssl.disabledHint')} />
        </Section>
      )}
    </>
  )
}
