import { useId } from 'react'
import { useQuery } from '@tanstack/react-query'
import { precheckProxyHost } from '../../../api/proxy-hosts'
import type { CreateProxyHostRequest, ProxyHost } from '../../../types/proxy-host'
import type { CreateCertificateRequest } from '../../../types/certificate'
import type { CertMode, CertificateState } from '../types'
import { useTranslation } from 'react-i18next'
import { usePermissions } from '../../../hooks/usePermissions'
import { certificateCovers, isDomain } from '../../../utils/hostInput'
import { planText } from '../../add-host/planText'
import { HttpsStatus } from '../HttpsStatus'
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
import { canIssueCertificate } from '../../../utils/dnsProviders'

interface DNSProvider {
  id: string
  name: string
  provider_type: string
}

interface SSLTabProps {
  /** The host with its HTTPS as it stands now. */
  live: ProxyHost
  /** What is stored of the fields the form edits. */
  stored: CreateProxyHostRequest
  /** The role may have NPG obtain a certificate. */
  mayGetHTTPS: boolean
  formData: CreateProxyHostRequest
  setFormData: React.Dispatch<React.SetStateAction<CreateProxyHostRequest>>
  certState: CertificateState
  setCertMode: (mode: CertMode) => void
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
  live,
  stored,
  mayGetHTTPS,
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
  const { t, i18n } = useTranslation('proxyHost')
  const fid = useId()
  const active = live.https?.state === 'active'
  const names = formData.domain_names.map((d) => d.trim()).filter(Boolean)
  // Asked for on save: NPG has no certificate for this host yet.
  const toCome = !stored.ssl_enabled || names.join() !== stored.domain_names.join()
  // Without certificate:read the list is not fetched: say so where the choice
  // would be. The host's certificate stays as it is on save.
  const canReadCerts = usePermissions().can('certificate:read')
  const { mode: certMode, data: newCertData, creating: certCreating, error: certError, success: certSuccess, progress: certProgress, elapsedTime: certElapsedTime } = certState

  // The sentence of the add dialog. Asked by names, so an edited domain is planned for.
  const { data: check } = useQuery({
    queryKey: ['host-precheck', names.join(' ')],
    queryFn: () => precheckProxyHost({ domain_names: names }),
    enabled: !!formData.ssl_enabled && certMode === 'auto' && toCome && names.length > 0 && names.every((n) => isDomain(n.toLowerCase())),
    staleTime: 20_000,
    retry: false,
  })
  const chosen = availableCerts.find((cert) => cert.id === formData.certificate_id)
  const uncovered = chosen ? names.filter((name) => !certificateCovers(chosen.domain_names, name)) : []
  const modes: { value: CertMode; label: string }[] = [
    // Only while there is no certificate at work: switching to one that is still
    // to come would take HTTPS away from a site that has it.
    ...(mayGetHTTPS && !active ? [{ value: 'auto' as const, label: t('form.ssl.automatic') }] : []),
    { value: 'select', label: t('form.ssl.existingCertificate') },
    { value: 'create', label: t('form.ssl.createCertificate') },
  ]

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
      >
        {active && formData.ssl_enabled && <HttpsStatus host={live} />}
      </Section>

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
                options={modes}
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
            ) : certMode === 'auto' ? (
              <>
                <p aria-live="polite" className="text-sm text-fg-muted">
                  {!toCome ? t('form.ssl.automaticOnItsWay') : check?.https ? planText(t, check.https, i18n.language) : t('add.httpsIdle')}
                </p>
                {errors.certificate_id && <p role="alert" className="text-caption text-danger">{errors.certificate_id}</p>}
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
                {uncovered.length > 0 && (
                  <Notice tone="warning">{t('form.ssl.uncovered', { names: uncovered.join(', ') })}</Notice>
                )}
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
                      description={t('form.ssl.providerLetsEncryptDescription')}
                    />
                    <RadioCard
                      name={`${fid}-cert-provider`}
                      value="selfsigned"
                      checked={newCertData.provider === 'selfsigned'}
                      onChange={() => setNewCertData(prev => ({ ...prev, provider: 'selfsigned' }))}
                      title={t('form.ssl.providerSelfSigned')}
                      description={t('form.ssl.providerSelfSignedDescription')}
                    />
                  </div>
                </div>

                {/* Domains to cover */}
                <div className="flex min-w-0 flex-col gap-1.5">
                  <span className="text-label text-fg-muted">{t('form.ssl.certificateDomains')}</span>
                  <div className="flex flex-wrap gap-1.5">
                    {newCertData.domain_names.length > 0 ? (
                      newCertData.domain_names.map((domain, i) => (
                        <Badge key={i} className="max-w-full">
                          <span className="truncate" title={domain}>{domain}</span>
                        </Badge>
                      ))
                    ) : (
                      <span className="text-caption text-fg-subtle">{t('form.ssl.certificateDomainsEmpty')}</span>
                    )}
                  </div>
                </div>

                {/* Let's Encrypt specific options */}
                {newCertData.provider === 'letsencrypt' && (
                  <>
                    {/* DNS Provider */}
                    {dnsProviders.some(canIssueCertificate) && (
                      <Field
                        label={`${t('form.ssl.dnsProvider')} (${t('form.ssl.dnsChallenge')})`}
                        hint={t('form.ssl.dnsProviderHint')}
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
                          {dnsProviders.filter(canIssueCertificate).map((p) => (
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
                      label={<span className="text-sm">{t('form.ssl.autoRenew')}</span>}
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
                  <Field label={t('form.ssl.validityDays')}>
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
                            ? t('form.ssl.issuingLetsEncrypt')
                            : t('form.ssl.issuingSelfSigned')}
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
                      {t('form.ssl.elapsed', { seconds: certElapsedTime })}
                    </p>
                  </div>
                )}

                {certError && <Notice tone="danger" role="alert">{certError}</Notice>}
                {certSuccess && <Notice tone="success" role="status">{certSuccess}</Notice>}

                {/* Info message - only show when not creating */}
                {!certCreating && (
                  <Notice tone="info">
                    {newCertData.provider === 'letsencrypt'
                      ? t('form.ssl.issueOnSaveLetsEncrypt')
                      : t('form.ssl.issueOnSaveSelfSigned')}
                  </Notice>
                )}
              </>
            )}
          </Section>

          {/* SSL Options */}
          <Section>
            <div className="grid gap-4 sm:grid-cols-2">
              {/* NPG decides about the redirect when the first certificate arrives. */}
              {certMode === 'auto' && !stored.ssl_enabled ? (
                <p className="text-caption text-fg-subtle">{t('form.ssl.forceHttpsLater')}</p>
              ) : (
                <OptionCheckbox
                  id={`${fid}-force-https`}
                  checked={formData.ssl_force_https ?? false}
                  onChange={(checked) => setFormData((prev) => ({ ...prev, ssl_force_https: checked }))}
                  title={t('form.ssl.forceHttps')}
                  titleExtra={<HelpTip contentKey="help.ssl.forceHttps" />}
                  description={
                    live.https?.redirect_pending ? t('form.ssl.forceHttpsLater')
                      : active && !stored.ssl_force_https ? t('form.ssl.forceHttpsProxy')
                        : t('form.ssl.forceHttpsDescription')
                  }
                />
              )}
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
