import { useState, useEffect, useId, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery } from '@tanstack/react-query'
import { createCertificate, uploadCertificate } from '../api/certificates'
import { listAllDNSProviders } from '../api/dns-providers'
import type { CertificateKeyType, CreateCertificateRequest, UploadCertificateRequest } from '../types/certificate'
import { HelpTip } from './common/HelpTip'
import { ModalShell } from './common/ModalShell'
import { CertificateLogModal } from './CertificateLogModal'
import { useDiscardGuard } from '../hooks/useDiscardGuard'
import { KeyTypeSelect } from './certificate/KeyTypeSelect'
import { PemFields, type PemValues } from './certificate/PemFields'
import { Button, Checkbox, Field, ModalBody, ModalFooter, ModalHeader, Notice, RadioCard, Section, Select, Textarea } from './ui'
import { canIssueCertificate } from '../utils/dnsProviders'

interface CertificateFormProps {
  onClose: () => void
  onSuccess: () => void
}

type ProviderType = 'letsencrypt' | 'selfsigned' | 'custom'
type ChallengeType = 'http' | 'dns'

interface FieldErrors {
  domains?: string
  certificatePem?: string
  privateKeyPem?: string
}

function LabelWithHelp({ text, helpKey }: { text: string; helpKey: string }) {
  return (
    <span className="inline-flex items-center">
      {text}
      <HelpTip contentKey={helpKey} ns="certificates" />
    </span>
  )
}

export default function CertificateForm({ onClose, onSuccess }: CertificateFormProps) {
  const { t } = useTranslation(['certificates', 'common'])
  const fid = useId()
  const titleId = `${fid}-title`
  // Let's Encrypt is the recommended choice, and the host form's "new certificate" starts there too.
  const [provider, setProvider] = useState<ProviderType>('letsencrypt')
  const [challengeType, setChallengeType] = useState<ChallengeType>('http')
  const [domainNames, setDomainNames] = useState('')
  const [dnsProviderId, setDnsProviderId] = useState('')
  const [autoRenew, setAutoRenew] = useState(true)
  const [keyType, setKeyType] = useState<CertificateKeyType>('rsa2048')
  const [validityDays, setValidityDays] = useState(365)
  const [pem, setPem] = useState<PemValues>({ certificatePem: '', privateKeyPem: '', issuerPem: '' })
  const [error, setError] = useState('')
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({})
  const [showLogModal, setShowLogModal] = useState(false)
  const [createdCertId, setCreatedCertId] = useState<string | null>(null)
  const domainsRef = useRef<HTMLTextAreaElement>(null)
  const certRef = useRef<HTMLTextAreaElement>(null)
  const keyRef = useRef<HTMLTextAreaElement>(null)

  const { data: dnsProviders } = useQuery({
    queryKey: ['dns-providers', 'acme'],
    queryFn: async () => (await listAllDNSProviders()).filter(canIssueCertificate),
    enabled: provider === 'letsencrypt' && challengeType === 'dns',
  })

  useEffect(() => {
    if (dnsProviders) {
      const defaultProvider = dnsProviders.find((p) => p.is_default)
      if (defaultProvider) {
        setDnsProviderId(defaultProvider.id)
      } else if (dnsProviders.length > 0) {
        setDnsProviderId(dnsProviders[0].id)
      }
    }
  }, [dnsProviders])

  const createMutation = useMutation({
    mutationFn: createCertificate,
    onSuccess: (data) => {
      // For Let's Encrypt, show log modal to track progress
      if (provider === 'letsencrypt') {
        setCreatedCertId(data.id)
        setShowLogModal(true)
      } else {
        // Self-signed certificates are created instantly
        onSuccess()
      }
    },
    onError: (err: Error) => {
      setError(err.message || t('form.errors.create'))
    },
  })

  const uploadMutation = useMutation({
    mutationFn: uploadCertificate,
    onSuccess: () => {
      onSuccess()
    },
    onError: (err: Error) => {
      setError(err.message || t('form.errors.upload'))
    },
  })

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setFieldErrors({})

    const domains = domainNames
      .split(/[,\n]/)
      .map((d) => d.trim())
      .filter((d) => d.length > 0)

    // Each problem is said under its own field, and focus goes to the first one.
    const errors: FieldErrors = {}
    if (domains.length === 0) errors.domains = t('form.errors.domainRequired')
    if (provider === 'custom') {
      if (!pem.certificatePem) errors.certificatePem = t('form.errors.certKeyRequired')
      if (!pem.privateKeyPem) errors.privateKeyPem = t('form.errors.certKeyRequired')
    }
    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors)
      const first = errors.domains ? domainsRef : errors.certificatePem ? certRef : keyRef
      first.current?.focus()
      return
    }

    if (provider === 'custom') {
      const uploadData: UploadCertificateRequest = {
        domain_names: domains,
        certificate_pem: pem.certificatePem,
        private_key_pem: pem.privateKeyPem,
        issuer_pem: pem.issuerPem || undefined,
      }
      uploadMutation.mutate(uploadData)
    } else {
      const createData: CreateCertificateRequest = {
        domain_names: domains,
        provider,
        auto_renew: autoRenew,
      }

      if (provider === 'letsencrypt' && challengeType === 'dns' && dnsProviderId) {
        createData.dns_provider_id = dnsProviderId
      }

      if (provider === 'letsencrypt') {
        createData.key_type = keyType
      }

      if (provider === 'selfsigned') {
        createData.validity_days = validityDays
      }

      createMutation.mutate(createData)
    }
  }

  const isPending = createMutation.isPending || uploadMutation.isPending

  // Block backdrop/ESC close while a request is in flight, mirroring the disabled close button.
  const handleClose = () => {
    if (!isPending) onClose()
  }
  // Esc and × ask before throwing typed input away; Cancel stays a plain close.
  // The provider picked by default is not typed input, so it stays out. While the
  // issuance log is open, Esc belongs to that dialog alone.
  const requestClose = useDiscardGuard(
    JSON.stringify([provider, challengeType, domainNames, autoRenew, keyType, validityDays, pem]),
    onClose,
    { title: t('form.discardConfirm'), confirmLabel: t('form.discard') },
    isPending || showLogModal,
  )

  const providerOptions: { value: ProviderType; title: string; description: string }[] = [
    { value: 'selfsigned', title: t('form.providers.selfSigned'), description: t('form.providers.selfSignedDesc') },
    { value: 'letsencrypt', title: t('form.providers.letsEncrypt'), description: t('form.providers.letsEncryptDesc') },
    { value: 'custom', title: t('form.providers.custom'), description: t('form.providers.customDesc') },
  ]
  const methodOptions: { value: ChallengeType; title: string; description: string }[] = [
    { value: 'http', title: t('form.methods.http'), description: t('form.methods.httpDesc') },
    { value: 'dns', title: t('form.methods.dns'), description: t('form.methods.dnsDesc') },
  ]
  const noDnsProvider = !dnsProviders || dnsProviders.length === 0

  return (
    <>
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} panelClassName="max-w-2xl" labelledById={titleId} bodyScroll>
      <form onSubmit={handleSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
        <ModalHeader title={t('form.title')} titleId={titleId} onClose={requestClose} closeLabel={t('common:buttons.close')} />

        <ModalBody>
          {error && (
            <Notice role="alert" tone="danger">
              <span className="break-words">{error}</span>
            </Notice>
          )}

          <Section>
            <div role="radiogroup" aria-labelledby={`${fid}-provider`} className="flex min-w-0 flex-col gap-1.5">
              <span id={`${fid}-provider`} className="text-label text-fg-muted">
                <LabelWithHelp text={t('form.provider')} helpKey="help.provider" />
              </span>
              <div className="grid gap-2.5 sm:grid-cols-3">
                {providerOptions.map((o) => (
                  <RadioCard
                    key={o.value}
                    name={`${fid}-provider-choice`}
                    value={o.value}
                    checked={provider === o.value}
                    onChange={() => setProvider(o.value)}
                    title={o.title}
                    description={o.description}
                  />
                ))}
              </div>
            </div>

            <Field
              label={<LabelWithHelp text={t('form.domains')} helpKey="help.domains" />}
              hint={t('form.domainsHint')}
              error={fieldErrors.domains}
            >
              <Textarea
                ref={domainsRef}
                value={domainNames}
                onChange={(e) => setDomainNames(e.target.value)}
                placeholder={t('form.domainsPlaceholder')}
                rows={3}
                spellCheck={false}
                required
              />
            </Field>
          </Section>

          {provider === 'letsencrypt' && (
            <Section title={t('form.letsEncryptSettings')}>
              <div role="radiogroup" aria-labelledby={`${fid}-method`} className="flex min-w-0 flex-col gap-1.5">
                <span id={`${fid}-method`} className="text-label text-fg-muted">
                  <LabelWithHelp text={t('form.verificationMethod')} helpKey="help.verificationMethod" />
                </span>
                <div className="grid gap-2.5 sm:grid-cols-2">
                  {methodOptions.map((o) => (
                    <RadioCard
                      key={o.value}
                      name={`${fid}-method-choice`}
                      value={o.value}
                      checked={challengeType === o.value}
                      onChange={() => setChallengeType(o.value)}
                      title={o.title}
                      description={o.description}
                    />
                  ))}
                </div>
              </div>

              {challengeType === 'dns' && (
                <Field
                  label={<LabelWithHelp text={t('form.dnsProvider')} helpKey="help.dnsProvider" />}
                  hint={noDnsProvider ? <span className="text-warning">{t('form.noDnsProvider')}</span> : undefined}
                >
                  <Select value={dnsProviderId} onChange={(e) => setDnsProviderId(e.target.value)} required>
                    <option value="">{t('form.selectDnsProvider')}</option>
                    {dnsProviders?.map((dp) => (
                      <option key={dp.id} value={dp.id}>
                        {dp.name} ({dp.provider_type})
                        {dp.is_default ? t('form.defaultSuffix') : ''}
                      </option>
                    ))}
                  </Select>
                </Field>
              )}

              {challengeType === 'http' && <Notice tone="info">{t('form.httpChallengeInfo')}</Notice>}

              <KeyTypeSelect value={keyType} onChange={setKeyType} />

              <Checkbox
                checked={autoRenew}
                onChange={(e) => setAutoRenew(e.target.checked)}
                label={<LabelWithHelp text={t('form.autoRenew')} helpKey="help.autoRenew" />}
              />
            </Section>
          )}

          {provider === 'selfsigned' && (
            <Section title={t('form.selfSignedSettings')}>
              <Field label={<LabelWithHelp text={t('form.validityPeriod')} helpKey="help.validityPeriod" />}>
                <Select value={validityDays} onChange={(e) => setValidityDays(parseInt(e.target.value))}>
                  <option value={30}>{t('form.daysOption', { count: 30 })}</option>
                  <option value={90}>{t('form.daysOption', { count: 90 })}</option>
                  <option value={180}>{t('form.daysOption', { count: 180 })}</option>
                  <option value={365}>{t('form.yearOption', { count: 1 })}</option>
                  <option value={730}>{t('form.yearsOption', { count: 2 })}</option>
                  <option value={1825}>{t('form.yearsOption', { count: 5 })}</option>
                </Select>
              </Field>
            </Section>
          )}

          {provider === 'custom' && (
            <Section title={t('form.uploadTitle')}>
              <PemFields values={pem} onChange={setPem} errors={fieldErrors} certRef={certRef} keyRef={keyRef} />
            </Section>
          )}
        </ModalBody>

        <ModalFooter>
          <Button onClick={handleClose} disabled={isPending}>
            {t('form.cancel')}
          </Button>
          <Button
            type="submit"
            variant="primary"
            loading={isPending}
            disabled={provider === 'letsencrypt' && challengeType === 'dns' && !dnsProviderId}
          >
            {t('form.create')}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>

    {/* Certificate Issuance Log Modal */}
    <CertificateLogModal
      isOpen={showLogModal}
      certificateId={createdCertId}
      onClose={() => {
        setShowLogModal(false)
        setCreatedCertId(null)
        onSuccess()
      }}
      onComplete={(success) => {
        if (!success) {
          // Keep modal open on error so user can see what happened
        }
      }}
    />
    </>
  )
}
