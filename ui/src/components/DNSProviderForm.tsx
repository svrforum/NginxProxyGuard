import { useId, useRef, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { createDNSProvider, updateDNSProvider, testDNSProvider } from '../api/dns-providers'
import { useTranslation } from 'react-i18next'
import { ModalShell } from './common/ModalShell'
import type { DNSProvider, CreateDNSProviderRequest } from '../types/certificate'
import { DNSProviderCredentials } from './DNSProviderCredentials'
import { useDiscardGuard } from '../hooks/useDiscardGuard'
import { buildCredentials, initialCredentials, type CredentialValues, type DNSProviderType } from './DNSProviderCredentialValues'
import { Button, Field, Input, ModalBody, ModalFooter, ModalHeader, Notice, Section, Select, Switch } from './ui'

interface DNSProviderFormProps {
  provider?: DNSProvider | null
  onClose: () => void
  onSuccess: () => void
}

export default function DNSProviderForm({ provider, onClose, onSuccess }: DNSProviderFormProps) {
  const { t } = useTranslation(['certificates', 'common'])
  const titleId = useId()
  const isEditing = !!provider

  const [name, setName] = useState(provider?.name || '')
  const [nameError, setNameError] = useState('')
  const [credentialErrors, setCredentialErrors] = useState<Partial<Record<keyof CredentialValues, string>>>({})
  const nameRef = useRef<HTMLInputElement>(null)
  const [providerType, setProviderType] = useState<DNSProviderType>(
    (provider?.provider_type as DNSProviderType) || 'cloudflare'
  )
  const [isDefault, setIsDefault] = useState(provider?.is_default || false)
  const [error, setError] = useState('')
  const [testResult, setTestResult] = useState<'success' | 'failed' | null>(null)
  const [testError, setTestError] = useState('')
  const [isTesting, setIsTesting] = useState(false)
  const [creds, setCreds] = useState<CredentialValues>(() =>
    initialCredentials(!!provider?.use_default_credentials, provider?.endpoint)
  )

  // Track whether credentials were modified during editing
  const [credentialsModified, setCredentialsModified] = useState(false)

  const hasExistingCredentials = !!(isEditing && provider?.has_credentials)
  const hasStoredAwsKeys = hasExistingCredentials && !provider?.use_default_credentials
  const infomaniakRequired = !hasExistingCredentials || credentialsModified
  const formId = `${titleId}-form`

  const setCred = <K extends keyof CredentialValues>(key: K, value: CredentialValues[K]) => {
    setCreds((prev) => ({ ...prev, [key]: value }))
    setCredentialsModified(true)
  }

  const createMutation = useMutation({
    mutationFn: createDNSProvider,
    onSuccess: () => {
      onSuccess()
    },
    onError: (err: Error) => {
      setError(err.message || t('dnsProviders.form.errors.createFailed'))
    },
  })

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<CreateDNSProviderRequest> }) =>
      updateDNSProvider(id, data),
    onSuccess: () => {
      onSuccess()
    },
    onError: (err: Error) => {
      setError(err.message || t('dnsProviders.form.errors.updateFailed'))
    },
  })

  const handleTest = async () => {
    setTestResult(null)
    setTestError('')
    setError('')
    setIsTesting(true)

    const data: CreateDNSProviderRequest = {
      name,
      provider_type: providerType,
      credentials: buildCredentials(providerType, creds),
      is_default: providerType === 'infomaniak' ? false : isDefault,
    }

    try {
      // Nothing typed: the API tests the credentials it has stored.
      const result = await testDNSProvider(provider && hasExistingCredentials && !credentialsModified ? { id: provider.id } : data)
      if (result.success) {
        setTestResult('success')
      } else {
        setTestResult('failed')
        setTestError(result.error || '')
      }
    } catch {
      setTestResult('failed')
    } finally {
      setIsTesting(false)
    }
  }

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setNameError('')
    setCredentialErrors({})

    // Inline errors under the fields, focus on the first one.
    const required = t('common:validation.required')
    const credErrors: Partial<Record<keyof CredentialValues, string>> = {}
    if (providerType === 'infomaniak' && infomaniakRequired) {
      if (!creds.infomaniakUsername) credErrors.infomaniakUsername = required
      if (!creds.infomaniakPassword) credErrors.infomaniakPassword = required
    }
    const nameMissing = !name.trim()
    if (nameMissing || Object.keys(credErrors).length > 0) {
      if (nameMissing) setNameError(t('dnsProviders.form.errors.nameRequired'))
      setCredentialErrors(credErrors)
      if (nameMissing) {
        nameRef.current?.focus()
      } else {
        // The credential fields are found by their error state.
        requestAnimationFrame(() => {
          document.querySelector<HTMLElement>(`#${CSS.escape(formId)} [aria-invalid="true"]`)?.focus()
        })
      }
      return
    }

    if (isEditing && provider) {
      // Only include credentials if they were modified
      const data: Partial<CreateDNSProviderRequest> = {
        name: name.trim(),
        is_default: providerType === 'infomaniak' ? false : isDefault,
      }
      if (credentialsModified) {
        data.credentials = buildCredentials(providerType, creds)
      }
      updateMutation.mutate({ id: provider.id, data })
    } else {
      const data: CreateDNSProviderRequest = {
        name: name.trim(),
        provider_type: providerType,
        credentials: buildCredentials(providerType, creds),
        is_default: providerType === 'infomaniak' ? false : isDefault,
      }
      createMutation.mutate(data)
    }
  }

  const isPending = createMutation.isPending || updateMutation.isPending

  // Block backdrop/ESC close while a request is in flight, mirroring the disabled close button.
  const handleClose = () => {
    if (!isPending) onClose()
  }
  // Esc and × ask before throwing typed input away; Cancel stays a plain close.
  const requestClose = useDiscardGuard(
    JSON.stringify([name, providerType, isDefault, creds]),
    onClose,
    { title: t('form.discardConfirm'), confirmLabel: t('form.discard') },
    isPending,
  )

  const setDefaultLabel = t('dnsProviders.form.setDefault')

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} panelClassName="max-w-2xl" labelledById={titleId} bodyScroll>
      <form id={formId} onSubmit={handleSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
        <ModalHeader
          title={isEditing ? t('dnsProviders.form.editTitle') : t('dnsProviders.form.addTitle')}
          titleId={titleId}
          onClose={requestClose}
          closeLabel={t('common:buttons.close')}
        />

        <ModalBody>
          {error && (
            <Notice role="alert" tone="danger">
              <span className="break-words">{error}</span>
            </Notice>
          )}

          {testResult === 'success' && (
            <Notice role="status" tone="success">
              {t('dnsProviders.form.test.success')}
            </Notice>
          )}

          {testResult === 'failed' && (
            <Notice role="alert" tone="danger">
              <p className="font-semibold">{t('dnsProviders.form.test.failed')}</p>
              {testError && <p className="mt-0.5 whitespace-pre-wrap break-words">{testError}</p>}
            </Notice>
          )}

          <Section>
            <Field label={t('dnsProviders.form.providerName')} error={nameError}>
              <Input
                ref={nameRef}
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t(`dnsProviders.form.providerNamePlaceholder.${providerType}`)}
                required
              />
            </Field>

            <Field label={t('dnsProviders.form.providerType')}>
              <Select
                value={providerType}
                onChange={(e) => setProviderType(e.target.value as DNSProviderType)}
                // provider_type cannot be changed by an update; the API keeps the
                // stored type and saves the new type's credentials under it.
                disabled={isEditing}
              >
                <option value="cloudflare">Cloudflare</option>
                <option value="route53">AWS Route 53</option>
                <option value="duckdns">DuckDNS</option>
                <option value="dynu">Dynu</option>
                <option value="infomaniak">Infomaniak (DynDNS)</option>
                <option value="ionos">IONOS</option>
                <option value="ovh">OVHcloud</option>
                {/* Issues nothing; only a provider saved as this type still shows it. */}
                {providerType === 'manual' && <option value="manual">{t('dnsProviders.types.manual')}</option>}
              </Select>
            </Field>
          </Section>

          <DNSProviderCredentials
            type={providerType}
            values={creds}
            onChange={setCred}
            showStoredNotice={hasExistingCredentials && !credentialsModified}
            hasExistingCredentials={hasExistingCredentials}
            hasStoredAwsKeys={hasStoredAwsKeys}
            infomaniakRequired={infomaniakRequired}
            errors={credentialErrors}
          />

          {providerType !== 'infomaniak' && (
            <Section
              title={setDefaultLabel}
              description={t('dnsProviders.form.setDefaultDesc')}
              action={<Switch checked={isDefault} onChange={setIsDefault} aria-label={setDefaultLabel} />}
            />
          )}
        </ModalBody>

        <ModalFooter className="justify-between">
          <Button onClick={handleTest} loading={isTesting} disabled={isPending || providerType === 'manual'}>
            {t('dnsProviders.form.test.button')}
          </Button>
          <div className="flex flex-wrap gap-2">
            <Button onClick={handleClose} disabled={isPending}>
              {t('dnsProviders.form.cancel')}
            </Button>
            <Button type="submit" variant="primary" loading={isPending}>
              {isEditing ? t('dnsProviders.form.update') : t('dnsProviders.form.create')}
            </Button>
          </div>
        </ModalFooter>
      </form>
    </ModalShell>
  )
}
