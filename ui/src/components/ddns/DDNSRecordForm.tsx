import { useId, useRef, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { createDDNSRecord, updateDDNSRecord } from '../../api/ddns'
import { listAllDNSProviders } from '../../api/dns-providers'
import { useTranslation } from 'react-i18next'
import { ModalShell } from '../common/ModalShell'
import { useDiscardGuard } from '../../hooks/useDiscardGuard'
import type { DDNSRecord, CreateDDNSRecordRequest, UpdateDDNSRecordRequest } from '../../types/ddns'
import type { DNSProvider } from '../../types/certificate'
import { Button, Field, Input, ModalBody, ModalFooter, ModalHeader, Notice, Section, Select, Switch } from '../ui'

interface DDNSRecordFormProps {
  record?: DDNSRecord | null
  onClose: () => void
  onSuccess: () => void
}

// DDNS only supports providers whose A record can be updated programmatically.
const SUPPORTED_PROVIDER_TYPES: DNSProvider['provider_type'][] = ['cloudflare', 'duckdns', 'dynu', 'infomaniak']

export default function DDNSRecordForm({ record, onClose, onSuccess }: DDNSRecordFormProps) {
  const { t } = useTranslation(['ddns', 'common'])
  const isEditing = !!record
  // Records created by a proxy host own their hostname/provider; reconcile recreates
  // any renamed managed hostname, so lock identity fields here (proxied/ttl/enabled stay editable).
  const isManaged = !!record?.proxy_host_id

  const [hostname, setHostname] = useState(record?.hostname || '')
  const [dnsProviderId, setDnsProviderId] = useState(record?.dns_provider_id || '')
  const [proxied, setProxied] = useState(record?.proxied ?? false)
  const [ttl, setTtl] = useState(record?.ttl ?? 1)
  const [enabled, setEnabled] = useState(record?.enabled ?? true)
  const [error, setError] = useState('')
  const [fieldErrors, setFieldErrors] = useState<{ hostname?: string; provider?: string }>({})
  const titleId = useId()
  const hostnameRef = useRef<HTMLInputElement>(null)
  const providerRef = useRef<HTMLSelectElement>(null)

  const { data: providersData } = useQuery({
    queryKey: ['dns-providers', 'all'],
    queryFn: listAllDNSProviders,
  })

  const supportedProviders = (providersData ?? []).filter((p) =>
    SUPPORTED_PROVIDER_TYPES.includes(p.provider_type)
  )

  const selectedProvider = supportedProviders.find((p) => p.id === dnsProviderId)
  const isCloudflare = selectedProvider?.provider_type === 'cloudflare'

  const createMutation = useMutation({
    mutationFn: createDDNSRecord,
    onSuccess: () => onSuccess(),
    onError: (err: Error) => setError(err.message),
  })

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: UpdateDDNSRecordRequest }) =>
      updateDDNSRecord(id, data),
    onSuccess: () => onSuccess(),
    onError: (err: Error) => setError(err.message),
  })

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    setError('')

    // Each problem under its own field, focus on the first one.
    const errors = {
      hostname: hostname.trim() ? undefined : t('hostnameRequired'),
      provider: dnsProviderId ? undefined : t('providerRequired'),
    }
    setFieldErrors(errors)
    if (errors.hostname || errors.provider) {
      ;(errors.hostname ? hostnameRef : providerRef).current?.focus()
      return
    }

    if (isEditing && record) {
      const data: UpdateDDNSRecordRequest = {
        hostname: hostname.trim(),
        dns_provider_id: dnsProviderId,
        proxied,
        ttl,
        enabled,
      }
      updateMutation.mutate({ id: record.id, data })
    } else {
      const data: CreateDDNSRecordRequest = {
        hostname: hostname.trim(),
        dns_provider_id: dnsProviderId,
        proxied,
        ttl,
        enabled,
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
    JSON.stringify([hostname, dnsProviderId, proxied, ttl, enabled]),
    onClose,
    { title: t('discardConfirm'), confirmLabel: t('discard') },
    isPending,
  )

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} panelClassName="max-w-2xl" labelledById={titleId} bodyScroll>
      <form onSubmit={handleSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
        <ModalHeader
          title={isEditing ? t('editRecord') : t('addRecord')}
          subtitle={isEditing ? record?.hostname : undefined}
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

          {isManaged && <Notice tone="info">{t('managedFieldsLocked')}</Notice>}

          <Section>
            <Field label={t('hostname')} error={fieldErrors.hostname}>
              <Input
                ref={hostnameRef}
                type="text"
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                placeholder={t('hostnamePlaceholder')}
                disabled={isManaged}
                spellCheck={false}
                required
              />
            </Field>

            <Field
              label={t('provider')}
              error={fieldErrors.provider}
              hint={
                <>
                  {t('providerHint')}
                  {supportedProviders.length === 0 && <span className="mt-1 block text-warning">{t('noProviders')}</span>}
                </>
              }
            >
              <Select ref={providerRef} value={dnsProviderId} onChange={(e) => setDnsProviderId(e.target.value)} disabled={isManaged}>
                <option value="">{t('selectProvider')}</option>
                {supportedProviders.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.provider_type})
                  </option>
                ))}
              </Select>
            </Field>

            {/* Record type is fixed to A */}
            <Field label={t('recordType')}>
              <Input type="text" value="A" disabled className="font-mono" />
            </Field>
          </Section>

          {/* Cloudflare-only: proxied + ttl */}
          {isCloudflare && (
            <Section
              title={t('proxied')}
              description={t('proxiedDesc')}
              action={<Switch checked={proxied} onChange={setProxied} aria-label={t('proxied')} />}
            >
              <Field label={t('ttl')} hint={t('ttlDesc')}>
                <Input type="number" min={1} value={ttl} onChange={(e) => setTtl(Number(e.target.value) || 1)} className="tabular-nums" />
              </Field>
            </Section>
          )}

          <Section
            title={t('enabled')}
            description={t('enabledDesc')}
            action={<Switch checked={enabled} onChange={setEnabled} aria-label={t('enabled')} />}
          />
        </ModalBody>

        <ModalFooter>
          <Button onClick={handleClose} disabled={isPending}>
            {t('cancel')}
          </Button>
          <Button type="submit" variant="primary" loading={isPending}>
            {isEditing ? t('update') : t('create')}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>
  )
}
