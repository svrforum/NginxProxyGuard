import { useId, useState } from 'react'
import { keepPreviousData, useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { importDDNSFromHosts } from '../../api/ddns'
import { fetchProxyHosts } from '../../api/proxy-hosts'
import { listAllDNSProviders } from '../../api/dns-providers'
import { ModalShell } from '../common/ModalShell'
import { useDiscardGuard } from '../../hooks/useDiscardGuard'
import type { DNSProvider } from '../../types/certificate'
import { Badge, Button, Checkbox, Field, ModalBody, ModalFooter, ModalHeader, Notice, Pagination, Section, Select, Skeleton } from '../ui'

interface DDNSImportFromHostsModalProps {
  onClose: () => void
  onSuccess: () => void
}

// DDNS only supports providers whose A record can be updated programmatically.
const SUPPORTED_PROVIDER_TYPES: DNSProvider['provider_type'][] = ['cloudflare', 'duckdns', 'dynu', 'infomaniak']

export default function DDNSImportFromHostsModal({ onClose, onSuccess }: DDNSImportFromHostsModalProps) {
  const { t } = useTranslation(['ddns', 'common'])

  const [selectedHostIds, setSelectedHostIds] = useState<string[]>([])
  const [dnsProviderId, setDnsProviderId] = useState('')
  const [error, setError] = useState('')
  const [fieldErrors, setFieldErrors] = useState<{ hosts?: string; provider?: string }>({})
  const titleId = useId()
  // Hosts come 100 a page; the selection is kept while paging, so an install
  // with more than 100 hosts can reach all of them.
  const [hostPage, setHostPage] = useState(1)

  const { data: hostsData, isLoading: hostsLoading } = useQuery({
    queryKey: ['proxy-hosts', 'ddns-import', hostPage],
    queryFn: () => fetchProxyHosts(hostPage, 100),
    placeholderData: keepPreviousData,
  })

  const { data: providersData } = useQuery({
    queryKey: ['dns-providers', 'all'],
    queryFn: listAllDNSProviders,
  })

  const supportedProviders = (providersData ?? []).filter((p) =>
    SUPPORTED_PROVIDER_TYPES.includes(p.provider_type)
  )

  const importMutation = useMutation({
    mutationFn: () => importDDNSFromHosts(selectedHostIds, dnsProviderId),
    onSuccess: () => onSuccess(),
    onError: (err: Error) => setError(err.message),
  })

  const toggleHost = (id: string) => {
    setSelectedHostIds((prev) =>
      prev.includes(id) ? prev.filter((h) => h !== id) : [...prev, id]
    )
  }

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    const errors = {
      hosts: selectedHostIds.length === 0 ? t('importNoHostsSelected') : undefined,
      provider: dnsProviderId ? undefined : t('providerRequired'),
    }
    setFieldErrors(errors)
    if (errors.hosts || errors.provider) return
    importMutation.mutate()
  }

  const isPending = importMutation.isPending
  const hosts = hostsData?.data ?? []

  // Block backdrop/ESC close while a request is in flight, mirroring the disabled close button.
  const handleClose = () => {
    if (!isPending) onClose()
  }
  // Esc and × ask before throwing typed input away; Cancel stays a plain close.
  const requestClose = useDiscardGuard(
    JSON.stringify([selectedHostIds, dnsProviderId]),
    onClose,
    { title: t('discardConfirm'), confirmLabel: t('discard') },
    isPending,
  )

  const hostsLabelId = `${titleId}-hosts`
  const hostsErrorId = `${titleId}-hosts-error`
  const totalPages = hostsData?.total_pages ?? 1

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} panelClassName="max-w-2xl" labelledById={titleId} bodyScroll>
      <form onSubmit={handleSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
        <ModalHeader
          title={t('importFromHosts')}
          subtitle={t('importHint')}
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

          <Section>
            {/* Proxy host multi-select */}
            <div role="group" aria-labelledby={hostsLabelId} aria-describedby={fieldErrors.hosts ? hostsErrorId : undefined} className="flex min-w-0 flex-col gap-1.5">
              <span id={hostsLabelId} className="text-label text-fg-muted">
                {t('selectHosts')}
                {selectedHostIds.length > 0 && <span className="ms-2 font-normal text-fg-subtle tabular-nums">({selectedHostIds.length})</span>}
              </span>
              {hostsLoading ? (
                <div className="flex flex-col gap-2 py-2" aria-hidden="true">
                  <Skeleton className="h-4 w-2/3" />
                  <Skeleton className="h-4 w-1/2" />
                  <Skeleton className="h-4 w-3/5" />
                </div>
              ) : hosts.length === 0 ? (
                <p className="py-4 text-sm text-fg-subtle">{t('importNoHosts')}</p>
              ) : (
                <ul className="max-h-64 divide-y divide-subtle overflow-y-auto rounded-control border border-subtle">
                  {hosts.map((host) => (
                    <li key={host.id} className="flex items-center gap-3 px-3.5 py-2.5">
                      <Checkbox
                        checked={selectedHostIds.includes(host.id)}
                        onChange={() => toggleHost(host.id)}
                        className="min-w-0 flex-1"
                        label={<span className="break-all">{host.domain_names.join(', ')}</span>}
                      />
                      {host.ddns_enabled && <Badge className="shrink-0">{t('ddnsAlreadyEnabled')}</Badge>}
                    </li>
                  ))}
                </ul>
              )}
              {totalPages > 1 && (
                <Pagination
                  page={hostPage}
                  totalPages={totalPages}
                  onPageChange={setHostPage}
                  labels={{
                    nav: t('common:pagination.page'),
                    previous: t('common:buttons.previous'),
                    next: t('common:buttons.next'),
                  }}
                />
              )}
              {fieldErrors.hosts && (
                <p id={hostsErrorId} className="text-caption text-danger">
                  {fieldErrors.hosts}
                </p>
              )}
            </div>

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
              <Select value={dnsProviderId} onChange={(e) => setDnsProviderId(e.target.value)}>
                <option value="">{t('selectProvider')}</option>
                {supportedProviders.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.provider_type})
                  </option>
                ))}
              </Select>
            </Field>
          </Section>
        </ModalBody>

        <ModalFooter>
          <Button onClick={handleClose} disabled={isPending}>
            {t('cancel')}
          </Button>
          <Button type="submit" variant="primary" loading={isPending}>
            {t('importAction')}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>
  )
}
