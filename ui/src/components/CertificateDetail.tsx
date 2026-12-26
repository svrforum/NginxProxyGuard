import { useId, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { getCertificate } from '../api/certificates'
import { ModalShell } from './common/ModalShell'
import { CloudflareProxyBadge } from './common/listui'
import { DATE_TIME, formatDateTime } from '../utils/dateTime'
import { ExpiryBadge, ProviderBadge, StatusBadge } from './certificate/CertificateBadges'
import { Badge, Button, IconAlert, ModalBody, ModalFooter, ModalHeader, Notice, Section, Skeleton } from './ui'

interface CertificateDetailProps {
  certificateId: string
  onClose: () => void
}

function Fact({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <dt className="text-caption text-fg-subtle">{label}</dt>
      <dd className="min-w-0 text-sm font-medium text-fg">{children}</dd>
    </div>
  )
}

export function CertificateDetail({ certificateId, onClose }: CertificateDetailProps) {
  const { t, i18n } = useTranslation(['certificates', 'common'])
  const titleId = useId()

  const { data: cert, isLoading, error } = useQuery({
    queryKey: ['certificate', certificateId],
    queryFn: () => getCertificate(certificateId),
  })

  // Linked hosts come with the certificate now. The previous version listed a
  // page of proxy hosts and filtered it client-side, which missed redirect
  // hosts entirely and silently dropped anything past the page — so a
  // certificate that could not be deleted still showed nothing using it (#302).
  const linkedHosts = cert?.linked_hosts

  const formatDate = (dateStr?: string) => {
    if (!dateStr) return '-'
    return formatDateTime(dateStr, DATE_TIME, i18n.language)
  }

  return (
    <ModalShell isOpen onClose={onClose} panelClassName="max-w-2xl" labelledById={titleId} bodyScroll>
      <ModalHeader
        title={t('detail.title')}
        subtitle={cert?.domain_names[0]}
        titleId={titleId}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      />

      <ModalBody>
        {isLoading ? (
          <Section aria-hidden="true">
            <Skeleton className="h-[22px] w-1/2" />
            <Skeleton className="h-4 w-3/4" />
            <Skeleton className="h-4 w-2/3" />
          </Section>
        ) : error ? (
          <Notice role="alert" tone="danger">
            {t('detail.errorLoad')}
          </Notice>
        ) : cert ? (
          <>
            {/* What failed comes first, in full. */}
            {cert.error_message && (
              <Notice role="alert" tone={cert.status === 'issued' ? 'warning' : 'danger'}>
                <p className="font-semibold">{cert.status === 'issued' ? t('list.renewalFailed') : t('list.error')}</p>
                <p className="mt-0.5 whitespace-pre-wrap break-words">{cert.error_message}</p>
              </Notice>
            )}

            <Section>
              <div className="flex flex-wrap items-center gap-1.5">
                <StatusBadge status={cert.status} />
                <ProviderBadge provider={cert.provider} />
                {cert.provider !== 'custom' && (
                  <Badge>{cert.auto_renew ? t('detail.autoRenew') : `${t('detail.autoRenew')} ${t('common:status.off')}`}</Badge>
                )}
                {cert.provider === 'letsencrypt' && <Badge>{t(`keyTypes.${cert.key_type ?? 'rsa2048'}`)}</Badge>}
              </div>

              <dl className="grid gap-4 sm:grid-cols-3">
                <Fact label={t('detail.issuedAt')}>
                  <span className="tabular-nums">{formatDate(cert.issued_at)}</span>
                </Fact>
                <Fact label={t('detail.expiresAt')}>
                  <span className="tabular-nums">{formatDate(cert.expires_at)}</span>
                </Fact>
                {cert.days_until_expiry !== undefined && (
                  <Fact label={t('detail.timeUntilExpiry')}>
                    <ExpiryBadge days={cert.days_until_expiry} />
                  </Fact>
                )}
              </dl>

              {/* With automatic renewal NPG does it when the settings say so. */}
              {cert.needs_renewal && !cert.auto_renew && (
                <p className="flex items-center gap-1.5 text-sm font-medium text-warning">
                  <IconAlert size={16} />
                  {t('detail.needsRenewal')}
                </p>
              )}
            </Section>

            <Section title={t('detail.domains')}>
              <ul className="flex flex-wrap gap-1.5">
                {cert.domain_names.map((domain, idx) => (
                  <li key={idx} className="rounded-badge bg-chip px-2 py-1 font-mono text-sm break-all text-fg">
                    {domain}
                  </li>
                ))}
              </ul>
            </Section>

            {cert.dns_provider && (
              <Section title={t('detail.dnsProvider')}>
                <p className="flex flex-wrap items-center gap-2 text-sm">
                  <span className="font-semibold text-fg">{cert.dns_provider.name}</span>
                  <Badge>{cert.dns_provider.provider_type}</Badge>
                </p>
              </Section>
            )}

            <Section title={t('detail.files')}>
              <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1.5 rounded-control bg-well p-3 font-mono text-[0.8125rem]">
                <dt className="text-fg-subtle">cert:</dt>
                <dd className="break-all text-fg">{cert.certificate_path}</dd>
                <dt className="text-fg-subtle">key:</dt>
                <dd className="break-all text-fg">{cert.private_key_path}</dd>
              </dl>
            </Section>

            <Section title={t('detail.linkedHosts')}>
              {linkedHosts && linkedHosts.length > 0 ? (
                <ul className="flex flex-col divide-y divide-subtle">
                  {linkedHosts.map((host, i) => (
                    <li key={`${host.kind}-${host.domains[0]}-${i}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2 first:pt-0 last:pb-0">
                      <div className="flex min-w-0 flex-1 basis-48 flex-wrap items-center gap-1.5">
                        <span className="min-w-0 text-sm font-medium break-all text-fg">{host.domains[0]}</span>
                        {/* A redirect host blocks the delete exactly like a
                            proxy host does, so say which page to go and
                            unassign it on. */}
                        {host.kind === 'redirect' && <Badge>{t('list.redirectHost')}</Badge>}
                        {!host.enabled && <Badge>{t('common:status.inactive')}</Badge>}
                        {host.cloudflare_proxied && <CloudflareProxyBadge title={t('list.cloudflareProxied')} />}
                        {host.domains.length > 1 && (
                          <span className="text-caption text-fg-subtle">{t('list.more', { count: host.domains.length - 1 })}</span>
                        )}
                      </div>
                      <span className="min-w-0 text-caption break-all text-fg-subtle">→ {host.target}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm text-fg-subtle">{t('detail.noLinkedHosts')}</p>
              )}
            </Section>

            <dl className="grid gap-3 px-1 text-sm sm:grid-cols-2">
              <Fact label={t('detail.id')}>
                <code className="font-mono text-caption break-all text-fg-muted">{cert.id}</code>
              </Fact>
              <Fact label={t('detail.created')}>
                <span className="tabular-nums text-fg-muted">{formatDate(cert.created_at)}</span>
              </Fact>
            </dl>
          </>
        ) : null}
      </ModalBody>

      <ModalFooter>
        <Button onClick={onClose}>{t('detail.close')}</Button>
      </ModalFooter>
    </ModalShell>
  )
}
