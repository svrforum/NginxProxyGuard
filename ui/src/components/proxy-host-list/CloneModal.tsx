import { useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { listCertificates } from '../../api/certificates'
import { listDNSProviders } from '../../api/dns-providers'
import type { ProxyHost } from '../../types/proxy-host'
import { DockerContainerSelector } from '../proxy-host/DockerContainerSelector'
import { useConfirm } from '../ui/useConfirm'
import {
  Badge,
  Button,
  Field,
  IconBox,
  Input,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalShell,
  Notice,
  RadioCard,
  SegmentedControl,
  Select,
} from '../ui'
import { canIssueCertificate } from '../../utils/dnsProviders'

interface CloneModalProps {
  host: ProxyHost
  isPending: boolean
  isError: boolean
  error: Error | null
  onClone: (params: {
    domainNames: string[]
    certificateId?: string
    certProvider?: string
    dnsProviderId?: string
    forwardScheme: string
    forwardHost: string
    forwardPort: number
    forwardContainerName?: string
    forwardContainerNetwork?: string
    streamListenHost?: string
    streamListenPort?: number
    streamProtocol?: string
    isCreatingCert: boolean
  }) => void
  onClose: () => void
  // Certificate progress
  certCreating: boolean
  certProgress: string | null
  certElapsedTime: number
  certError: string | null
  certSuccess: boolean
}

export function CloneModal({
  host,
  isPending,
  isError,
  error,
  onClone,
  onClose,
  certCreating,
  certProgress,
  certElapsedTime,
  certError,
  certSuccess,
}: CloneModalProps) {
  const { t } = useTranslation(['proxyHost', 'common'])
  const confirm = useConfirm()
  const titleId = useId()
  const certLabelId = useId()
  const providerLabelId = useId()
  const [cloneDomains, setCloneDomains] = useState('')
  const [cloneCertMode, setCloneCertMode] = useState<'select' | 'create'>('select')
  const [cloneCertificateId, setCloneCertificateId] = useState<string>(host.certificate_id || '')
  const [cloneCertProvider, setCloneCertProvider] = useState<'letsencrypt' | 'selfsigned'>('letsencrypt')
  const [cloneDnsProviderId, setCloneDnsProviderId] = useState<string>('')
  const isStream = host.proxy_type === 'stream'
  const [cloneForwardScheme, setCloneForwardScheme] = useState<string>(isStream ? (host.stream_protocol || 'tcp') : host.forward_scheme)
  const [cloneForwardHost, setCloneForwardHost] = useState(host.forward_host)
  const [cloneForwardPort, setCloneForwardPort] = useState(String(host.forward_port))
  const [cloneContainerName, setCloneContainerName] = useState<string>(host.forward_container_name || '')
  const [cloneContainerNetwork, setCloneContainerNetwork] = useState<string>(host.forward_container_network || '')
  const [dockerSelectorOpen, setDockerSelectorOpen] = useState(false)
  const [cloneStreamListenHost, setCloneStreamListenHost] = useState(host.stream_listen_host || '')
  const [cloneStreamListenPort, setCloneStreamListenPort] = useState(String(host.stream_listen_port || ''))

  const { data: certificatesData } = useQuery({
    queryKey: ['certificates-for-clone'],
    queryFn: () => listCertificates(1, 100),
  })

  const { data: dnsProvidersData } = useQuery({
    queryKey: ['dns-providers-for-clone'],
    queryFn: () => listDNSProviders(1, 100),
    enabled: cloneCertMode === 'create' && cloneCertProvider === 'letsencrypt',
  })

  // Esc and the close button ask before throwing typed input away, the way
  // the host form does. Cancel stays a plain close, as it always was.
  const snapshot = JSON.stringify([
    cloneDomains, cloneCertMode, cloneCertificateId, cloneCertProvider, cloneDnsProviderId, cloneForwardScheme,
    cloneForwardHost, cloneForwardPort, cloneContainerName, cloneContainerNetwork, cloneStreamListenHost, cloneStreamListenPort,
  ])
  const initialSnapshot = useRef(snapshot)
  const askingDiscardRef = useRef(false)
  const requestClose = async () => {
    // The docker picker sits on top and owns Esc; issuance cannot be left half way.
    if (dockerSelectorOpen || certCreating || askingDiscardRef.current) return
    if (!certSuccess && snapshot !== initialSnapshot.current) {
      askingDiscardRef.current = true
      const discard = await confirm({ title: t('form.discardConfirm'), confirmLabel: t('form.discard'), tone: 'danger' })
      setTimeout(() => {
        askingDiscardRef.current = false
      }, 0)
      if (!discard) return
    }
    onClose()
  }

  const handleDockerSelect = (host: string, port: number, containerName: string, containerNetwork: string) => {
    setCloneForwardHost(host)
    setCloneForwardPort(port.toString())
    setCloneContainerName(containerName)
    setCloneContainerNetwork(containerNetwork || '')
  }

  const domainList = cloneDomains.split(/[\s,]+/).map((d) => d.trim()).filter((d) => d)

  const confirmClone = () => {
    if (!cloneDomains.trim()) return
    const domainNames = domainList
    if (domainNames.length === 0) return
    const forwardPort = parseInt(cloneForwardPort, 10)

    let certificateId: string | undefined
    let certProvider: string | undefined
    let dnsProviderId: string | undefined
    const isCreatingCert = !isStream && cloneCertMode === 'create'

    if (isStream) {
      certificateId = undefined
    } else if (cloneCertMode === 'select') {
      certificateId = cloneCertificateId || undefined
    } else {
      certProvider = cloneCertProvider
      if (cloneCertProvider === 'letsencrypt' && cloneDnsProviderId) {
        dnsProviderId = cloneDnsProviderId
      }
    }

    onClone({
      domainNames,
      certificateId,
      certProvider,
      dnsProviderId,
      forwardScheme: cloneForwardScheme,
      forwardHost: cloneForwardHost,
      forwardPort: isNaN(forwardPort) ? host.forward_port : forwardPort,
      forwardContainerName: cloneContainerName || undefined,
      forwardContainerNetwork: cloneContainerNetwork || undefined,
      streamListenHost: isStream ? cloneStreamListenHost : undefined,
      streamListenPort: isStream ? parseInt(cloneStreamListenPort, 10) || host.stream_listen_port : undefined,
      streamProtocol: isStream ? cloneForwardScheme : undefined,
      isCreatingCert,
    })
  }

  return (
    <>
      <ModalShell
        isOpen
        onClose={requestClose}
        closeOnBackdrop={false}
        labelledById={titleId}
        panelClassName="max-w-lg"
        bodyScroll
      >
        <ModalHeader
          titleId={titleId}
          title={t('actions.cloneTitle')}
          subtitle={`${t('actions.cloneSource')}: ${host.domain_names[0]}`}
          onClose={requestClose}
          closeLabel={t('common:buttons.close')}
        />
        <ModalBody variant="surface">
          <Field label={t('actions.cloneDomains')} hint={t('actions.cloneDomainsHelp')}>
            <Input
              value={cloneDomains}
              onChange={(e) => setCloneDomains(e.target.value)}
              placeholder={t('actions.cloneDomainsPlaceholder')}
            />
          </Field>

          <div className="grid grid-cols-[6rem_minmax(0,1fr)] gap-3 sm:grid-cols-[6.5rem_minmax(0,1fr)_6.5rem]">
            <Field label={t('actions.cloneForwardScheme')}>
              <Select value={cloneForwardScheme} onChange={(e) => setCloneForwardScheme(e.target.value)}>
                {isStream ? (
                  <>
                    <option value="tcp">tcp</option>
                    <option value="udp">udp</option>
                  </>
                ) : (
                  <>
                    <option value="http">http</option>
                    <option value="https">https</option>
                  </>
                )}
              </Select>
            </Field>
            <Field label={t('actions.cloneForwardHost')}>
              <Input
                value={cloneForwardHost}
                onChange={(e) => {
                  setCloneForwardHost(e.target.value)
                  setCloneContainerName('')
                  setCloneContainerNetwork('')
                }}
                placeholder={host.forward_host}
              />
            </Field>
            <Field label={t('actions.cloneForwardPort')}>
              <Input
                type="number"
                value={cloneForwardPort}
                onChange={(e) => setCloneForwardPort(e.target.value)}
                placeholder={String(host.forward_port)}
                className="tabular-nums"
              />
            </Field>
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <Button size="sm" leadingIcon={<IconBox />} onClick={() => setDockerSelectorOpen(true)}>
              {t('actions.cloneBrowseDocker')}
            </Button>
            {cloneContainerName && (
              <p className="min-w-0 text-caption break-all text-fg-subtle">
                {t('actions.cloneSelectedContainer')}: <span className="font-mono">{cloneContainerName}</span>
                {cloneContainerNetwork ? ` (${cloneContainerNetwork})` : ''}
              </p>
            )}
          </div>

          {isStream && (
            <div className="grid grid-cols-2 gap-3">
              <Field label={t('form.basic.streamListenHost')}>
                <Input
                  value={cloneStreamListenHost}
                  onChange={(e) => setCloneStreamListenHost(e.target.value)}
                  placeholder="0.0.0.0"
                />
              </Field>
              <Field label={t('form.basic.streamListenPort')}>
                <Input
                  type="number"
                  value={cloneStreamListenPort}
                  onChange={(e) => setCloneStreamListenPort(e.target.value)}
                  placeholder={String(host.stream_listen_port || '')}
                  className="tabular-nums"
                />
              </Field>
            </div>
          )}

          {/* SSL certificate: reuse one or issue a new one for the clone. */}
          {!isStream && (
            <div className="flex flex-col gap-3 border-t border-subtle pt-4">
              <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
                <span id={certLabelId} className="text-label text-fg-muted">
                  {t('actions.cloneCertificate')}
                </span>
                <SegmentedControl
                  size="sm"
                  aria-labelledby={certLabelId}
                  value={cloneCertMode}
                  onChange={setCloneCertMode}
                  options={[
                    { value: 'select', label: t('actions.cloneCertExisting') },
                    { value: 'create', label: t('actions.cloneCertCreate') },
                  ]}
                />
              </div>

              {cloneCertMode === 'select' ? (
                <Field hint={t('actions.cloneCertificateHelp')}>
                  <Select
                    aria-labelledby={certLabelId}
                    value={cloneCertificateId}
                    onChange={(e) => setCloneCertificateId(e.target.value)}
                  >
                    <option value="">{t('actions.cloneCertNone')}</option>
                    {host.certificate_id && <option value={host.certificate_id}>{t('actions.cloneCertSame')}</option>}
                    {certificatesData?.data
                      ?.filter((cert) => cert.status === 'issued' && cert.id !== host.certificate_id)
                      .map((cert) => (
                        <option key={cert.id} value={cert.id}>
                          {cert.domain_names.join(', ')} ({cert.provider})
                        </option>
                      ))}
                  </Select>
                </Field>
              ) : (
                <div className="flex flex-col gap-4">
                  <div className="flex flex-col gap-1.5">
                    <span id={providerLabelId} className="text-label text-fg-muted">
                      {t('actions.cloneCertProviderLabel')}
                    </span>
                    <div role="radiogroup" aria-labelledby={providerLabelId} className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      <RadioCard
                        name={`${titleId}-provider`}
                        checked={cloneCertProvider === 'letsencrypt'}
                        onChange={() => setCloneCertProvider('letsencrypt')}
                        title="Let's Encrypt"
                        description={t('actions.cloneCertLetsEncryptDesc')}
                      />
                      <RadioCard
                        name={`${titleId}-provider`}
                        checked={cloneCertProvider === 'selfsigned'}
                        onChange={() => setCloneCertProvider('selfsigned')}
                        title="Self-Signed"
                        description={t('actions.cloneCertSelfSignedDesc')}
                      />
                    </div>
                  </div>

                  <div className="flex flex-col gap-1.5">
                    <span className="text-label text-fg-muted">{t('actions.cloneCertDomains')}</span>
                    <div className="flex flex-wrap gap-1.5">
                      {domainList.length > 0 ? (
                        domainList.map((domain, i) => (
                          <Badge key={`${i}-${domain}`} className="max-w-full">
                            <span className="truncate">{domain}</span>
                          </Badge>
                        ))
                      ) : (
                        <span className="text-caption text-fg-subtle">{t('actions.cloneCertDomainsEmpty')}</span>
                      )}
                    </div>
                  </div>

                  {cloneCertProvider === 'letsencrypt' && (
                    <Field label={t('actions.cloneCertDnsProvider')} hint={t('actions.cloneCertDnsProviderHelp')}>
                      <Select value={cloneDnsProviderId} onChange={(e) => setCloneDnsProviderId(e.target.value)}>
                        <option value="">{t('actions.cloneCertHttpChallenge')}</option>
                        {dnsProvidersData?.data
                          ?.filter(canIssueCertificate)
                          .map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name} ({p.provider_type})
                            </option>
                          ))}
                      </Select>
                    </Field>
                  )}

                  <Notice tone="info">
                    {cloneCertProvider === 'letsencrypt'
                      ? t('actions.cloneCertLetsEncryptInfo')
                      : t('actions.cloneCertSelfSignedInfo')}
                  </Notice>
                </div>
              )}
            </div>
          )}

          {isError && !certCreating && (
            <Notice role="alert" tone="danger">
              {error?.message || t('actions.cloneError')}
            </Notice>
          )}

          {/* Certificate issuance progress */}
          {certCreating && (
            <div role="status" className="flex flex-col gap-2">
              <div className="flex items-center justify-between gap-3 text-sm">
                <span className="text-fg-muted">{certProgress}</span>
                <span className="text-fg-subtle tabular-nums">{certElapsedTime}s</span>
              </div>
              <div aria-hidden="true" className="h-2 w-full overflow-hidden rounded-full bg-chip">
                <div
                  className="h-2 rounded-full bg-accent transition-[width] duration-1000 ease-out motion-safe:animate-pulse"
                  style={{ width: `${Math.min((certElapsedTime / 60) * 100, 95)}%` }}
                />
              </div>
            </div>
          )}

          {certError && (
            <Notice role="alert" tone="danger">
              <p className="font-semibold">{t('actions.cloneCertFailed')}</p>
              <p className="mt-0.5 text-caption break-words">{certError}</p>
            </Notice>
          )}

          {certSuccess && (
            <Notice role="status" tone="success">
              <span className="font-semibold">{t('actions.cloneCertSuccess')}</span>
            </Notice>
          )}
        </ModalBody>
        <ModalFooter>
          <Button onClick={onClose} disabled={certCreating}>
            {certSuccess ? t('common:buttons.close') : t('common:buttons.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={confirmClone}
            loading={isPending || certCreating}
            disabled={certSuccess || !cloneDomains.trim()}
          >
            {isPending || certCreating ? t('common:status.processing') : t('actions.clone')}
          </Button>
        </ModalFooter>
      </ModalShell>
      {/* Outside the panel: the panel's scale transition would pin a fixed overlay inside it. */}
      <DockerContainerSelector
        isOpen={dockerSelectorOpen}
        onClose={() => setDockerSelectorOpen(false)}
        onSelect={handleDockerSelect}
      />
    </>
  )
}
