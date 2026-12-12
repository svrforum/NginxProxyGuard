import { useState, useEffect, useCallback, useId } from 'react'
import { createPortal } from 'react-dom'
import { useTranslation } from 'react-i18next'
import { fetchDockerContainers, type DockerContainerInfo } from '../../api/docker'
import {
  Badge,
  Button,
  EmptyState,
  IconBox,
  IconButton,
  IconChevronRight,
  IconRefresh,
  ModalBody,
  ModalHeader,
  ModalShell,
  SearchInput,
  Section,
  Spinner,
} from '../ui'

interface DockerContainerSelectorProps {
  isOpen: boolean
  onClose: () => void
  onSelect: (host: string, port: number, containerName: string, containerNetwork: string) => void
}

export function DockerContainerSelector({ isOpen, onClose, onSelect }: DockerContainerSelectorProps) {
  const { t } = useTranslation('proxyHost')
  const [containers, setContainers] = useState<DockerContainerInfo[]>([])
  const [loading, setLoading] = useState(false)
  const [failed, setFailed] = useState(false)
  const [search, setSearch] = useState('')

  // Stable, so the effect below runs when the selector opens and not on every
  // render. The message is picked when rendering, so it follows the language.
  const loadContainers = useCallback(async () => {
    setLoading(true)
    setFailed(false)
    try {
      const data = await fetchDockerContainers()
      setContainers(data)
    } catch {
      setFailed(true)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (isOpen) {
      loadContainers()
    }
  }, [isOpen, loadContainers])

  const titleId = useId()

  const filtered = containers.filter(c =>
    c.name.toLowerCase().includes(search.toLowerCase()) ||
    c.image.toLowerCase().includes(search.toLowerCase())
  )

  const handleSelect = (container: DockerContainerInfo, networkIP: string, port?: number, networkName?: string) => {
    onSelect(networkIP, port || 80, container.name, networkName || '')
    onClose()
  }

  // Portaled to <body>: opened from inside another dialog (the host form, the
  // auth provider form), whose animated panel would otherwise clip it.
  return createPortal(
    <ModalShell isOpen={isOpen} onClose={onClose} labelledById={titleId} bodyScroll panelClassName="max-w-2xl">
      <ModalHeader
        titleId={titleId}
        title={t('dockerSelector.title')}
        subtitle={t('dockerSelector.description')}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      >
        <IconButton
          variant="ghost"
          icon={<IconRefresh />}
          onClick={loadContainers}
          loading={loading}
          aria-label={t('dockerSelector.refresh')}
          title={t('dockerSelector.refresh')}
        />
      </ModalHeader>

      <div className="shrink-0 px-6 pb-3">
        <SearchInput
          value={search}
          onChange={e => setSearch(e.target.value)}
          placeholder={t('dockerSelector.search')}
          aria-label={t('dockerSelector.search')}
        />
      </div>

      <ModalBody>
        {loading && (
          <div className="flex items-center justify-center gap-2 py-12 text-fg-subtle">
            <Spinner size={18} />
            {t('dockerSelector.loading')}
          </div>
        )}

        {failed && (
          <EmptyState
            title={<span className="text-danger">{t('dockerSelector.error')}</span>}
            action={<Button size="sm" onClick={loadContainers}>{t('dockerSelector.refresh')}</Button>}
          />
        )}

        {!loading && !failed && filtered.length === 0 && (
          <EmptyState icon={<IconBox />} title={t('dockerSelector.empty')} description={t('dockerSelector.emptyDescription')} />
        )}

        {!loading && !failed && filtered.map(container => (
          <ContainerCard key={container.name} container={container} onSelect={handleSelect} />
        ))}
      </ModalBody>
    </ModalShell>,
    document.body,
  )
}

function ContainerCard({
  container,
  onSelect,
}: {
  container: DockerContainerInfo
  onSelect: (container: DockerContainerInfo, ip: string, port?: number, networkName?: string) => void
}) {
  const { t } = useTranslation('proxyHost')

  const networks = container.networks || []
  const ports = container.ports || []

  // Truncate image name for display
  const shortImage = container.image.includes('/')
    ? container.image.split('/').slice(-1)[0]
    : container.image
  const displayImage = shortImage.length > 40 ? shortImage.substring(0, 37) + '...' : shortImage

  return (
    <Section className="gap-3 py-4">
      {/* Container name + image */}
      <div className="flex min-w-0 items-center justify-between gap-3">
        <span className="inline-flex min-w-0 items-center gap-2">
          <span aria-hidden="true" className="size-2 shrink-0 rounded-full bg-success" />
          <span className="truncate text-[0.9375rem] font-semibold text-fg" title={container.name}>{container.name}</span>
        </span>
        <span className="shrink-0 text-caption text-fg-subtle" title={container.image}>
          {displayImage}
        </span>
      </div>

      {/* Networks with select buttons */}
      {networks.map(net => (
        <div key={net.name} className="flex flex-col gap-2 rounded-control bg-well px-3 py-2.5">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <Badge>{net.name}</Badge>
            <code className="font-mono text-[0.8125rem] font-semibold text-fg">{net.ip_address}</code>
          </div>
          <div className="flex flex-wrap gap-2">
            {ports.length > 0 ? (
              ports.filter(p => p.protocol === 'tcp').map(p => (
                <Button
                  key={p.container_port}
                  size="sm"
                  trailingIcon={<IconChevronRight />}
                  onClick={() => onSelect(container, net.ip_address, p.container_port, net.name)}
                  className="font-mono"
                >
                  {net.ip_address}:{p.container_port}
                </Button>
              ))
            ) : (
              <Button
                size="sm"
                trailingIcon={<IconChevronRight />}
                onClick={() => onSelect(container, net.ip_address, undefined, net.name)}
              >
                {t('dockerSelector.select')} ({net.ip_address})
              </Button>
            )}
          </div>
        </div>
      ))}
    </Section>
  )
}
