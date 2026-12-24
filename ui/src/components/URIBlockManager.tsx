import { useId, useState, useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  listAllURIBlocks,
  updateURIBlock,
  deleteURIBlock,
  type URIBlockWithHost,
  getGlobalURIBlock,
  updateGlobalURIBlock,
  confirmGlobalURIBlockDNS,
  type GlobalURIBlock
} from '../api/security'
import { ALL_PROXY_HOSTS_KEY, fetchAllProxyHosts } from './waf-settings/allProxyHosts'
import { api } from '../api/client'
import { usePermissions } from '../hooks/usePermissions'
import { useDiscardGuard } from '../hooks/useDiscardGuard'
import { dnsNeedsPolling } from './common/dns/dnsName'
import { DNS_POLL_MS, dnsConfigKey, dnsNamesErrorsOf, type DnsNamesError } from './common/dns/dnsListField'
import type { URIBlockRule, URIMatchType } from '../types/security'
import type { ProxyHost } from '../types/proxy-host'
import { HostDetailModal } from './uri-block/HostDetailModal'
import { GlobalTab } from './uri-block/GlobalTab'
import { RulesTab } from './uri-block/RulesTab'
import { HistoryTab, type URIBlockHistoryEntry } from './uri-block/HistoryTab'
import {
  Button,
  ErrorBanner,
  Field,
  IconLock,
  IconPlus,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalShell,
  PageHeader,
  Select,
  Skeleton,
  StatCard,
  Tab,
  Tabs,
  useConfirm,
} from './ui'
import { UnsavedGuard } from './shell/UnsavedGuard'

const HISTORY_PER_PAGE = 50

export function URIBlockManager() {
  const { t } = useTranslation(['waf', 'common'])
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const newHostTitleId = useId()
  // The global URI block's PUT and its confirm route need waf:write (#320).
  const { can, isLoading: permissionsLoading } = usePermissions()
  const [activeTab, setActiveTab] = useState<'global' | 'rules' | 'history'>('global')
  const [hostFilter, setHostFilter] = useState<string>('all')

  // Host detail modal state
  const [editingBlock, setEditingBlock] = useState<URIBlockWithHost | null>(null)

  // New host modal
  const [showNewHostModal, setShowNewHostModal] = useState(false)
  const [selectedNewHostId, setSelectedNewHostId] = useState('')
  // The host just added: its dialog opens once the refetched list carries it.
  const [openWhenListed, setOpenWhenListed] = useState<string | null>(null)
  const [historyPage, setHistoryPage] = useState(1)
  // A failed delete used to come back as a browser alert.
  const [actionError, setActionError] = useState<string | null>(null)

  // Global URI block state
  const [globalPattern, setGlobalPattern] = useState('')
  const [globalMatchType, setGlobalMatchType] = useState<URIMatchType>('prefix')
  const [globalDescription, setGlobalDescription] = useState('')
  const [showGlobalAddForm, setShowGlobalAddForm] = useState(false)

  // Pending changes state for global block
  const [pendingGlobalEnabled, setPendingGlobalEnabled] = useState<boolean | null>(null)
  const [pendingGlobalAllowPrivate, setPendingGlobalAllowPrivate] = useState<boolean | null>(null)
  const [pendingGlobalExceptionIPs, setPendingGlobalExceptionIPs] = useState<string[] | null>(null)
  const [pendingGlobalRules, setPendingGlobalRules] = useState<GlobalURIBlock['rules'] | null>(null)
  const [pendingGlobalExceptionHostnames, setPendingGlobalExceptionHostnames] = useState<string[] | null>(null)
  const [globalSaveMessage, setGlobalSaveMessage] = useState<{ type: 'success' | 'error'; message: string } | null>(null)
  const [globalNameErrors, setGlobalNameErrors] = useState<DnsNamesError[]>([])

  // Global URI block query. Both lists poll faster only while an exception
  // domain waits for its answer or for nginx (#320).
  const { data: globalBlock, isLoading: globalLoading } = useQuery({
    queryKey: ['global-uri-block'],
    queryFn: getGlobalURIBlock,
    refetchInterval: (query) =>
      dnsNeedsPolling(query.state.data?.exception_hostname_status ?? []) ? DNS_POLL_MS : 60000,
  })

  const { data: blocks = [], isLoading, error, refetch } = useQuery({
    queryKey: ['uri-blocks'],
    queryFn: listAllURIBlocks,
    refetchInterval: (query) =>
      dnsNeedsPolling((query.state.data ?? []).flatMap((b) => b.exception_hostname_status ?? [])) ? DNS_POLL_MS : 60000,
  })

  // Fetch all proxy hosts for new host selection
  const { data: proxyHostsData } = useQuery({
    queryKey: ALL_PROXY_HOSTS_KEY,
    queryFn: fetchAllProxyHosts,
    enabled: !permissionsLoading && can('proxy:read'),
  })

  // Fetch URI block history from audit logs
  // The audit log pages with limit/offset; all of it is reachable now, not only the latest 100.
  const { data: historyData, isLoading: historyLoading, error: historyError, refetch: refetchHistory } = useQuery({
    queryKey: ['uri-block-history', historyPage],
    queryFn: async () => {
      const response = await api.get<{ logs: URIBlockHistoryEntry[]; total: number }>(
        `/api/v1/audit-logs?resource_type=uri_block&limit=${HISTORY_PER_PAGE}&offset=${(historyPage - 1) * HISTORY_PER_PAGE}`
      )
      return { logs: response.logs || [], total: response.total || 0 }
    },
    enabled: activeTab === 'history',
    refetchInterval: 60000,
  })

  // Update editing state when block data changes, and open a just-added host
  // once the list carries it (a timer used to look in the list from before the add).
  useEffect(() => {
    if (openWhenListed) {
      const added = blocks.find(b => b.proxy_host_id === openWhenListed)
      if (added) {
        setOpenWhenListed(null)
        setEditingBlock(added)
        return
      }
    }
    if (editingBlock) {
      const updated = blocks.find(b => b.proxy_host_id === editingBlock.proxy_host_id)
      if (updated) {
        setEditingBlock(updated)
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [blocks])

  // Reset pending state when globalBlock data loads or changes. A refetch that
  // only moves the exception domains' state (#320) keeps the unsaved edits.
  const globalBlockKey = useRef<string | null>(null)
  useEffect(() => {
    if (!globalBlock) return
    const key = dnsConfigKey(globalBlock)
    if (key === globalBlockKey.current) return
    globalBlockKey.current = key
    setPendingGlobalEnabled(null)
    setPendingGlobalAllowPrivate(null)
    setPendingGlobalExceptionIPs(null)
    setPendingGlobalRules(null)
    setPendingGlobalExceptionHostnames(null)
  }, [globalBlock])

  // Computed values for global block (show pending if exists, otherwise original)
  const effectiveGlobalEnabled = pendingGlobalEnabled !== null ? pendingGlobalEnabled : (globalBlock?.enabled ?? false)
  const effectiveGlobalAllowPrivate = pendingGlobalAllowPrivate !== null ? pendingGlobalAllowPrivate : (globalBlock?.allow_private_ips ?? true)
  const effectiveGlobalExceptionIPs = pendingGlobalExceptionIPs !== null ? pendingGlobalExceptionIPs : (globalBlock?.exception_ips ?? [])
  const effectiveGlobalRules = pendingGlobalRules !== null ? pendingGlobalRules : (globalBlock?.rules ?? [])
  const effectiveGlobalExceptionHostnames = pendingGlobalExceptionHostnames ?? globalBlock?.exception_hostnames ?? []

  // Check if there are pending changes
  const hasGlobalPendingChanges = pendingGlobalEnabled !== null ||
    pendingGlobalAllowPrivate !== null ||
    pendingGlobalExceptionIPs !== null ||
    pendingGlobalRules !== null ||
    pendingGlobalExceptionHostnames !== null

  // Get unique hosts for filter
  const hosts = [...new Set(blocks.map(b => b.domain_names[0]))].sort()

  // Filter blocks
  const filteredBlocks = hostFilter === 'all'
    ? blocks
    : blocks.filter(b => b.domain_names[0] === hostFilter)

  // Count total rules — include global rules (when enabled) so the stat
  // reflects everything actually being enforced, not just per-host rules.
  const globalRulesCount = effectiveGlobalEnabled
    ? effectiveGlobalRules.filter((r) => r.enabled).length
    : 0
  const perHostRulesCount = blocks.reduce(
    (acc, b) => acc + b.rules.filter((r) => r.enabled).length,
    0,
  )
  const totalRules = globalRulesCount + perHostRulesCount
  const totalHosts = blocks.length

  // Get hosts without URI blocks
  const proxyHosts = proxyHostsData ?? []
  const hostsWithBlocks = new Set(blocks.map(b => b.proxy_host_id))
  const hostsWithoutBlocks = proxyHosts.filter((h: ProxyHost) => !hostsWithBlocks.has(h.id))

  const updateMutation = useMutation({
    mutationFn: async ({ proxyHostId, data }: { proxyHostId: string; data: { enabled: boolean; rules: URIBlockRule[]; exception_ips: string[]; allow_private_ips: boolean } }) => {
      return updateURIBlock(proxyHostId, data)
    },
    onMutate: () => setActionError(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['uri-blocks'] })
    },
    onError: (error) => setActionError(error instanceof Error ? error.message : String(error)),
  })

  // Global URI block mutations
  const updateGlobalMutation = useMutation({
    mutationFn: async (data: Partial<GlobalURIBlock>) => {
      return updateGlobalURIBlock(data)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['global-uri-block'] })
      queryClient.invalidateQueries({ queryKey: ['uri-block-history'] })
    },
  })

  // Delete URI block mutation
  const deleteURIBlockMutation = useMutation({
    mutationFn: async (proxyHostId: string) => {
      return deleteURIBlock(proxyHostId)
    },
    onMutate: () => setActionError(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['uri-blocks'] })
      queryClient.invalidateQueries({ queryKey: ['uri-block-history'] })
      closeHostModal()
    },
    onError: (error) => setActionError(error instanceof Error ? error.message : String(error)),
  })

  const handleDeleteBlock = async (block: URIBlockWithHost) => {
    const ok = await confirm({
      title: t('uriBlock.confirmDeleteHost', { host: block.domain_names[0] }),
      confirmLabel: t('common:buttons.delete'),
      tone: 'danger',
    })
    if (ok) deleteURIBlockMutation.mutate(block.proxy_host_id)
  }

  const openHostModal = (block: URIBlockWithHost) => {
    setEditingBlock(block)
  }

  const closeHostModal = () => {
    setEditingBlock(null)
  }

  const handleToggleEnabled = (block: URIBlockWithHost) => {
    updateMutation.mutate({
      proxyHostId: block.proxy_host_id,
      data: {
        enabled: !block.enabled,
        rules: block.rules,
        exception_ips: block.exception_ips,
        allow_private_ips: block.allow_private_ips,
      },
    })
  }

  const handleCreateNewHost = () => {
    if (!selectedNewHostId) return
    updateMutation.mutate({
      proxyHostId: selectedNewHostId,
      data: {
        enabled: true,
        rules: [],
        exception_ips: [],
        allow_private_ips: true,
      },
    }, {
      onSuccess: () => {
        setShowNewHostModal(false)
        setOpenWhenListed(selectedNewHostId)
        setSelectedNewHostId('')
      }
    })
  }

  // Save global changes
  const handleSaveGlobalChanges = async () => {
    const req: Partial<GlobalURIBlock> = {
      enabled: effectiveGlobalEnabled,
      rules: effectiveGlobalRules,
      exception_ips: effectiveGlobalExceptionIPs,
      allow_private_ips: effectiveGlobalAllowPrivate,
    }
    // The domains go only when edited: left out, the stored ones stay (#320).
    const sentNames = pendingGlobalExceptionHostnames
    if (sentNames !== null) req.exception_hostnames = sentNames
    try {
      await updateGlobalMutation.mutateAsync(req)
      setPendingGlobalEnabled(null)
      setPendingGlobalAllowPrivate(null)
      setPendingGlobalExceptionIPs(null)
      setPendingGlobalRules(null)
      setPendingGlobalExceptionHostnames(null)
      setGlobalNameErrors([])
      const hostCount = proxyHosts.length
      setGlobalSaveMessage({
        type: 'success',
        message: t('uriBlock.global.saveSuccess', { count: hostCount }),
      })
      setTimeout(() => setGlobalSaveMessage(null), 5000)
    } catch (err) {
      // A refused domain is marked on its chip (#320).
      setGlobalNameErrors(dnsNamesErrorsOf(err, 'exception_hostnames', sentNames))
      // The server's reason names the refused entry, such as a rule's allowed IP (#343).
      const reason = err instanceof Error && err.message ? `: ${err.message}` : ''
      setGlobalSaveMessage({
        type: 'error',
        message: t('uriBlock.global.saveFailed') + reason,
      })
      setTimeout(() => setGlobalSaveMessage(null), 5000)
    }
  }

  // Discard global changes
  const handleDiscardGlobalChanges = () => {
    setPendingGlobalEnabled(null)
    setPendingGlobalAllowPrivate(null)
    setPendingGlobalExceptionIPs(null)
    setPendingGlobalRules(null)
    setPendingGlobalExceptionHostnames(null)
    setGlobalNameErrors([])
  }

  const closeNewHostModal = () => {
    setShowNewHostModal(false)
    setSelectedNewHostId('')
  }

  // Esc and × ask before dropping a picked host; Cancel stays a plain close.
  const requestCloseNewHost = useDiscardGuard(
    selectedNewHostId,
    closeNewHostModal,
    { title: t('uriBlock.discardConfirm'), confirmLabel: t('uriBlock.discard') },
    updateMutation.isPending,
  )

  const activeHosts = blocks.filter(b => b.enabled && b.host_enabled).length
  // Adding a host writes that host's URI block (proxy:write); the history is
  // the audit log (audit:read). A viewer has neither. (#222)
  const canHostWrite = can('proxy:write')
  const canReadHistory = can('audit:read')
  const canAddHost = hostsWithoutBlocks.length > 0 && canHostWrite

  return (
    <div className="flex flex-col gap-4">
      <UnsavedGuard when={hasGlobalPendingChanges} />
      <PageHeader
        title={t('navigation:sidebar.items.uriBlocks')}
        description={t('uriBlock.subtitle')}
        actions={
          <Button
            variant="primary"
            leadingIcon={<IconPlus />}
            onClick={() => setShowNewHostModal(true)}
            disabled={!canAddHost}
            title={
              !canHostWrite
                ? t('common:noPermission')
                : canAddHost
                  ? undefined
                  : t('uriBlock.newHostModal.noAvailableHosts')
            }
          >
            {t('uriBlock.addHost')}
          </Button>
        }
      />

      {isLoading ? (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4" aria-hidden="true">
          {Array.from({ length: 4 }, (_, i) => (
            <Skeleton key={i} className="h-[100px] rounded-card" />
          ))}
        </div>
      ) : error ? (
        <ErrorBanner title={t('common:messages.loadingError')} detail={(error as Error).message} onRetry={() => refetch()} />
      ) : (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <StatCard label={t('uriBlock.stats.totalHosts')} value={totalHosts} />
          <StatCard label={t('uriBlock.stats.totalRules')} value={totalRules} />
          <StatCard label={t('uriBlock.stats.activeHosts')} value={activeHosts} />
          <StatCard label={t('uriBlock.stats.disabledHosts')} value={totalHosts - activeHosts} />
        </div>
      )}

      {actionError && (
        <ErrorBanner title={t('common:messages.saveFailed')} detail={actionError} onDismiss={() => setActionError(null)} />
      )}

      <Tabs aria-label={t('navigation:sidebar.items.uriBlocks')}>
        <Tab selected={activeTab === 'global'} onClick={() => setActiveTab('global')}>
          {t('uriBlock.tabs.global')}
        </Tab>
        <Tab selected={activeTab === 'rules'} onClick={() => setActiveTab('rules')}>
          {t('uriBlock.tabs.rules')}
        </Tab>
        <Tab
          selected={activeTab === 'history'}
          onClick={() => setActiveTab('history')}
          disabled={!canReadHistory}
          title={canReadHistory ? undefined : t('common:noPermission')}
          icon={canReadHistory ? undefined : <IconLock />}
        >
          {t('uriBlock.tabs.history')}
        </Tab>
      </Tabs>

      {activeTab === 'global' && (
        <GlobalTab
          globalLoading={globalLoading}
          globalSaveMessage={globalSaveMessage}
          hasGlobalPendingChanges={hasGlobalPendingChanges}
          effectiveGlobalEnabled={effectiveGlobalEnabled}
          effectiveGlobalAllowPrivate={effectiveGlobalAllowPrivate}
          effectiveGlobalExceptionIPs={effectiveGlobalExceptionIPs}
          effectiveGlobalRules={effectiveGlobalRules}
          updateGlobalIsPending={updateGlobalMutation.isPending}
          showGlobalAddForm={showGlobalAddForm}
          setShowGlobalAddForm={setShowGlobalAddForm}
          globalPattern={globalPattern}
          setGlobalPattern={setGlobalPattern}
          globalMatchType={globalMatchType}
          setGlobalMatchType={setGlobalMatchType}
          globalDescription={globalDescription}
          setGlobalDescription={setGlobalDescription}
          setPendingGlobalEnabled={setPendingGlobalEnabled}
          setPendingGlobalAllowPrivate={setPendingGlobalAllowPrivate}
          setPendingGlobalExceptionIPs={setPendingGlobalExceptionIPs}
          setPendingGlobalRules={setPendingGlobalRules}
          globalExceptionHostnames={effectiveGlobalExceptionHostnames}
          setPendingGlobalExceptionHostnames={setPendingGlobalExceptionHostnames}
          globalDomains={{
            statuses: globalBlock?.exception_hostname_status,
            canWrite: can('waf:write'),
            onConfirm: confirmGlobalURIBlockDNS,
            onRefetch: () => queryClient.invalidateQueries({ queryKey: ['global-uri-block'] }),
            errors: globalNameErrors,
          }}
          handleSaveGlobalChanges={handleSaveGlobalChanges}
          handleDiscardGlobalChanges={handleDiscardGlobalChanges}
        />
      )}

      {activeTab === 'rules' && !isLoading && !error && (
        <RulesTab
          hostFilter={hostFilter}
          setHostFilter={setHostFilter}
          hosts={hosts}
          filteredBlocks={filteredBlocks}
          updateIsPending={updateMutation.isPending}
          deleteIsPending={deleteURIBlockMutation.isPending}
          onToggleEnabled={handleToggleEnabled}
          onOpenHostModal={openHostModal}
          onDeleteBlock={handleDeleteBlock}
          onAddHost={canAddHost ? () => setShowNewHostModal(true) : undefined}
        />
      )}

      {activeTab === 'history' && (
        <HistoryTab
          historyLoading={historyLoading}
          historyData={historyData?.logs}
          historyError={historyError as Error | null}
          onRetry={() => refetchHistory()}
          page={historyPage}
          perPage={HISTORY_PER_PAGE}
          total={historyData?.total ?? 0}
          onPageChange={setHistoryPage}
        />
      )}

      {/* Host Detail Modal */}
      {editingBlock && (
        <HostDetailModal
          block={editingBlock}
          proxyHostsCount={proxyHosts.length}
          onClose={closeHostModal}
        />
      )}

      <ModalShell
        isOpen={showNewHostModal}
        onClose={requestCloseNewHost}
        closeOnBackdrop={false}
        labelledById={newHostTitleId}
        panelClassName="max-w-md"
      >
        <ModalHeader
          titleId={newHostTitleId}
          title={t('uriBlock.newHostModal.title')}
          onClose={requestCloseNewHost}
          closeLabel={t('common:buttons.close')}
        />
        <ModalBody variant="surface">
          {hostsWithoutBlocks.length === 0 ? (
            <p className="text-sm text-fg-subtle">{t('uriBlock.newHostModal.noAvailableHosts')}</p>
          ) : (
            <Field label={t('uriBlock.newHostModal.selectHost')}>
              <Select value={selectedNewHostId} onChange={(e) => setSelectedNewHostId(e.target.value)}>
                <option value="">{t('uriBlock.modal.selectHostPlaceholder')}</option>
                {hostsWithoutBlocks.map((host: ProxyHost) => (
                  <option key={host.id} value={host.id}>
                    {host.domain_names[0]} {host.domain_names.length > 1 ? `(+${host.domain_names.length - 1})` : ''}
                  </option>
                ))}
              </Select>
            </Field>
          )}
        </ModalBody>
        <ModalFooter>
          <Button onClick={closeNewHostModal}>{t('common:buttons.cancel')}</Button>
          <Button
            variant="primary"
            onClick={handleCreateNewHost}
            disabled={!selectedNewHostId}
            loading={updateMutation.isPending}
          >
            {t('uriBlock.newHostModal.create')}
          </Button>
        </ModalFooter>
      </ModalShell>
    </div>
  )
}
