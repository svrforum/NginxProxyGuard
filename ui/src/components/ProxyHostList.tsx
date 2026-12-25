import { useCallback, useMemo, useRef, useState, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient, keepPreviousData } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { fetchProxyHosts, fetchProxyHostGroups, deleteProxyHost, testProxyHost, updateProxyHost, testProxyHostConfig, toggleProxyHostFavorite } from '../api/proxy-hosts'
import type { ProxyHost, ProxyHostListFilter } from '../types/proxy-host'
import type { ProxyHostTestResult } from '../types/proxy-host'
import type { TabType } from './proxy-host/types'
import { TestResultModal } from './proxy-host-list/TestResultModal'
import { ProxyHostListEmpty, ProxyHostTable, ProxyHostTableSkeleton } from './proxy-host-list/ProxyHostTable'
import { ProxyHostFilters, type SortBy, type SortOrder } from './proxy-host-list/ProxyHostFilters'
import { ProxyHostBulkActions } from './proxy-host-list/ProxyHostBulkActions'
import { ErrorBanner } from './ui'
import { ToggleConfirmDialog } from './proxy-host-list/ToggleConfirmDialog'
import { DDNSRemovalConfirmModal } from './proxy-host/DDNSRemovalConfirmModal'
import { listDNSProviders } from '../api/dns-providers'
import { hostLabel } from './proxy-host-list/hostActionStatus'
import { useHostActionResult } from './proxy-host-list/useHostActionResult'
import { useAccessListNames } from './proxy-host-list/useAccessListNames'
import { HostActionResultNotice } from './proxy-host-list/HostActionResultNotice'
import { usePermissions } from '../hooks/usePermissions'
import { useConfirm } from './ui/useConfirm'
import { limited } from '../utils/limited'

interface ProxyHostListProps {
  onEdit: (host: ProxyHost, tab?: TabType) => void
  onAdd: () => void
  onClone: (host: ProxyHost) => void
}

const withinLimit = limited(4)

interface HealthStatus {
  [hostId: string]: 'checking' | 'online' | 'offline' | 'unknown'
}

export function ProxyHostList({ onEdit, onAdd, onClone }: ProxyHostListProps) {
  const { t } = useTranslation('proxyHost')
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const { can, isLoading: permissionsLoading } = usePermissions()

  const [healthStatus, setHealthStatus] = useState<HealthStatus>({})
  const [testingHost, setTestingHost] = useState<ProxyHost | null>(null)
  const [testResult, setTestResult] = useState<ProxyHostTestResult | null>(null)
  const [testError, setTestError] = useState<string | null>(null)
  const [isTestLoading, setIsTestLoading] = useState(false)
  const [toggleConfirmHost, setToggleConfirmHost] = useState<ProxyHost | null>(null)
  const [deletingHost, setDeletingHost] = useState<ProxyHost | null>(null)
  // Search and filters live in the URL so a reload, a bookmark and back/forward
  // all keep the view the operator was looking at, and other pages can link to
  // one host (?q=).
  const [searchParams, setSearchParams] = useSearchParams()
  const searchQuery = searchParams.get('q') ?? ''  // For actual query (debounced)
  const [searchInput, setSearchInput] = useState(searchQuery)  // For controlled input
  const [currentPage, setCurrentPage] = useState(1)
  const writtenQuery = useRef(searchQuery)
  const seenQuery = useRef(searchQuery)
  const setSearchQuery = useCallback((value: string) => {
    writtenQuery.current = value
    setSearchParams((prev) => {
      const p = new URLSearchParams(prev)
      if (value) p.set('q', value)
      else p.delete('q')
      return p
    }, { replace: true })
    setCurrentPage(1)
  }, [setSearchParams])
  // A failed delete, toggle or favorite used to leave the list unchanged with
  // no word about why. The reason stays above the table until the next try.
  const [actionError, setActionError] = useState<{ title: string; detail: string } | null>(null)

  // Debounce search input
  useEffect(() => {
    // A link or back/forward changed the address: the box follows it. The
    // address follows the box a moment late, which must not undo what was
    // typed meanwhile.
    if (searchQuery !== seenQuery.current) {
      seenQuery.current = searchQuery
      if (searchQuery !== writtenQuery.current) {
        writtenQuery.current = searchQuery
        setSearchInput(searchQuery)
        setCurrentPage(1)
        return
      }
    }
    if (searchInput === writtenQuery.current) return
    const timer = setTimeout(() => setSearchQuery(searchInput), 300)
    return () => clearTimeout(timer)
  }, [searchInput, searchQuery, setSearchQuery])
  const [perPage, setPerPage] = useState<number>(() => {
    const saved = localStorage.getItem('proxyHostPerPage')
    return saved ? parseInt(saved, 10) : 20
  })
  const [sortBy, setSortBy] = useState<SortBy>(() => {
    const saved = localStorage.getItem('proxyHostSortBy')
    return (saved as SortBy) || 'name'
  })
  const [sortOrder, setSortOrder] = useState<SortOrder>(() => {
    const saved = localStorage.getItem('proxyHostSortOrder')
    return (saved as SortOrder) || 'asc'
  })

  const filter = useMemo<ProxyHostListFilter>(() => {
    const tags = searchParams.getAll('tag')
    const enabled = searchParams.get('enabled')
    return {
      tags: tags.length ? tags : undefined,
      domain: searchParams.get('domain') ?? undefined,
      upstream: searchParams.get('upstream') ?? undefined,
      enabled: enabled === null ? undefined : enabled === 'true',
      protection: searchParams.get('protection') ?? undefined,
    }
  }, [searchParams])

  // Rewrites only the filter params, so an unrelated query param survives.
  // Any filter change goes back to page 1 — page 3 of the unfiltered list is
  // almost always empty once a filter narrows the result.
  const setFilter = useCallback((next: ProxyHostListFilter) => {
    const p = new URLSearchParams(searchParams)
    p.delete('tag')
    p.delete('domain')
    p.delete('upstream')
    p.delete('enabled')
    p.delete('protection')
    for (const tag of next.tags ?? []) p.append('tag', tag)
    if (next.domain) p.set('domain', next.domain)
    if (next.upstream) p.set('upstream', next.upstream)
    if (next.enabled !== undefined) p.set('enabled', String(next.enabled))
    if (next.protection) p.set('protection', next.protection)
    setSearchParams(p, { replace: true })
    setCurrentPage(1)
  }, [searchParams, setSearchParams])

  // Stable identity keeps the memoized rows from re-rendering on every parent
  // render; it only changes when the filter itself does.
  const addTagFilter = useCallback((tag: string) => {
    const tags = filter.tags ?? []
    if (!tags.includes(tag)) setFilter({ ...filter, tags: [...tags, tag] })
  }, [filter, setFilter])

  // Buckets behind the filter panel. Shares its key with the form's suggestion
  // list, so both read one cache entry.
  const { data: groups } = useQuery({
    queryKey: ['proxy-host-groups'],
    queryFn: fetchProxyHostGroups,
    staleTime: 30_000,
  })

  // The previous page stays on screen (dimmed) while a search, filter or page
  // change loads: the list no longer blanks out on every keystroke.
  const { data, isLoading, isPlaceholderData, error, refetch } = useQuery({
    queryKey: ['proxy-hosts', currentPage, perPage, searchQuery, sortBy, sortOrder, filter],
    queryFn: () => fetchProxyHosts(currentPage, perPage, searchQuery, sortBy, sortOrder, filter),
    placeholderData: keepPreviousData,
    // A certificate on its way: the row says so until it is there.
    refetchInterval: (query) => (query.state.data?.data?.some((h) => h.https?.state === 'waiting') ? 5000 : false),
  })
  const { result, clearResult, announce, highlightId } = useHostActionResult(data?.data)
  const accessListNames = useAccessListNames(!permissionsLoading && can('access:read'))

  // Only used to tell whether the host's DDNS provider supports deleting a
  // record, so the delete dialog never promises something it cannot do. (#219)
  // The list needs dnsprovider:read; without it the dialog reads the provider
  // as unknown. Not sent while /auth/me loads (usePermissions allows all then).
  const { data: dnsProvidersData } = useQuery({
    // Params belong in the key: the app-wide ['dns-providers'] entry is the
    // default 20-per-page fetch, and sharing that key with a different page
    // size lets whichever component mounts first decide what the other sees.
    queryKey: ['dns-providers', 1, 100],
    queryFn: () => listDNSProviders(1, 100),
    enabled: !permissionsLoading && can('dnsprovider:read'),
  })

  const deleteMutation = useMutation({
    mutationFn: ({ id, ddnsRemoveProvider }: { id: string; ddnsRemoveProvider: boolean; name: string }) =>
      deleteProxyHost(id, ddnsRemoveProvider),
    onMutate: () => setActionError(null),
    onSuccess: (_, { name }) => {
      queryClient.invalidateQueries({ queryKey: ['proxy-hosts'] })
      queryClient.invalidateQueries({ queryKey: ['proxy-host-groups'] })
      announce('deleted', name)
    },
    onError: (err) => setActionError({ title: t('messages.deleteFailed'), detail: (err as Error).message }),
  })

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean; name: string }) =>
      updateProxyHost(id, { enabled }),
    onMutate: () => setActionError(null),
    onSuccess: (_, { enabled, name }) => {
      queryClient.invalidateQueries({ queryKey: ['proxy-hosts'] })
      queryClient.invalidateQueries({ queryKey: ['proxy-host-groups'] })
      announce(enabled ? 'enabled' : 'disabled', name)
    },
    onError: (err) => setActionError({ title: t('list.actionFailed'), detail: (err as Error).message }),
  })

  const favoriteMutation = useMutation({
    mutationFn: toggleProxyHostFavorite,
    onMutate: () => setActionError(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['proxy-hosts'] })
      queryClient.invalidateQueries({ queryKey: ['proxy-host-groups'] })
    },
    onError: (err) => setActionError({ title: t('list.actionFailed'), detail: (err as Error).message }),
  })

  const handleToggle = useCallback((host: ProxyHost) => {
    setToggleConfirmHost(host)
  }, [])

  const confirmToggle = () => {
    if (toggleConfirmHost) {
      toggleMutation.mutate({ id: toggleConfirmHost.id, enabled: !toggleConfirmHost.enabled, name: hostLabel(toggleConfirmHost) })
      setToggleConfirmHost(null)
    }
  }

  const checkHealth = useCallback(async (hostId: string) => {
    setHealthStatus((prev) => ({ ...prev, [hostId]: 'checking' }))
    try {
      const result = await withinLimit(() => testProxyHost(hostId))
      setHealthStatus((prev) => ({
        ...prev,
        [hostId]: result.status === 'ok' ? 'online' : 'offline',
      }))
    } catch {
      setHealthStatus((prev) => ({ ...prev, [hostId]: 'offline' }))
    }
  }, [])

  // Check health status for all hosts on load
  useEffect(() => {
    const hosts = data?.data || []
    hosts.forEach((host) => {
      if (!healthStatus[host.id]) {
        checkHealth(host.id)
      }
    })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data?.data])

  // A host with DDNS on owns live records at the DNS provider; deleting it used
  // to drop them from NPG only and leave the public DNS pointing here. Hosts
  // without DDNS keep the plain confirmation. (#219)
  const handleDelete = useCallback(async (id: string) => {
    const host = data?.data?.find((h) => h.id === id)
    if (host?.ddns_enabled) {
      setDeletingHost(host)
      return
    }
    const title = host?.domain_names?.[0]
      ? t('actions.deleteConfirmNamedTitle', { domain: host.domain_names[0] })
      : t('actions.deleteConfirm')
    // The dialog stays open, its button busy, until the host is gone.
    const name = host ? hostLabel(host) : ''
    await confirm({ title, description: t('actions.deleteWarning'), confirmLabel: t('actions.delete'), tone: 'danger',
      onConfirm: () => deleteMutation.mutateAsync({ id, ddnsRemoveProvider: false, name }) })
  }, [confirm, data?.data, deleteMutation, t])

  const handleTestConfig = useCallback(async (host: ProxyHost) => {
    setTestingHost(host)
    setTestResult(null)
    setTestError(null)
    setIsTestLoading(true)

    try {
      const result = await testProxyHostConfig(host.id)
      setTestResult(result)
    } catch (err) {
      setTestError((err as Error).message)
    } finally {
      setIsTestLoading(false)
    }
  }, [])

  const handleFavorite = useCallback((id: string) => {
    favoriteMutation.mutate(id)
  }, [favoriteMutation])

  const handleRetest = async () => {
    if (!testingHost) return
    handleTestConfig(testingHost)
  }

  // Hosts are now sorted server-side. `data` is null (not []) when nothing
  // matches, which a filter makes a routine state — keep the `|| []`.
  const hosts = data?.data || []

  const hasFilter =
    (filter.tags?.length ?? 0) > 0 || !!filter.domain || !!filter.upstream || filter.enabled !== undefined

  // Handle search input change (debounced via useEffect)
  const handleSearchChange = (value: string) => {
    setSearchInput(value)
  }

  // Clear search
  const handleClearSearch = () => {
    setSearchInput('')
    setSearchQuery('')
  }

  // Handle sort change
  const handleSortChange = (by: SortBy, order: SortOrder) => {
    setSortBy(by)
    setSortOrder(order)
    setCurrentPage(1)
    localStorage.setItem('proxyHostSortBy', by)
    localStorage.setItem('proxyHostSortOrder', order)
  }

  // Handle per page change
  const handlePerPageChange = (value: number) => {
    setPerPage(value)
    setCurrentPage(1)
    localStorage.setItem('proxyHostPerPage', value.toString())
  }

  // Pagination helpers
  const totalPages = data?.total_pages || 1
  const total = data?.total || 0

  const canWrite = can('proxy:write')

  // Header and filters stay mounted while the list loads or fails: swapping
  // the whole page for a spinner used to take the search box away mid-typing.
  let body
  if (isLoading) {
    body = <ProxyHostTableSkeleton />
  } else if (error) {
    body = <ErrorBanner title={t('list.loadFailed')} detail={(error as Error).message} onRetry={() => refetch()} />
  } else if (hosts.length === 0) {
    body = (
      <ProxyHostListEmpty
        query={searchInput}
        hasFilter={hasFilter}
        canAdd={canWrite}
        onClearSearch={handleClearSearch}
        onClearFilter={() => setFilter({})}
        onAdd={onAdd}
      />
    )
  } else {
    body = (
      <ProxyHostTable
        hosts={hosts}
        healthStatus={healthStatus}
        onEdit={onEdit}
        onDelete={handleDelete}
        onToggle={handleToggle}
        onClone={onClone}
        onTestConfig={handleTestConfig}
        onCheckHealth={checkHealth}
        onFavorite={handleFavorite}
        onTagClick={addTagFilter}
        togglePending={toggleMutation.isPending}
        stale={isPlaceholderData}
        highlightId={highlightId}
        accessListNames={accessListNames}
      />
    )
  }

  return (
    <div className="@container flex flex-col gap-4">
      <ProxyHostFilters
        searchInput={searchInput}
        onSearchChange={handleSearchChange}
        onClearSearch={handleClearSearch}
        sortBy={sortBy}
        sortOrder={sortOrder}
        onSortChange={handleSortChange}
        onAdd={onAdd}
        groups={groups}
        filter={filter}
        onFilterChange={setFilter}
        total={data ? total : undefined}
      />

      {actionError && (
        <ErrorBanner title={actionError.title} detail={actionError.detail} onDismiss={() => setActionError(null)} />
      )}

      <HostActionResultNotice result={result} onDismiss={clearResult} />
      {body}

      {!isLoading && !error && (
        <ProxyHostBulkActions
          currentPage={currentPage}
          totalPages={totalPages}
          total={total}
          perPage={perPage}
          onPageChange={setCurrentPage}
          onPerPageChange={handlePerPageChange}
        />
      )}

      {/* Test Result Modal */}
      {testingHost && (
        <TestResultModal
          host={testingHost}
          result={testResult}
          isLoading={isTestLoading}
          error={testError}
          onClose={() => {
            setTestingHost(null)
            setTestResult(null)
            setTestError(null)
          }}
          onRetest={handleRetest}
        />
      )}

      {/* Delete Confirmation Modal — DDNS hosts only (#219) */}
      <DDNSRemovalConfirmModal
        isOpen={!!deletingHost}
        title={t('actions.deleteTitle')}
        message={t('actions.deleteDdnsMessage', { domain: deletingHost?.domain_names?.[0] ?? '' })}
        hostnames={deletingHost?.domain_names ?? []}
        providerCanDelete={dnsProvidersData
          ? dnsProvidersData.data?.find((p) => p.id === deletingHost?.ddns_provider_id)?.provider_type === 'cloudflare'
          : undefined}
        defaultRemoveProvider={false}
        confirmLabel={t('actions.delete')}
        busy={deleteMutation.isPending}
        onCancel={() => setDeletingHost(null)}
        onConfirm={(removeProvider) => {
          if (!deletingHost) return
          deleteMutation.mutateAsync({ id: deletingHost.id, ddnsRemoveProvider: removeProvider, name: hostLabel(deletingHost) })
            .catch(() => undefined).finally(() => setDeletingHost(null))
        }}
      />

      {/* Toggle Confirmation Modal */}
      {toggleConfirmHost && (
        <ToggleConfirmDialog
          host={toggleConfirmHost}
          isPending={toggleMutation.isPending}
          onConfirm={confirmToggle}
          onCancel={() => setToggleConfirmHost(null)}
        />
      )}

    </div>
  )
}
