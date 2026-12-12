import { useEffect, useId, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, useSearchParams } from 'react-router-dom'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { fetchBannedIPs, isUsableBanSearch, unbanIP, unbanIPsBulk, banIP } from '../api/banned-ips'
import type { BannedIP } from '../api/banned-ips'
import { IPLogsModal } from './banned-ip/IPLogsModal'
import { BanHistoryTab } from './banned-ip/BanHistoryTab'
import { BulkActionBar } from './banned-ip/BulkActionBar'
import { AddBanModal } from './banned-ip/AddBanModal'
import { BanTable, BanTableSkeleton } from './banned-ip/BanTable'
import { useUnbanAll } from './banned-ip/useUnbanAll'
import { ALL_PROXY_HOSTS_KEY, fetchAllProxyHosts } from './waf-settings/allProxyHosts'
import { usePermissions } from '../hooks/usePermissions'
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  IconButton,
  IconInfo,
  IconMore,
  IconPlus,
  IconSearch,
  IconShield,
  IconTrash,
  Menu,
  MenuItem,
  PageHeader,
  Pagination,
  SearchInput,
  Select,
  StatCard,
  Tab,
  Tabs,
  useConfirm,
} from './ui'

const PER_PAGE = 50
const EMPTY_BAN = { ip_address: '', reason: '', ban_time: 3600, proxy_host_id: '' }

type BanTab = 'global' | 'hosts' | 'history'

const tabFromURL = (value: string | null): BanTab => (value === 'hosts' || value === 'history' ? value : 'global')

export function BannedIPList() {
  const { t } = useTranslation(['waf', 'common'])
  // A role without waf:write (viewer) reads the bans; every control that would
  // be refused is disabled with the reason. (#222)
  const { can, isLoading: permissionsLoading } = usePermissions()
  const canWrite = can('waf:write')
  const noPermission = canWrite ? undefined : t('common:noPermission')
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const hostFilterId = useId()
  const typeFilterId = useId()
  const [page, setPage] = useState(1)
  // The open detail follows the list, so a duration change shows up in it.
  const [selectedBan, setSelectedBan] = useState<BannedIP | null>(null)
  const [showAddModal, setShowAddModal] = useState(false)
  const [newBan, setNewBan] = useState(EMPTY_BAN)
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [unbanningId, setUnbanningId] = useState<string | null>(null)
  // Unban failures used to leave the list unchanged with no word of why.
  const [actionError, setActionError] = useState<{ title: string; detail?: string } | null>(null)

  // A link can open the list on a tab and searched for an address
  // (?tab=hosts&search=192.0.2.6, from a log detail); a later link with
  // other values replaces them.
  const [searchParams] = useSearchParams()
  const urlTab = tabFromURL(searchParams.get('tab'))
  const urlSearch = (searchParams.get('search') ?? '').trim()

  // Tab state - global first, then per-host, then history
  const [activeTab, setActiveTab] = useState<BanTab>(urlTab)

  // Filters
  const [hostFilter, setHostFilter] = useState<string>('all')
  const [typeFilter, setTypeFilter] = useState<string>('all')
  // The IP search: what is typed, and what is asked for once typing pauses.
  const [searchInput, setSearchInput] = useState(urlSearch)
  const [search, setSearch] = useState(urlSearch)
  const urlKey = `${urlTab}\n${urlSearch}`
  const [appliedURL, setAppliedURL] = useState(urlKey)
  if (urlKey !== appliedURL) {
    setAppliedURL(urlKey)
    setActiveTab(urlTab)
    setSearchInput(urlSearch)
    setSearch(urlSearch)
    setPage(1)
    setSelectedIds(new Set())
  }
  useEffect(() => {
    const timer = setTimeout(() => {
      const next = searchInput.trim()
      if (next !== search) {
        setSearch(next)
        setPage(1)
        setSelectedIds(new Set())
      }
    }, 300)
    return () => clearTimeout(timer)
  }, [searchInput, search])
  const clearSearch = () => {
    setSearchInput('')
    setSearch('')
    setPage(1)
    setSelectedIds(new Set())
  }
  // Text no address can hold matches no ban: shown as no results without
  // asking the server, which would refuse it with 400.
  const searchUsable = isUsableBanSearch(search)

  // Every host, for the host filter and the host names in the table: the API
  // pages at most 100, and a ban on the 101st host showed its bare id.
  const { data: hostsData } = useQuery({
    queryKey: ALL_PROXY_HOSTS_KEY,
    queryFn: fetchAllProxyHosts,
    enabled: !permissionsLoading && can('proxy:read'),
  })

  const proxyHosts = useMemo(() => hostsData ?? [], [hostsData])
  const hostMap = useMemo(() => {
    const map: Record<string, string> = {}
    proxyHosts.forEach(h => {
      map[h.id] = h.domain_names[0] || h.id
    })
    return map
  }, [proxyHosts])

  const { data: fetched, isLoading, error, refetch, isPlaceholderData } = useQuery({
    queryKey: ['banned-ips', page, activeTab, hostFilter, typeFilter, search],
    queryFn: () => {
      const filter = activeTab === 'global' ? 'global' : activeTab === 'hosts' ? 'host' : undefined
      const proxyHostId = activeTab === 'hosts' && hostFilter !== 'all' ? hostFilter : undefined
      return fetchBannedIPs(page, PER_PAGE, proxyHostId, filter, typeFilter, search)
    },
    enabled: activeTab !== 'history' && searchUsable,
    placeholderData: keepPreviousData,
    refetchInterval: 60000,
  })
  // The page left over from an earlier search is not an answer to this one.
  const data = searchUsable ? fetched : undefined

  // Every filter, the type included, runs on the server (#394): filtering one
  // 50-row page here left the page count describing every type.
  const bans = useMemo(() => data?.data ?? [], [data?.data])
  const openBan = selectedBan ? bans.find(b => b.id === selectedBan.id) ?? selectedBan : null

  const failed = (title: string) => (err: unknown) =>
    setActionError({ title, detail: err instanceof Error ? err.message : undefined })

  const unbanMutation = useMutation({
    mutationFn: unbanIP,
    onMutate: (id) => setUnbanningId(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['banned-ips'] })
    },
    onError: failed(t('bannedIp.actions.unban')),
    onSettled: () => setUnbanningId(null),
  })

  const bulkUnbanMutation = useMutation({
    mutationFn: unbanIPsBulk,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['banned-ips'] })
      setSelectedIds(new Set())
    },
    onError: failed(t('bannedIp.bulk.unban')),
  })

  const handleToggleSelect = (id: string) => {
    setSelectedIds(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const handleToggleAll = () => {
    if (selectedIds.size === bans.length && bans.length > 0) {
      setSelectedIds(new Set())
    } else {
      setSelectedIds(new Set(bans.map(b => b.id)))
    }
  }

  const handleBulkUnban = async () => {
    const ids = Array.from(selectedIds)
    if (ids.length === 0) return
    const ok = await confirm({
      title: t('bannedIp.confirm.bulkUnban', { count: ids.length }),
      confirmLabel: t('bannedIp.bulk.unban'),
      tone: 'danger',
    })
    if (ok) bulkUnbanMutation.mutate(ids)
  }

  const total = data?.total || 0
  const totalPages = data?.total_pages || 1

  const { progress: unbanAllProgress, run: runUnbanAll } = useUnbanAll({
    activeTab,
    hostFilter,
    typeFilter,
    search,
    total,
    onAfter: () => setSelectedIds(new Set()),
  })

  const handleUnbanAll = async () => {
    if (total === 0 || unbanAllProgress) return
    const ok = await confirm({
      title: t('bannedIp.confirm.unbanAll', { count: total }),
      confirmLabel: t('bannedIp.bulk.unbanAll', { count: total }),
      tone: 'danger',
    })
    if (!ok) return
    runUnbanAll().catch(failed(t('bannedIp.bulk.unbanAll', { count: total })))
  }

  const banMutation = useMutation({
    mutationFn: banIP,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['banned-ips'] })
      setShowAddModal(false)
      setNewBan(EMPTY_BAN)
    },
  })

  const handleUnban = async (ban: BannedIP) => {
    const ok = await confirm({
      title: t('bannedIp.confirm.unban', { ip: ban.ip_address }),
      confirmLabel: t('bannedIp.actions.unban'),
      tone: 'danger',
    })
    if (ok) unbanMutation.mutate(ban.id)
  }

  const handleBan = (e: React.FormEvent) => {
    e.preventDefault()
    if (!newBan.ip_address) return
    const payload: { ip_address: string; reason?: string; ban_time?: number; proxy_host_id?: string } = {
      ip_address: newBan.ip_address.trim(),
      reason: newBan.reason || undefined,
      ban_time: newBan.ban_time,
    }
    if (newBan.proxy_host_id) {
      payload.proxy_host_id = newBan.proxy_host_id
    }
    banMutation.mutate(payload)
  }

  const switchTab = (tab: BanTab) => {
    setActiveTab(tab)
    setPage(1)
    setSelectedIds(new Set())
  }

  // Statistics — counted by the server over every ban the tab matches. The
  // page holds at most 50 of them, so counting it made the cards read the
  // page size once there were more (#319).
  const stats = {
    permanent: data?.permanent_count ?? 0,
    auto: data?.auto_count ?? 0,
    byHost: data?.host_counts ?? {},
  }
  const filtered = typeFilter !== 'all' || (activeTab === 'hosts' && hostFilter !== 'all') || search !== ''

  let body
  if (search !== '' && (!searchUsable || (data && bans.length === 0))) {
    body = (
      <EmptyState
        icon={<IconSearch />}
        title={t('bannedIp.noSearchResults')}
        description={t('bannedIp.noSearchResultsDescription', { query: search })}
        action={<Button onClick={clearSearch}>{t('bannedIp.filter.clearSearch')}</Button>}
      />
    )
  } else if (isLoading) {
    body = <BanTableSkeleton />
  } else if (error) {
    body = (
      <div className="px-3 pb-3">
        <ErrorBanner title={t('bannedIp.fetchError')} detail={(error as Error).message} onRetry={() => refetch()} />
      </div>
    )
  } else if (bans.length === 0) {
    body = (
      <EmptyState
        icon={<IconShield />}
        title={t('bannedIp.noBans')}
        action={
          !filtered && (
            <Button leadingIcon={<IconPlus />} onClick={() => setShowAddModal(true)} disabled={!canWrite} title={noPermission}>
              {t('bannedIp.addBan')}
            </Button>
          )
        }
      />
    )
  } else {
    body = (
      <BanTable
        bans={bans}
        hostMap={hostMap}
        selectedIds={selectedIds}
        unbanningId={unbanningId}
        stale={isPlaceholderData}
        onToggleSelect={handleToggleSelect}
        onToggleAll={handleToggleAll}
        onView={setSelectedBan}
        onUnban={handleUnban}
        canWrite={canWrite}
      />
    )
  }

  const tabCount = (tab: BanTab) =>
    activeTab === tab && data ? <Badge className="tabular-nums">{total}</Badge> : null

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('navigation:sidebar.items.bannedIps')}
        description={t('bannedIp.subtitle')}
        actions={
          <Button
            variant="primary"
            leadingIcon={<IconPlus />}
            onClick={() => setShowAddModal(true)}
            disabled={!canWrite}
            title={noPermission}
          >
            {t('bannedIp.addBan')}
          </Button>
        }
      />

      <Tabs aria-label={t('navigation:sidebar.items.bannedIps')}>
        <Tab selected={activeTab === 'global'} onClick={() => switchTab('global')}>
          {t('bannedIp.tabs.global')}
          {tabCount('global')}
        </Tab>
        <Tab selected={activeTab === 'hosts'} onClick={() => switchTab('hosts')}>
          {t('bannedIp.tabs.perHost')}
          {tabCount('hosts')}
        </Tab>
        <Tab selected={activeTab === 'history'} onClick={() => switchTab('history')}>
          {t('bannedIp.tabs.history')}
        </Tab>
      </Tabs>

      {activeTab === 'history' ? (
        <BanHistoryTab hostMap={hostMap} />
      ) : (
        <>
          <div className="grid grid-cols-3 gap-3">
            <StatCard
              label={activeTab === 'global' ? t('bannedIp.stats.global') : t('bannedIp.stats.perHostTotal')}
              value={data ? total.toLocaleString() : '-'}
            />
            <StatCard label={t('bannedIp.stats.permanent')} value={data ? stats.permanent.toLocaleString() : '-'} />
            <StatCard label={t('bannedIp.stats.auto')} value={data ? stats.auto.toLocaleString() : '-'} />
          </div>

          {actionError && (
            <ErrorBanner title={actionError.title} detail={actionError.detail} onDismiss={() => setActionError(null)} />
          )}

          <Card padding="none" className="flex flex-col gap-2 pt-4 pb-2">
            <div className="flex min-h-8 flex-wrap items-center gap-x-5 gap-y-3 px-4">
              {selectedIds.size > 0 ? (
                <div className="flex-1">
                  <BulkActionBar
                    selectedCount={selectedIds.size}
                    isPending={bulkUnbanMutation.isPending}
                    onClear={() => setSelectedIds(new Set())}
                    onUnban={handleBulkUnban}
                  />
                </div>
              ) : (
                <>
                  <SearchInput
                    size="sm"
                    value={searchInput}
                    onChange={(e) => setSearchInput(e.target.value)}
                    onClear={clearSearch}
                    clearLabel={t('bannedIp.filter.clearSearch')}
                    aria-label={t('bannedIp.filter.search')}
                    placeholder={t('bannedIp.filter.search')}
                    maxLength={45}
                    spellCheck={false}
                    autoComplete="off"
                    className="w-full sm:w-56"
                  />
                  {activeTab === 'hosts' && (
                    <div className="flex min-w-0 items-center gap-2">
                      <label htmlFor={hostFilterId} className="text-label whitespace-nowrap text-fg-muted">
                        {t('bannedIp.filter.host')}
                      </label>
                      <span className="inline-block w-56 max-w-full">
                        <Select
                          id={hostFilterId}
                          size="sm"
                          value={hostFilter}
                          onChange={(e) => { setHostFilter(e.target.value); setPage(1) }}
                        >
                          <option value="all">{t('bannedIp.filter.allHosts')}</option>
                          {proxyHosts.map(host => (
                            <option key={host.id} value={host.id}>
                              {host.domain_names[0]} {stats.byHost[host.id] ? `(${stats.byHost[host.id]})` : ''}
                            </option>
                          ))}
                        </Select>
                      </span>
                    </div>
                  )}
                  <div className="flex items-center gap-2">
                    <label htmlFor={typeFilterId} className="text-label whitespace-nowrap text-fg-muted">
                      {t('bannedIp.filter.type')}
                    </label>
                    <span className="inline-block w-40">
                      <Select
                        id={typeFilterId}
                        size="sm"
                        value={typeFilter}
                        onChange={(e) => {
                          setTypeFilter(e.target.value)
                          setPage(1)
                          setSelectedIds(new Set())
                        }}
                      >
                        <option value="all">{t('bannedIp.filter.allTypes')}</option>
                        <option value="auto">{t('bannedIp.filter.autoOnly')}</option>
                        <option value="manual">{t('bannedIp.filter.manualOnly')}</option>
                        <option value="waf">{t('bannedIp.filter.waf')}</option>
                        <option value="fail2ban">{t('bannedIp.filter.fail2ban')}</option>
                        <option value="rate_limit">{t('bannedIp.filter.rateLimit')}</option>
                      </Select>
                    </span>
                  </div>
                  <div className="ms-auto flex items-center gap-2">
                    {unbanAllProgress ? (
                      <span role="status" className="text-sm text-fg-muted tabular-nums">
                        {t('bannedIp.bulk.unbanAllProgress', { done: unbanAllProgress.done, total: unbanAllProgress.total })}
                      </span>
                    ) : (
                      <span className="text-sm text-fg-subtle tabular-nums">
                        {t('bannedIp.filter.showing', { count: bans.length })}
                      </span>
                    )}
                    {/* Lifting every matching ban is rare and cannot be undone, so it
                        sits behind "more" instead of next to the filters. */}
                    <Menu
                      trigger={
                        <IconButton
                          variant="ghost"
                          size="sm"
                          icon={<IconMore />}
                          aria-label={t('bannedIp.bulk.moreActions')}
                          title={noPermission ?? t('bannedIp.bulk.moreActions')}
                          disabled={!canWrite || total === 0 || !!unbanAllProgress}
                        />
                      }
                    >
                      <MenuItem icon={<IconTrash />} danger title={t('bannedIp.bulk.unbanAllHint')} onSelect={handleUnbanAll}>
                        {t('bannedIp.bulk.unbanAll', { count: total })}
                      </MenuItem>
                    </Menu>
                  </div>
                </>
              )}
            </div>
            <div className="px-1">{body}</div>
          </Card>

          {!isLoading && !error && total > 0 && (
            <Pagination
              page={page}
              totalPages={totalPages}
              onPageChange={(p) => { setPage(p); setSelectedIds(new Set()) }}
              labels={{
                nav: t('common:pagination.page'),
                previous: t('common:buttons.previous'),
                next: t('common:buttons.next'),
              }}
              summary={t('common:pagination.showing', {
                from: (page - 1) * PER_PAGE + 1,
                to: Math.min(page * PER_PAGE, total),
                total,
              })}
            />
          )}
        </>
      )}

      {/* A hint, not a call to action: it stays quieter than the list it sits under. */}
      <p className="flex items-start gap-1.5 text-caption text-fg-subtle">
        <IconInfo size={14} className="mt-px shrink-0" aria-hidden="true" />
        <span>
          {t('bannedIp.filterSubscriptionBanner')}{' '}
          <Link to="/settings/filter-subscriptions" className="font-semibold whitespace-nowrap text-accent hover:underline">
            {t('bannedIp.goToFilterSubscriptions')}
          </Link>
        </span>
      </p>

      {openBan && (
        <IPLogsModal
          ipAddress={openBan.ip_address}
          ban={openBan}
          hostName={openBan.proxy_host_id ? hostMap[openBan.proxy_host_id] : undefined}
          onClose={() => setSelectedBan(null)}
        />
      )}

      {showAddModal && (
        <AddBanModal
          newBan={newBan}
          error={banMutation.error as Error | null}
          isPending={banMutation.isPending}
          onChange={setNewBan}
          // Closing throws the typed ban away, so the next open starts empty.
          onClose={() => { setShowAddModal(false); setNewBan(EMPTY_BAN); banMutation.reset() }}
          onSubmit={handleBan}
        />
      )}
    </div>
  )
}
