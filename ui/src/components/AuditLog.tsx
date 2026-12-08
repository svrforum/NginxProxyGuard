import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { getAuthHeaders } from '../api/auth'
import { formatDateTime } from '../utils/dateTime'
import { MethodBadge, StatusCodeBadge } from './log-viewer/badges'
import { StatStrip } from './log-viewer/StatStrip'
import {
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  IconLogs,
  IconSearch,
  PageHeader,
  SearchInput,
  Spinner,
  Tab,
  Tabs,
} from './ui'

// Types
interface AuditLog {
  id: string
  username: string
  action: string
  action_label: string
  resource_type?: string
  resource_id?: string
  resource_name?: string
  details?: Record<string, unknown>
  ip_address?: string
  user_agent?: string
  created_at: string
}

interface APITokenUsageLog {
  id: string
  token_id: string
  token_name: string
  token_prefix: string
  username: string
  endpoint: string
  method: string
  status_code: number
  client_ip: string
  user_agent?: string
  response_time: number
  created_at: string
}

interface LogResponse<T> {
  logs: T[]
  total: number
  limit: number
  offset: number
}

const API_BASE = '/api/v1'

// Fetch functions
async function fetchAuditLogs(limit = 50, offset = 0, search?: string): Promise<LogResponse<AuditLog>> {
  const params = new URLSearchParams({
    limit: limit.toString(),
    offset: offset.toString(),
  })
  if (search) params.set('search', search)

  const res = await fetch(`${API_BASE}/audit-logs?${params}`, {
    headers: getAuthHeaders(),
  })
  if (!res.ok) throw new Error('Failed to fetch audit logs')
  return res.json()
}

async function fetchAPITokenLogs(limit = 50, offset = 0): Promise<LogResponse<APITokenUsageLog>> {
  const params = new URLSearchParams({
    limit: limit.toString(),
    offset: offset.toString(),
  })

  const res = await fetch(`${API_BASE}/audit-logs/api-tokens?${params}`, {
    headers: getAuthHeaders(),
  })
  if (!res.ok) throw new Error('Failed to fetch API token logs')
  return res.json()
}

// One tone per kind of change: removals stand out, everything else is neutral.
function ActionBadge({ action }: { action: string }) {
  const tone = action.includes('deleted') || action.includes('revoked') ? 'danger' : 'neutral'
  return (
    <Badge tone={tone} className="max-w-full font-mono">
      <span className="truncate">{action}</span>
    </Badge>
  )
}

type TabType = 'admin' | 'api-token'

export default function AuditLog() {
  const { t } = useTranslation('logs')
  const [activeTab, setActiveTab] = useState<TabType>('admin')
  const [offset, setOffset] = useState(0)
  const [search, setSearch] = useState('')
  const limit = 30

  // Format relative time with translations
  const formatRelativeTime = (dateStr: string): string => {
    const date = new Date(dateStr)
    const now = new Date()
    const diffMs = now.getTime() - date.getTime()
    const diffSec = Math.floor(diffMs / 1000)
    const diffMin = Math.floor(diffSec / 60)
    const diffHour = Math.floor(diffMin / 60)
    const diffDay = Math.floor(diffHour / 24)

    if (diffSec < 60) return t('audit.time.justNow')
    if (diffMin < 60) return t('audit.time.minutesAgo', { count: diffMin })
    if (diffHour < 24) return t('audit.time.hoursAgo', { count: diffHour })
    if (diffDay < 7) return t('audit.time.daysAgo', { count: diffDay })
    return formatDateTime(dateStr)
  }

  // Audit logs query
  const { data: auditData, isLoading: auditLoading } = useQuery({
    queryKey: ['audit-logs', offset, search],
    queryFn: () => fetchAuditLogs(limit, offset, search || undefined),
    enabled: activeTab === 'admin',
  })

  // API token logs query
  const { data: apiTokenData, isLoading: apiTokenLoading } = useQuery({
    queryKey: ['api-token-logs', offset],
    queryFn: () => fetchAPITokenLogs(limit, offset),
    enabled: activeTab === 'api-token',
  })

  const handleTabChange = (tab: TabType) => {
    setActiveTab(tab)
    setOffset(0)
  }

  const data = activeTab === 'admin' ? auditData : apiTokenData
  const isLoading = activeTab === 'admin' ? auditLoading : apiTokenLoading
  const totalPages = Math.ceil((data?.total || 0) / limit)
  const currentPage = Math.floor(offset / limit) + 1
  const searching = activeTab === 'admin' && !!search

  const actionLabel = (log: AuditLog) => t(`audit.actions.${log.action}`, { defaultValue: log.action_label })
  const target = (log: AuditLog) =>
    log.resource_name
      ? `${log.resource_name}${log.resource_type ? ` · ${log.resource_type}` : ''}`
      : log.resource_type || '-'

  // Wide screens get a table; a phone gets the same entries as stacked rows,
  // so nothing is cut off at 390px and no row needs sideways scrolling.
  const adminTable = (
    <DataTable className="table-fixed" wrapperClassName="hidden sm:block">
      <thead>
        <tr>
          <th className="w-[11rem] whitespace-nowrap pt-3">{t('audit.table.time')}</th>
          <th className="w-[10rem] whitespace-nowrap pt-3">{t('audit.table.user')}</th>
          <th className="whitespace-nowrap pt-3">{t('audit.table.activity')}</th>
          <th className="whitespace-nowrap pt-3">{t('audit.table.target')}</th>
          <th className="w-[9rem] whitespace-nowrap pt-3">{t('audit.table.ipAddress')}</th>
        </tr>
      </thead>
      <tbody>
        {auditData?.logs?.map((log) => (
          <tr key={log.id}>
            <td className="whitespace-nowrap">
              <div className="text-sm text-fg">{formatRelativeTime(log.created_at)}</div>
              <div className="text-caption tabular-nums text-fg-subtle">{formatDateTime(log.created_at)}</div>
            </td>
            <td>
              <div className="flex min-w-0 items-center gap-2.5">
                <span aria-hidden="true" className="grid size-8 shrink-0 place-items-center rounded-full bg-chip text-label text-fg-muted">
                  {log.username.charAt(0).toUpperCase()}
                </span>
                <span className="truncate text-label text-fg" title={log.username}>{log.username}</span>
              </div>
            </td>
            <td className="min-w-0">
              <div className="truncate text-label text-fg" title={actionLabel(log)}>{actionLabel(log)}</div>
              <ActionBadge action={log.action} />
            </td>
            <td className="min-w-0">
              {log.resource_name ? (
                <>
                  <div className="truncate text-sm text-fg" title={log.resource_name}>{log.resource_name}</div>
                  <div className="truncate text-caption text-fg-subtle" title={log.resource_id}>
                    {log.resource_type}
                    {log.resource_id && ` • ${log.resource_id.slice(0, 8)}...`}
                  </div>
                </>
              ) : log.resource_type ? (
                <span className="text-sm text-fg-muted">{log.resource_type}</span>
              ) : (
                <span className="text-fg-subtle">-</span>
              )}
            </td>
            <td className="truncate font-mono text-caption text-fg-muted" title={log.ip_address}>{log.ip_address || '-'}</td>
          </tr>
        ))}
      </tbody>
    </DataTable>
  )

  const adminRows = (
    <ul className="flex flex-col sm:hidden">
      {auditData?.logs?.map((log) => (
        <li key={log.id} className="flex min-w-0 flex-col gap-1 border-t border-subtle px-5 py-3 first:border-t-0">
          <div className="flex min-w-0 items-center gap-2">
            <span className="min-w-0 flex-1 truncate text-label text-fg" title={actionLabel(log)}>{actionLabel(log)}</span>
            <span className="shrink-0 text-caption text-fg-subtle" title={formatDateTime(log.created_at)}>
              {formatRelativeTime(log.created_at)}
            </span>
          </div>
          <div className="truncate text-sm text-fg-muted" title={`${log.username} · ${target(log)}`}>
            {log.username} · {target(log)}
          </div>
          <div className="flex min-w-0 items-center gap-2">
            <ActionBadge action={log.action} />
            {log.ip_address && <span className="truncate font-mono text-caption text-fg-subtle">{log.ip_address}</span>}
          </div>
        </li>
      ))}
    </ul>
  )

  const tokenTable = (
    <DataTable className="table-fixed" wrapperClassName="hidden sm:block">
      <thead>
        <tr>
          <th className="w-[11rem] whitespace-nowrap pt-3">{t('audit.table.time')}</th>
          <th className="w-[12rem] whitespace-nowrap pt-3">{t('audit.table.token')}</th>
          <th className="whitespace-nowrap pt-3">{t('audit.table.request')}</th>
          <th className="w-[5rem] whitespace-nowrap pt-3">{t('audit.table.status')}</th>
          <th className="w-[6.5rem] whitespace-nowrap pt-3 text-end">{t('audit.table.responseTime')}</th>
          <th className="w-[9rem] whitespace-nowrap pt-3">{t('audit.table.ip')}</th>
        </tr>
      </thead>
      <tbody>
        {apiTokenData?.logs?.map((log) => (
          <tr key={log.id}>
            <td className="whitespace-nowrap">
              <div className="text-sm text-fg">{formatRelativeTime(log.created_at)}</div>
              <div className="text-caption tabular-nums text-fg-subtle">{formatDateTime(log.created_at)}</div>
            </td>
            <td className="min-w-0">
              <div className="truncate text-label text-fg" title={log.token_name}>{log.token_name}</div>
              <div className="truncate text-caption text-fg-subtle">
                <code className="font-mono">{log.token_prefix}...</code>{' '}
                {t('audit.table.tokenOwner', { username: log.username })}
              </div>
            </td>
            <td className="min-w-0">
              <div className="flex min-w-0 items-center gap-2">
                <MethodBadge method={log.method} />
                <span className="truncate font-mono text-caption text-fg" title={log.endpoint}>{log.endpoint}</span>
              </div>
            </td>
            <td><StatusCodeBadge code={log.status_code} /></td>
            <td className="whitespace-nowrap text-end text-caption tabular-nums text-fg-muted">{log.response_time}ms</td>
            <td className="truncate font-mono text-caption text-fg-muted" title={log.client_ip}>{log.client_ip}</td>
          </tr>
        ))}
      </tbody>
    </DataTable>
  )

  const tokenRows = (
    <ul className="flex flex-col sm:hidden">
      {apiTokenData?.logs?.map((log) => (
        <li key={log.id} className="flex min-w-0 flex-col gap-1 border-t border-subtle px-5 py-3 first:border-t-0">
          <div className="flex min-w-0 items-center gap-2">
            <MethodBadge method={log.method} />
            <span className="min-w-0 flex-1 truncate font-mono text-caption text-fg" title={log.endpoint}>{log.endpoint}</span>
            <StatusCodeBadge code={log.status_code} />
          </div>
          <div className="truncate text-sm text-fg-muted" title={log.token_name}>
            {log.token_name} · {t('audit.table.tokenOwner', { username: log.username })}
          </div>
          <div className="truncate text-caption tabular-nums text-fg-subtle" title={formatDateTime(log.created_at)}>
            {formatRelativeTime(log.created_at)} · {log.response_time}ms · <span className="font-mono">{log.client_ip}</span>
          </div>
        </li>
      ))}
    </ul>
  )

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t('navigation:subTabs.logs.audit')} />

      <StatStrip
        gridClassName="grid-cols-2 gap-3 md:grid-cols-4"
        items={[
          { key: 'admin', label: t('audit.stats.adminActivity'), value: (auditData?.total ?? 0).toLocaleString() },
          { key: 'token', label: t('audit.stats.apiTokenUsage'), value: (apiTokenData?.total ?? 0).toLocaleString() },
        ]}
      />

      <Card padding="none">
        <div className="flex flex-wrap items-end justify-between gap-x-4 gap-y-2 border-b border-subtle px-3">
          <Tabs aria-label={t('navigation:subTabs.logs.audit')}>
            <Tab selected={activeTab === 'admin'} onClick={() => handleTabChange('admin')}>
              {t('audit.tabs.admin')}
            </Tab>
            <Tab selected={activeTab === 'api-token'} onClick={() => handleTabChange('api-token')}>
              {t('audit.tabs.apiToken')}
            </Tab>
          </Tabs>
          {activeTab === 'admin' && (
            <SearchInput
              size="sm"
              placeholder={t('audit.search.placeholder')}
              aria-label={t('audit.search.placeholder')}
              value={search}
              onChange={(e) => {
                setSearch(e.target.value)
                setOffset(0)
              }}
              onClear={() => {
                setSearch('')
                setOffset(0)
              }}
              clearLabel={t('common:buttons.clear')}
              className="mb-2 w-full sm:w-72"
            />
          )}
        </div>

        {isLoading ? (
          <EmptyState icon={<Spinner />} title={t('audit.loading')} />
        ) : (data?.logs?.length || 0) === 0 ? (
          searching ? (
            <EmptyState
              icon={<IconSearch />}
              title={t('audit.empty.admin')}
              description={t('common:table.emptyFilter')}
              action={
                <Button size="sm" onClick={() => { setSearch(''); setOffset(0) }}>
                  {t('common:buttons.clear')}
                </Button>
              }
            />
          ) : (
            <EmptyState icon={<IconLogs />} title={activeTab === 'admin' ? t('audit.empty.admin') : t('audit.empty.apiToken')} />
          )
        ) : activeTab === 'admin' ? (
          <>
            {adminTable}
            {adminRows}
          </>
        ) : (
          <>
            {tokenTable}
            {tokenRows}
          </>
        )}

        {totalPages > 1 && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-subtle px-5 py-3">
            <span className="text-caption tabular-nums text-fg-muted">
              {t('audit.pagination.total', { total: data?.total?.toLocaleString(), start: offset + 1, end: Math.min(offset + limit, data?.total || 0) })}
            </span>
            <div className="flex items-center gap-2">
              <Button size="sm" onClick={() => setOffset(Math.max(0, offset - limit))} disabled={offset === 0}>
                {t('audit.pagination.previous')}
              </Button>
              <span className="text-caption tabular-nums text-fg-muted">
                {currentPage} / {totalPages}
              </span>
              <Button size="sm" onClick={() => setOffset(offset + limit)} disabled={currentPage >= totalPages}>
                {t('audit.pagination.next')}
              </Button>
            </div>
          </div>
        )}
      </Card>
    </div>
  )
}
