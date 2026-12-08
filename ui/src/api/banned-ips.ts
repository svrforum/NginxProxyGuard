import { apiGet, apiPost, apiPut, apiDelete } from './client'

interface BannedIP {
  id: string
  proxy_host_id?: string
  ip_address: string
  reason?: string
  fail_count: number
  banned_at: string
  expires_at?: string
  is_permanent: boolean
  is_auto_banned?: boolean
  created_at: string
  // From GeoIP, when it is installed (#369).
  country_code?: string
  country?: string
}

interface BannedIPListResponse {
  data: BannedIP[]
  total: number
  page: number
  per_page: number
  total_pages: number
  /** Counted over every ban the list matches, like `total` — `data` is only
   *  one page of them. (#319) */
  permanent_count: number
  auto_count: number
  /** Matching bans per proxy_host_id; global bans are not in it. */
  host_counts: Record<string, number>
}

interface LogEntry {
  id: string
  log_type: string
  timestamp: string
  host?: string
  client_ip?: string
  request_method?: string
  request_uri?: string
  status_code?: number
  rule_id?: number
  rule_message?: string
  severity?: string
}

interface LogListResponse {
  data: LogEntry[]
  total: number
}

export type { BannedIP, BannedIPListResponse, LogEntry, LogListResponse }

const API_BASE = '/api/v1'

export async function fetchBannedIPs(page = 1, perPage = 50, proxyHostId?: string, filter?: string, type?: string, search?: string): Promise<BannedIPListResponse> {
  const params = new URLSearchParams({
    page: page.toString(),
    per_page: perPage.toString(),
  })
  if (filter) params.set('filter', filter)
  // The type filter runs on the server (#394), so the total and page count
  // describe the filtered bans rather than every type.
  if (type && type !== 'all') params.set('type', type)
  if (proxyHostId) params.set('proxy_host_id', proxyHostId)
  // Part of an address, matched as text; the total follows it too.
  if (search) params.set('search', search)
  return apiGet<BannedIPListResponse>(`${API_BASE}/banned-ips?${params}`)
}

/** What GET /banned-ips accepts in ?search=: characters of an IPv4/IPv6
 *  address or CIDR, at most the 45 the address column holds. Anything else can
 *  match no ban, and the server answers it with 400. */
export function isUsableBanSearch(search: string): boolean {
  return search.length <= 45 && /^[0-9a-fA-F.:/]*$/.test(search)
}

/** Re-dates an existing ban. Seconds count from NOW, 0 means permanent —
 *  "give this one another day" is the operation, not "recompute from when it
 *  started". (#252) */
export async function updateBanDuration(id: string, banTime: number): Promise<BannedIP> {
  return apiPut<BannedIP>(`${API_BASE}/banned-ips/${id}/duration`, { ban_time: banTime })
}

export async function unbanIP(id: string): Promise<void> {
  return apiDelete(`${API_BASE}/banned-ips/${id}`)
}

export async function unbanIPsBulk(ids: string[]): Promise<{ deleted: number }> {
  return apiPost<{ deleted: number }>(`${API_BASE}/banned-ips/bulk-unban`, { ids })
}

export async function banIP(data: {
  ip_address: string
  reason?: string
  ban_time?: number
  proxy_host_id?: string
}): Promise<BannedIP> {
  return apiPost<BannedIP>(`${API_BASE}/banned-ips`, data)
}

export async function fetchIPLogs(ip: string): Promise<LogListResponse> {
  const params = new URLSearchParams({ client_ip: ip, per_page: '100' })
  return apiGet<LogListResponse>(`${API_BASE}/logs?${params}`)
}

/** Windows the server accepts. Anything else is rejected with 400. (#242) */
export const BANNED_IP_STATS_WINDOWS = [1, 7, 30] as const
export type BannedIPStatsWindow = (typeof BANNED_IP_STATS_WINDOWS)[number]

interface BannedIPTarget {
  name: string
  count: number
}

interface BannedIPStats {
  ip_address: string
  window_days: number
  country?: string
  country_code?: string
  /** Traffic inside the window. Ban history below spans all time. */
  total_requests: number
  blocked_requests: number
  first_seen?: string
  last_seen?: string
  top_hosts: BannedIPTarget[]
  top_uris: BannedIPTarget[]
  ban_count: number
  first_ban_at?: string
  last_ban_at?: string
}

export type { BannedIPStats, BannedIPTarget }

export async function fetchBannedIPStats(ip: string, days: BannedIPStatsWindow): Promise<BannedIPStats> {
  return apiGet<BannedIPStats>(`${API_BASE}/banned-ips/stats/ip/${encodeURIComponent(ip)}?days=${days}`)
}
