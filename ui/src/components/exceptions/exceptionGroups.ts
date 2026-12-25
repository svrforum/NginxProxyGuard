import type { Exception } from '../../types/exception'

export type ExceptionSide = 'visitors' | 'requests'

interface ExceptionGroup {
  /** Its texts: `group.<key>` in the `exceptions` namespace. */
  key: string
  side: ExceptionSide
  has: (e: Exception) => boolean
  /** The page its rows are edited on. */
  page: (e: Exception) => string
}

const hostTab = (e: Exception, tab: string, forAll: string) => (e.host_id ? `/proxy-hosts/${e.host_id}?tab=${tab}` : forAll)
const kind = (name: Exception['kind']) => (e: Exception) => e.kind === name

/** The lists behind the page. What a row skips, and what still applies to it, is the same for a whole group. */
export const EXCEPTION_GROUPS: ExceptionGroup[] = [
  { key: 'trusted_ip', side: 'visitors', has: (e) => e.kind === 'trusted' && !e.is_name, page: () => '/settings/waf-auto-ban' },
  { key: 'trusted_name', side: 'visitors', has: (e) => e.kind === 'trusted' && !!e.is_name, page: () => '/settings/waf-auto-ban' },
  { key: 'priority_ip', side: 'visitors', has: (e) => e.kind === 'priority' && !e.is_name, page: (e) => hostTab(e, 'security', '') },
  { key: 'priority_name', side: 'visitors', has: (e) => e.kind === 'priority' && !!e.is_name, page: (e) => hostTab(e, 'security', '') },
  { key: 'country', side: 'visitors', has: kind('country'), page: () => '/waf/global-geo' },
  { key: 'access_list', side: 'visitors', has: kind('access_list'), page: () => '/access/lists' },
  { key: 'rate_limit', side: 'visitors', has: kind('rate_limit'), page: (e) => hostTab(e, 'protection', '/waf/global-rate-limit') },
  { key: 'paths', side: 'visitors', has: kind('paths'), page: () => '/waf/uri-blocks' },
  { key: 'waf_rule', side: 'requests', has: kind('waf_rule'), page: () => '/waf/settings' },
  { key: 'exploit_rule', side: 'requests', has: kind('exploit_rule'), page: () => '/waf/exploit-rules' },
  { key: 'exploit_paths', side: 'requests', has: kind('exploit_paths'), page: () => '/waf/exploit-rules' },
  { key: 'bot', side: 'requests', has: kind('bot'), page: (e) => hostTab(e, 'security', '/waf/global-bot-filter') },
  { key: 'sign_in', side: 'requests', has: kind('sign_in'), page: (e) => hostTab(e, 'security', '') },
  { key: 'blocklist', side: 'requests', has: kind('blocklist'), page: () => '/settings/filter-subscriptions' },
]

/** The words a row is found by. */
export const exceptionWords = (e: Exception) =>
  [e.value, e.host, e.ref_name, e.rule_id, e.scope_value, e.reason, e.by].filter(Boolean).join(' ').toLowerCase()

export const exceptionKey = (e: Exception) => [e.kind, e.host_id, e.ref_id, e.rule_id, e.scope_type, e.scope_value, e.value].join('|')
