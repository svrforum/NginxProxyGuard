import type { Exception, ExceptionList } from '../types/exception'
import { apiDelete, apiGet, apiPost } from './client'
import { removeGlobalExploitExclusion, removeHostExploitExclusion } from './exploit-rules'
import { enableGlobalWAFRule, enableWAFRule } from './waf'

export const exceptionsKey = ['exceptions']

export const fetchExceptions = () => apiGet<ExceptionList>('/api/v1/exceptions')

/** The list of addresses let in on one host, or on all of them. */
const addresses = (hostId?: string) => (hostId ? `/api/v1/proxy-hosts/${hostId}/priority-addresses` : '/api/v1/system-settings/trusted-addresses')

/** Lets one address in; the rest of the list stays as it is on the server. */
export const allowAddress = (address: string, hostId?: string) => apiPost(addresses(hostId), { address })

/** The kinds a row can be taken out of here; the others belong to a page of their own. */
export const isRemovable = (e: Exception) => ['trusted', 'priority', 'waf_rule', 'exploit_rule'].includes(e.kind)

export async function removeException(e: Exception): Promise<void> {
  switch (e.kind) {
    case 'trusted':
    case 'priority':
      await apiDelete(`${addresses(e.host_id)}?${new URLSearchParams({ address: e.value ?? '' })}`)
      return
    case 'waf_rule':
      return e.host_id
        ? enableWAFRule(e.host_id, Number(e.rule_id), { scope_type: e.scope_type ?? 'host', scope_value: e.scope_value })
        : enableGlobalWAFRule(Number(e.rule_id))
    case 'exploit_rule':
      return e.host_id
        ? removeHostExploitExclusion(e.host_id, e.ref_id ?? '', e.value || undefined)
        : removeGlobalExploitExclusion(e.ref_id ?? '', e.value || undefined)
  }
}
