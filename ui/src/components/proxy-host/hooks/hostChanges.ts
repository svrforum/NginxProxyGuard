import type { CreateProxyHostRequest, UpdateProxyHostRequest } from '../../../types/proxy-host'

type Key = keyof CreateProxyHostRequest

// The API reads an empty text as "none" for these and a missing one as "as it is".
const CLEARED_BY_EMPTY: readonly Key[] = [
  'certificate_id', 'access_list_id', 'auth_provider_id', 'ddns_provider_id', 'forward_container_name', 'forward_container_network',
]

// Sent together when one of them changes: the server checks them against each other.
const TOGETHER: readonly Key[][] = [
  ['ssl_enabled', 'ssl_force_https', 'certificate_id'],
  ['forward_scheme', 'forward_host', 'forward_port', 'forward_container_name', 'forward_container_network'],
  ['ddns_enabled', 'ddns_provider_id', 'ddns_proxied'],
]

const same = (a: unknown, b: unknown) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null)

/**
 * The fields a save sends: those that differ from the host as it was loaded. A
 * form that has been open for an hour, or in another tab, must not write back
 * what somebody has changed meanwhile. A change between a website and a TCP/UDP
 * host sends everything.
 */
export function hostChanges(loaded: CreateProxyHostRequest, next: CreateProxyHostRequest): UpdateProxyHostRequest {
  const keys = [...new Set([...Object.keys(loaded), ...Object.keys(next)])] as Key[]
  const all = loaded.proxy_type !== next.proxy_type
  const changed = new Set(keys.filter((key) => all || !same(loaded[key], next[key])))
  for (const group of TOGETHER) if (group.some((key) => changed.has(key))) group.forEach((key) => changed.add(key))
  const out: Record<string, unknown> = {}
  for (const key of changed) {
    const value = next[key] ?? (CLEARED_BY_EMPTY.includes(key) ? '' : undefined)
    if (value !== undefined) out[key] = value
  }
  return out as UpdateProxyHostRequest
}
