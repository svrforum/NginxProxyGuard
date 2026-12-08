import { fetchProxyHosts } from '../../api/proxy-hosts'
import type { ProxyHost } from '../../types/proxy-host'

// The API pages at most 100 hosts. The WAF tester's host picker and the
// exploit exception list showed the first page only, so a 101st host could
// not be picked at all; these screens need every host, so walk the pages.
const PER_PAGE = 100

export const ALL_PROXY_HOSTS_KEY = ['proxy-hosts', 'all'] as const

export async function fetchAllProxyHosts(): Promise<ProxyHost[]> {
  const first = await fetchProxyHosts(1, PER_PAGE)
  const hosts = [...first.data]
  for (let page = 2; page <= first.total_pages; page++) {
    const next = await fetchProxyHosts(page, PER_PAGE)
    hosts.push(...next.data)
  }
  return hosts
}
