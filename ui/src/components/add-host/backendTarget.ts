import type { QueryClient } from '@tanstack/react-query'
import { fetchDockerContainers } from '../../api/docker'
import { precheckProxyHost } from '../../api/proxy-hosts'
import type { ProxyHostPrecheck } from '../../types/proxy-host'
import { formatHostPort } from '../common/hostPort'
import { backendOf, type Backend } from '../../utils/hostInput'

/** A Docker container the host follows when its address changes. */
export interface ContainerTarget {
  name: string
  network: string
  /** Its address in that network now. */
  ip: string
}

export const containersQuery = { queryKey: ['docker-containers'], queryFn: fetchDockerContainers, staleTime: 30_000, retry: false }

/** The running container with this name, in the first of its networks that has an address. */
export async function findContainer(queryClient: QueryClient, name: string): Promise<ContainerTarget | null> {
  try {
    const list = await queryClient.fetchQuery(containersQuery)
    const found = list.find((c) => c.name === name)
    const network = found?.networks?.find((n) => n.ip_address)
    return found && network ? { name, network: network.name, ip: network.ip_address } : null
  } catch {
    return null // Docker is out of reach, or the role may not list containers
  }
}

/** Could be a container: a single word, and not localhost. */
export const looksLikeContainer = (b: Backend) => !!b.containerOnly || (!b.host.includes('.') && !b.host.includes(':') && b.host.toLowerCase() !== 'localhost')

/** The address the server is asked to try: a container by its address, since the API may not know its name. */
export function backendToTry(b: Backend, container: ContainerTarget | null): string {
  const host = container?.name === b.host ? container.ip : b.host
  const address = b.port ? formatHostPort(host, b.port) : host.includes(':') ? `[${host}]` : host
  return b.scheme ? `${b.scheme}://${address}` : address
}

export const backendCheckQuery = (address: string) => ({
  queryKey: ['backend-check', address],
  queryFn: async (): Promise<NonNullable<ProxyHostPrecheck['backend']> | null> => (await precheckProxyHost({ backend: address })).backend ?? null,
  staleTime: 20_000,
  retry: false,
})

export { backendOf, type Backend }
