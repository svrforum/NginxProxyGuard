import { useEffect, useRef } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { fetchProxyHost } from '../api/proxy-hosts'
import type { ProxyHost } from '../types/proxy-host'

export const hostHttpsKey = (id: string) => ['proxy-host-https', id]

/** The host, read again every few seconds while its certificate is on its way. */
export function useHostHttps(initial: ProxyHost): ProxyHost {
  const queryClient = useQueryClient()
  const { data } = useQuery({
    queryKey: hostHttpsKey(initial.id),
    queryFn: () => fetchProxyHost(initial.id),
    initialData: initial,
    staleTime: 2000,
    gcTime: 0,
    refetchInterval: (query) => (query.state.data?.https?.state === 'waiting' ? 3000 : false),
  })
  const state = data.https?.state
  const seen = useRef(state)
  useEffect(() => {
    if (seen.current === state) return
    seen.current = state
    void queryClient.invalidateQueries({ queryKey: ['proxy-hosts'] })
    void queryClient.invalidateQueries({ queryKey: ['certificates'] })
  }, [state, queryClient])
  return data
}
