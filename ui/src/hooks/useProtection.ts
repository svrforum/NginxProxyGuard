import { useQuery } from '@tanstack/react-query'
import { fetchProtection, protectionKey } from '../api/protection'

/**
 * What every host is protected with. A dozen pages change something it shows
 * (the defaults, a host, an exception), so it is asked again wherever it is
 * opened; what is known shows until the answer is there.
 */
export const useProtection = (refetchInterval?: number) =>
  useQuery({ queryKey: protectionKey, queryFn: fetchProtection, staleTime: 0, refetchInterval })
