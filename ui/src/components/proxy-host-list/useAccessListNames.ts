import { useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { getAllAccessLists } from '../../api/access'

/** Access list names by id, for the row badge's tooltip. Shares the host form's cache entry. */
export function useAccessListNames(enabled: boolean): Record<string, string> {
  const { data } = useQuery({ queryKey: ['accessLists'], queryFn: getAllAccessLists, enabled })
  return useMemo(() => Object.fromEntries((data ?? []).map((list) => [list.id, list.name])), [data])
}
