import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { ProxyHost } from '../../types/proxy-host'
import { onHostAction, type HostAction } from './hostActionStatus'

/** The last host action in words; `id` tells two equal sentences apart. */
export interface HostActionResult {
  text: string
  id: number
}

/**
 * What the last create, save, clone, switch or delete did, in words (the
 * toast that shows it goes by itself). A new host's row is brought into view and
 * marked for a moment once the refreshed list holds it, since the sort may
 * place it out of sight; a host that never shows up here (another page, a
 * filter) drops the mark later. The host form, a dialog over the list,
 * reports its saves through `announceHostAction`.
 */
export function useHostActionResult(hosts: ProxyHost[] | undefined) {
  const { t } = useTranslation('proxyHost')
  const [result, setResult] = useState<HostActionResult | null>(null)
  const clearResult = useCallback(() => setResult(null), [])
  const [highlightId, setHighlightId] = useState<string | null>(null)

  const announce = useCallback((action: HostAction, name: string, hostId?: string) => {
    setResult({ text: t(`list.result.${action}`, { name }), id: Date.now() })
    if (hostId) setHighlightId(hostId)
  }, [setResult, t])
  useEffect(() => onHostAction((e) => announce(e.action, e.name, e.hostId)), [announce])

  const shownId = highlightId && hosts?.some((h) => h.id === highlightId) ? highlightId : null
  useEffect(() => {
    if (!shownId) return
    const row = document.querySelector(`[data-host-id="${CSS.escape(shownId)}"]`)
    const smooth = window.matchMedia('(prefers-reduced-motion: no-preference)').matches
    row?.scrollIntoView({ block: 'center', behavior: smooth ? 'smooth' : 'auto' })
  }, [shownId])
  useEffect(() => {
    if (!highlightId) return
    const timer = setTimeout(() => setHighlightId(null), shownId ? 3000 : 10000)
    return () => clearTimeout(timer)
  }, [highlightId, shownId])

  return { result, clearResult, announce, highlightId }
}
