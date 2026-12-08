import { useCallback, useEffect, useRef, useState } from 'react'

export interface SaveFeedback {
  tone: 'success' | 'danger'
  title: string
  /** The server's reason, when it gave one. */
  detail?: string
}

/**
 * The result line of a settings save. A success fades after a few seconds; a
 * failure stays until the next save or until it is dismissed, so the reason
 * can still be read after looking away.
 */
export function useSaveFeedback(successMs = 5000) {
  const [feedback, setFeedback] = useState<SaveFeedback | null>(null)
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null)

  const stopTimer = () => {
    if (timer.current) clearTimeout(timer.current)
    timer.current = null
  }
  useEffect(() => stopTimer, [])

  const showSuccess = useCallback(
    (title: string) => {
      stopTimer()
      setFeedback({ tone: 'success', title })
      timer.current = setTimeout(() => setFeedback(null), successMs)
    },
    [successMs],
  )

  const showError = useCallback((title: string, err?: unknown) => {
    stopTimer()
    const detail = err instanceof Error && err.message ? err.message : undefined
    setFeedback({ tone: 'danger', title, detail })
  }, [])

  const clear = useCallback(() => {
    stopTimer()
    setFeedback(null)
  }, [])

  return { feedback, showSuccess, showError, clear }
}
