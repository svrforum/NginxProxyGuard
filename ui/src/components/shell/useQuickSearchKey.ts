import { useEffect } from 'react'

export const IS_MAC = /Mac|iPhone|iPad/.test(navigator.userAgent)
/** The keys, as they are written on screen. */
export const QUICK_SEARCH_KEY = IS_MAC ? '⌘K' : 'Ctrl K'

/** Ctrl+K, ⌘K on a Mac (there Ctrl+K deletes to the end of the line), by the key's place so that it works in the Korean layout too. */
export function useQuickSearchKey(onOpen: () => void) {
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.code !== 'KeyK' || (IS_MAC ? !e.metaKey || e.ctrlKey : !e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey) return
      e.preventDefault()
      // Not on top of a dialog: leaving from there would drop what was typed in it.
      if (!document.querySelector('[role="dialog"], [role="alertdialog"]')) onOpen()
    }
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  }, [onOpen])
}
