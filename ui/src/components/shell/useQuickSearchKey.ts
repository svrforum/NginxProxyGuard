import { useEffect } from 'react'

/** Ctrl+K / ⌘K, by the key's place so that it works in the Korean layout too. */
export function useQuickSearchKey(onOpen: () => void) {
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.code !== 'KeyK' || !(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey) return
      e.preventDefault()
      // Not on top of a dialog: leaving from there would drop what was typed in it.
      if (!document.querySelector('[role="dialog"], [role="alertdialog"]')) onOpen()
    }
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  }, [onOpen])
}
