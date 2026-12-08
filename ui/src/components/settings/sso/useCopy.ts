import { useState } from 'react'

/** Copies a value and remembers which one, for a "Copied" label that clears after 1.5 s. */
export function useCopy() {
  const [copied, setCopied] = useState('')
  const copy = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(value)
      setTimeout(() => setCopied(''), 1500)
    } catch {
      /* clipboard is unavailable over plain http; the field is selectable anyway */
    }
  }
  return { copied, copy }
}
