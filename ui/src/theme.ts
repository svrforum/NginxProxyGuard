import { useSyncExternalStore } from 'react'
import './themes.css'

/**
 * The colour theme: <html data-theme>, with its colours in themes.css. Light or
 * dark is a choice of its own (hooks/useDarkMode). Both are kept in the browser,
 * so the sign-in page follows them too.
 */
export const THEMES = ['default', 'colorful', 'mint', 'lilac', 'sunset', 'ink'] as const
export type Theme = (typeof THEMES)[number]

const KEY = 'npg_theme'
const root = document.documentElement
const known = (name: string | null): Theme => THEMES.find((t) => t === name) ?? 'default'

export const currentTheme = (): Theme => known(root.getAttribute('data-theme'))

export function setTheme(theme: Theme) {
  root.setAttribute('data-theme', theme)
  try {
    localStorage.setItem(KEY, theme)
  } catch {
    // Storage is switched off: the theme lasts until the page is reloaded.
  }
}

function subscribe(onChange: () => void) {
  const observer = new MutationObserver(onChange)
  observer.observe(root, { attributes: true, attributeFilter: ['data-theme'] })
  return () => observer.disconnect()
}

export const useTheme = (): Theme => useSyncExternalStore(subscribe, currentTheme)

// Before the first paint, so the page does not change colour while it loads.
let saved: string | null = null
try {
  saved = localStorage.getItem(KEY)
} catch {
  // as above
}
root.setAttribute('data-theme', known(saved))
