import { useSyncExternalStore } from 'react'

/**
 * Token colours for what Tailwind utilities cannot reach: recharts and the
 * world map draw SVG through attributes (fill="", stroke=""), and an
 * attribute cannot hold var(). So the values are read from the CSS variables
 * in index.css, the same ones the bg-data-* / border-subtle utilities use,
 * and read again when the theme flips. Nothing in a chart hard-codes a hex.
 */
export interface ChartColors {
  /** Series shades, strongest first: --bg-data-1 … --bg-data-4 (data-4 is the grey "rest"). */
  data: readonly [string, string, string, string]
  /** Series that are different things: --bg-series-1, -2. The data ramp, unless the theme has hues for them. */
  series: readonly [string, string]
  accent: string
  success: string
  warning: string
  danger: string
  /** Grid lines and empty map land: --border-subtle. */
  grid: string
  /** Axis tick labels: --text-fg-subtle (5.2:1 on the surface). */
  axis: string
  fg: string
  fgMuted: string
  /** Card background; map borders are drawn in it so countries read as separate shapes. */
  surface: string
}

/** Current token values. Call it during render, or use useChartColors() to follow theme changes. */
export function chartColors(): ChartColors {
  const style = getComputedStyle(document.documentElement)
  const v = (name: string) => style.getPropertyValue(name).trim()
  return {
    data: [v('--bg-data-1'), v('--bg-data-2'), v('--bg-data-3'), v('--bg-data-4')],
    series: [v('--bg-series-1'), v('--bg-series-2')],
    accent: v('--bg-accent'),
    success: v('--bg-success'),
    warning: v('--bg-warning'),
    danger: v('--bg-danger'),
    grid: v('--border-subtle'),
    axis: v('--text-fg-subtle'),
    fg: v('--text-fg'),
    fgMuted: v('--text-fg-muted'),
    surface: v('--bg-surface'),
  }
}

// The theme is the `dark` class on <html> (hooks/useDarkMode) and its data-theme
// (theme.ts). Each caller of useDarkMode keeps its own state, so the element
// itself is what is watched.
function subscribe(onChange: () => void) {
  const observer = new MutationObserver(onChange)
  observer.observe(document.documentElement, { attributes: true, attributeFilter: ['class', 'data-theme'] })
  return () => observer.disconnect()
}

const currentTheme = () => `${document.documentElement.dataset.theme} ${document.documentElement.classList.contains('dark') ? 'dark' : 'light'}`

// One object per theme, so useSyncExternalStore sees a stable snapshot. Not
// kept while the stylesheet has not supplied the variables yet (empty values).
let cached: { theme: string; colors: ChartColors } | null = null
function snapshot(): ChartColors {
  const theme = currentTheme()
  if (cached?.theme === theme && cached.colors.data[0]) return cached.colors
  const colors = chartColors()
  // Still empty: hand back the same object, or React would see a new snapshot on every read.
  if (cached?.theme === theme && colors.data[0] === cached.colors.data[0]) return cached.colors
  cached = { theme, colors }
  return colors
}

/** chartColors(), re-read whenever the theme or light/dark changes. */
export function useChartColors(): ChartColors {
  return useSyncExternalStore(subscribe, snapshot)
}

/**
 * Recharts tooltip on the raised surface. These are HTML styles, so they can
 * point at the CSS variables directly and flip with the theme by themselves.
 */
export const chartTooltipStyle = {
  contentStyle: {
    backgroundColor: 'var(--bg-raised)',
    border: 'none',
    borderRadius: 12,
    boxShadow: 'var(--elevation-raised)',
    padding: '8px 12px',
  },
  labelStyle: { color: 'var(--text-fg-subtle)', fontSize: 12, marginBottom: 2 },
  itemStyle: { color: 'var(--text-fg)', fontSize: 13, padding: 0 },
} as const
