import { NAV_SECTIONS, allowedSubPages, type NavDialog, type NavPermissions } from '../../navigation'

/** A page, or a dialog a menu entry opens, as the quick search lists it. */
export interface QuickPage {
  id: string
  label: string
  /** The section it is in; empty for a section without sub-pages. */
  section: string
  route?: string
  dialog?: NavDialog
  keywords: string
}

/**
 * Every page the role may open, in menu order, then the account
 * dialog, which holds language, font and theme. `translate` resolves
 * `navigation` keys; `quickSearch.keywords.<route>` holds what else a page is
 * looked for by, mostly settings on it whose name the menu does not show.
 */
export function quickPages(perms: NavPermissions, translate: (key: string) => string): QuickPage[] {
  const keywords = (route: string) => {
    const key = `quickSearch.keywords.${route.slice(1).replace('/', '_')}`
    const text = translate(key)
    return text === key ? '' : text
  }
  const pages = NAV_SECTIONS.filter((s) => !s.visible || s.visible(perms)).flatMap((section): QuickPage[] => {
    const name = translate(section.labelKey)
    const pages = allowedSubPages(section, perms)
    if (pages.length === 0) {
      return [{ id: section.key, label: name, section: '', route: section.route, keywords: keywords(section.route) }]
    }
    return pages.map((page) => ({
      id: `${section.key}/${page.key}`,
      label: translate(page.labelKey),
      section: name,
      route: page.route,
      dialog: page.dialog,
      keywords: page.route ? keywords(page.route) : 'api token',
    }))
  })
  return [...pages, { id: 'account', label: translate('account.myAccount'), section: '', dialog: 'info', keywords: keywords('/account') }]
}

// "SSL / ACME" and "Fail2ban (per host)" are searched for as they once stood in the menu.
const words = (text: string) => text.toLowerCase().split(/[\s/()·,›>]+/).filter(Boolean)

/**
 * How well a query fits: every word has to be somewhere in the name, the
 * context or the keywords. 0 is no match; a name that starts with the query is best.
 */
export function matchScore(query: string, name: string, ...rest: string[]): number {
  const label = name.toLowerCase()
  const all = [label, ...rest.map((r) => r.toLowerCase())].join(' ')
  const wanted = words(query)
  if (wanted.length === 0 || !wanted.every((w) => all.includes(w))) return 0
  if (label.startsWith(wanted.join(' '))) return 4
  if (label.includes(wanted.join(' '))) return 3
  return wanted.some((w) => label.includes(w)) ? 2 : 1
}

/** The best matches first; equal ones keep their order. */
export function bestMatches<T>(items: T[], score: (item: T) => number, limit: number): T[] {
  return items
    .map((item) => ({ item, score: score(item) }))
    .filter((m) => m.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, limit)
    .map((m) => m.item)
}
