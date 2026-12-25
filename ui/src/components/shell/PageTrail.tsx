import { useTranslation } from 'react-i18next'
import { Link, useLocation } from 'react-router-dom'
import { usePermissions } from '../../hooks/usePermissions'
import { findNavLocation, isPathOffered, listedAs } from '../../navigation'
import { IconChevronLeft, Tab, Tabs } from '../ui'

/** On a page the sidebar does not list: the way back to the one it is reached from. */
export function BackToListed() {
  const { t } = useTranslation('navigation')
  const perms = usePermissions()
  const { section, subPage } = findNavLocation(useLocation().pathname)
  const listed = section && subPage && listedAs(section, subPage, perms)
  if (!listed?.route || listed === subPage) return null
  return (
    <Link to={listed.route} className="-mb-3 inline-flex w-fit items-center gap-1 rounded-control-sm text-sm font-semibold text-fg-muted hover:text-fg">
      <IconChevronLeft size={16} />
      {t(listed.labelKey)}
    </Link>
  )
}

const AUTO_BANS = [
  ['/waf/fail2ban', 'autoBans.perHost'],
  ['/waf/global-fail2ban', 'autoBans.unknown'],
  ['/settings/waf-auto-ban', 'autoBans.waf'],
] as const

/** The three pages of automatic bans, which the sidebar lists as one. */
export function AutoBanTabs() {
  const { t } = useTranslation('navigation')
  const perms = usePermissions()
  const { pathname } = useLocation()
  const pages = AUTO_BANS.filter(([route]) => isPathOffered(route, perms))
  if (pages.length < 2) return null
  return (
    <Tabs kind="nav" aria-label={t('autoBans.label')}>
      {pages.map(([route, label]) => <Tab key={route} as={Link} to={route} selected={pathname === route}>{t(label)}</Tab>)}
    </Tabs>
  )
}
