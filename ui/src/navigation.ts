// The app's sections and their sub-pages, in menu order: the one list the
// sidebar draws from (and that page titles can read from once the page
// wrappers stop drawing their own tab rows).
//
// Labels are keys in the `navigation` namespace. Permission predicates mirror
// the gates the page wrappers apply today, plus the server-side permission of
// pages whose main request a role may not make. Hiding an entry is a
// convenience, never a boundary — the server refuses the endpoints regardless (#222).
import type { ComponentType } from 'react'
import {
  IconAccess,
  IconCert,
  IconGrid,
  IconLock,
  IconLogs,
  IconPulse,
  IconRedirect,
  IconServer,
  IconSettings,
  IconShield,
  type IconProps,
} from './components/ui/icons'

/** What usePermissions() returns, as far as navigation needs it. */
export interface NavPermissions {
  can: (permission: string) => boolean
  canArea: (area: string) => boolean
}

export type NavPredicate = (perms: NavPermissions) => boolean

export interface NavSubPage {
  /** The page wrapper's `subTab` value. */
  key: string
  /**
   * The sub-page's own route. It need not start with the section's basePath:
   * a section may list a page that lives under another prefix, and the
   * section still expands for it (matching is by these routes first).
   */
  route: string
  /** Key in the `navigation` namespace. */
  labelKey: string
  /** Hidden when this returns false. Omitted: visible whenever the section is. */
  visible?: NavPredicate
  /** Sub-pages are drawn in runs; a new value starts a run with a small gap (Settings). */
  group?: string
  /**
   * Optional caption above the run this sub-page starts (a `navigation` key).
   * A run also starts wherever this changes.
   */
  groupLabelKey?: string
}

export interface NavSection {
  key: string
  /** Where the section link goes when it has no visible sub-page (the route's default). */
  route: string
  /** Every route of the section starts with this. */
  basePath: string
  labelKey: string
  icon: ComponentType<IconProps>
  visible: NavPredicate
  subPages?: NavSubPage[]
}

export interface NavGroup {
  key: string
  /** Heading above the group. None for the first group. */
  labelKey?: string
  sections: NavSection[]
}

const area = (name: string): NavPredicate => (p) => p.canArea(name)
const perm = (name: string): NavPredicate => (p) => p.can(name)

const WAF_SUB_PAGES: NavSubPage[] = [
  { key: 'settings', route: '/waf/settings', labelKey: 'subTabs.waf.ruleSettings' },
  { key: 'banned-ips', route: '/waf/banned-ips', labelKey: 'subTabs.waf.bannedIps' },
  { key: 'uri-blocks', route: '/waf/uri-blocks', labelKey: 'subTabs.waf.uriBlocks' },
  { key: 'global-geo', route: '/waf/global-geo', labelKey: 'subTabs.waf.globalGeo' },
  { key: 'global-bot-filter', route: '/waf/global-bot-filter', labelKey: 'subTabs.waf.globalBotFilter' },
  { key: 'global-security-headers', route: '/waf/global-security-headers', labelKey: 'subTabs.waf.globalSecurityHeaders' },
  { key: 'global-cloud', route: '/waf/global-cloud', labelKey: 'subTabs.waf.globalCloud' },
  { key: 'global-rate-limit', route: '/waf/global-rate-limit', labelKey: 'subTabs.waf.globalRateLimit' },
  { key: 'global-fail2ban', route: '/waf/global-fail2ban', labelKey: 'subTabs.waf.globalFail2ban' },
  { key: 'global-waf', route: '/waf/global-waf', labelKey: 'subTabs.waf.globalWAF' },
  { key: 'exploit-rules', route: '/waf/exploit-rules', labelKey: 'subTabs.waf.exploitRules' },
  { key: 'fail2ban', route: '/waf/fail2ban', labelKey: 'subTabs.waf.fail2ban' },
  { key: 'tester', route: '/waf/tester', labelKey: 'subTabs.waf.tester' },
]

const CERTIFICATE_SUB_PAGES: NavSubPage[] = [
  { key: 'certificates', route: '/certificates/list', labelKey: 'subTabs.certificates.list' },
  { key: 'history', route: '/certificates/history', labelKey: 'subTabs.certificates.history' },
  { key: 'dns-providers', route: '/certificates/dns-providers', labelKey: 'subTabs.certificates.dnsProviders' },
  { key: 'ddns', route: '/certificates/ddns', labelKey: 'subTabs.certificates.ddns' },
]

const LOG_SUB_PAGES: NavSubPage[] = [
  { key: 'access', route: '/logs/access', labelKey: 'subTabs.logs.access' },
  { key: 'waf-events', route: '/logs/waf-events', labelKey: 'subTabs.logs.wafEvents' },
  { key: 'bot-filter', route: '/logs/bot-filter', labelKey: 'subTabs.logs.botFilter' },
  { key: 'exploit-blocks', route: '/logs/exploit-blocks', labelKey: 'subTabs.logs.exploitBlocks' },
  { key: 'stream', route: '/logs/stream', labelKey: 'subTabs.logs.stream' },
  { key: 'system', route: '/logs/system', labelKey: 'subTabs.logs.system' },
  // GET /audit-logs needs audit:read; the raw files list lives under /system-settings.
  { key: 'audit', route: '/logs/audit', labelKey: 'subTabs.logs.audit', visible: perm('audit:read') },
  { key: 'raw-files', route: '/logs/raw-files', labelKey: 'subTabs.logs.rawFiles', visible: perm('settings:read') },
]

// Same order, runs and gates as the tab row in pages/SettingsPage.tsx.
const SETTINGS_SUB_PAGES: NavSubPage[] = [
  { key: 'global', route: '/settings/global', labelKey: 'subTabs.settings.global', visible: area('settings'), group: 'general' },
  { key: 'ssl', route: '/settings/ssl', labelKey: 'subTabs.settings.ssl', visible: area('settings'), group: 'general' },
  { key: 'error-pages', route: '/settings/error-pages', labelKey: 'subTabs.settings.errorPages', visible: area('settings'), group: 'general' },
  { key: 'captcha', route: '/settings/captcha', labelKey: 'subTabs.settings.captcha', visible: area('settings'), group: 'security' },
  { key: 'geoip', route: '/settings/geoip', labelKey: 'subTabs.settings.geoip', visible: area('settings'), group: 'security' },
  { key: 'botfilter', route: '/settings/botfilter', labelKey: 'subTabs.settings.botfilter', visible: area('settings'), group: 'security' },
  { key: 'waf-auto-ban', route: '/settings/waf-auto-ban', labelKey: 'subTabs.settings.wafAutoBan', visible: area('settings'), group: 'security' },
  { key: 'filter-subscriptions', route: '/settings/filter-subscriptions', labelKey: 'subTabs.settings.filterSubscriptions', visible: area('settings'), group: 'security' },
  { key: 'trusted-proxies', route: '/settings/trusted-proxies', labelKey: 'subTabs.settings.trustedProxies', visible: area('settings'), group: 'security' },
  { key: 'dns-entries', route: '/settings/dns-entries', labelKey: 'subTabs.settings.dnsEntries', visible: area('settings'), group: 'security' },
  { key: 'users', route: '/settings/users', labelKey: 'subTabs.settings.users', visible: area('user'), group: 'access' },
  { key: 'roles', route: '/settings/roles', labelKey: 'subTabs.settings.roles', visible: area('role'), group: 'access' },
  { key: 'sso', route: '/settings/sso', labelKey: 'subTabs.settings.sso', visible: area('user'), group: 'access' },
  { key: 'maintenance', route: '/settings/maintenance', labelKey: 'subTabs.settings.maintenance', visible: area('settings'), group: 'operations' },
  { key: 'backups', route: '/settings/backups', labelKey: 'subTabs.settings.backups', visible: area('backup'), group: 'operations' },
  { key: 'system-logs', route: '/settings/system-logs', labelKey: 'subTabs.settings.systemLogs', visible: area('settings'), group: 'operations' },
  { key: 'cloudflare-tunnel', route: '/settings/cloudflare-tunnel', labelKey: 'subTabs.settings.cloudflareTunnel', visible: area('settings'), group: 'operations' },
  { key: 'notifications', route: '/settings/notifications', labelKey: 'subTabs.settings.notifications', visible: area('settings'), group: 'operations' },
]

export const NAV_GROUPS: NavGroup[] = [
  {
    key: 'main',
    sections: [
      { key: 'dashboard', route: '/dashboard', basePath: '/dashboard', labelKey: 'menu.dashboard', icon: IconGrid, visible: area('dashboard') },
      { key: 'traffic', route: '/traffic', basePath: '/traffic', labelKey: 'menu.traffic', icon: IconPulse, visible: (p) => p.can('dashboard:read') },
    ],
  },
  {
    key: 'hosts',
    labelKey: 'sidebar.groups.hosts',
    sections: [
      { key: 'proxy-hosts', route: '/proxy-hosts', basePath: '/proxy-hosts', labelKey: 'menu.proxyHosts', icon: IconServer, visible: area('proxy') },
      { key: 'redirects', route: '/redirects', basePath: '/redirects', labelKey: 'menu.redirects', icon: IconRedirect, visible: area('redirect') },
    ],
  },
  {
    key: 'security',
    labelKey: 'sidebar.groups.security',
    sections: [
      { key: 'waf', route: '/waf/settings', basePath: '/waf', labelKey: 'menu.wafBanIp', icon: IconShield, visible: area('waf'), subPages: WAF_SUB_PAGES },
      { key: 'access', route: '/access/lists', basePath: '/access', labelKey: 'menu.accessControl', icon: IconAccess, visible: area('access') },
      { key: 'auth-providers', route: '/auth-providers', basePath: '/auth-providers', labelKey: 'menu.authProviders', icon: IconLock, visible: area('authprovider') },
    ],
  },
  {
    key: 'operations',
    labelKey: 'sidebar.groups.operations',
    sections: [
      { key: 'certificates', route: '/certificates/list', basePath: '/certificates', labelKey: 'menu.certificates', icon: IconCert, visible: area('certificate'), subPages: CERTIFICATE_SUB_PAGES },
      { key: 'logs', route: '/logs/access', basePath: '/logs', labelKey: 'menu.logs', icon: IconLogs, visible: area('logs'), subPages: LOG_SUB_PAGES },
      {
        key: 'settings',
        route: '/settings/global',
        basePath: '/settings',
        labelKey: 'menu.settings',
        icon: IconSettings,
        visible: (p) => ['settings', 'backup', 'user', 'role', 'apitoken'].some((a) => p.canArea(a)),
        subPages: SETTINGS_SUB_PAGES,
      },
    ],
  },
]

export const NAV_SECTIONS: NavSection[] = NAV_GROUPS.flatMap((g) => g.sections)

/** `pathname` is `route` or a page below it. */
function matchesRoute(route: string, pathname: string): boolean {
  return pathname === route || pathname.startsWith(`${route}/`)
}

/**
 * The section and sub-page that `pathname` belongs to. Sub-page routes are
 * matched first (a section may list a page under another prefix); a path no
 * sub-page claims falls back to the section whose basePath it is under.
 */
export function findNavLocation(pathname: string): { section?: NavSection; subPage?: NavSubPage } {
  for (const section of NAV_SECTIONS) {
    const subPage = section.subPages?.find((s) => matchesRoute(s.route, pathname))
    if (subPage) return { section, subPage }
  }
  return { section: NAV_SECTIONS.find((s) => matchesRoute(s.basePath, pathname)) }
}

/** True when `pathname` belongs to the section (it is the one expanded in the sidebar). */
export function isInSection(section: NavSection, pathname: string): boolean {
  return findNavLocation(pathname).section === section
}

export function visibleSubPages(section: NavSection, perms: NavPermissions): NavSubPage[] {
  return (section.subPages ?? []).filter((s) => !s.visible || s.visible(perms))
}

/** Consecutive sub-pages drawn together; a run starts where `group` or `groupLabelKey` changes. */
export interface NavSubPageRun {
  labelKey?: string
  items: NavSubPage[]
}

export function subPageRuns(subPages: NavSubPage[]): NavSubPageRun[] {
  const runs: NavSubPageRun[] = []
  subPages.forEach((sub, i) => {
    const prev = subPages[i - 1]
    if (!prev || prev.group !== sub.group || prev.groupLabelKey !== sub.groupLabelKey) {
      runs.push({ labelKey: sub.groupLabelKey, items: [sub] })
    } else {
      runs[runs.length - 1].items.push(sub)
    }
  })
  return runs
}

/**
 * Where the section link goes: its first sub-page the caller may open, so a
 * restricted role is not sent to a page that only says "no permission".
 */
export function sectionTarget(section: NavSection, perms: NavPermissions): string {
  return visibleSubPages(section, perms)[0]?.route ?? section.route
}
