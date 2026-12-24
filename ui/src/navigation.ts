// The app's sections and their sub-pages, in menu order: the one list the
// sidebar and the mobile top bar's location line draw from. The page wrappers
// only render the sub-page of their route and do not list the others.
//
// Labels are keys in the `navigation` namespace. Permission predicates mirror
// the gates the page wrappers apply today, plus the server-side permission of
// pages whose main request a role may not make. Hiding an entry is a
// convenience, never a boundary — the server refuses the endpoints regardless (#222).
import type { ComponentType } from 'react'
import {
  IconAccess,
  IconBan,
  IconCert,
  IconGlobe,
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

/** A dialog a sub-page entry opens in place of a page: the account dialog's tab. */
export type NavDialog = 'api-tokens' | 'info'

export interface NavSubPage {
  /** The page wrapper's `subTab` value. */
  key: string
  /**
   * The sub-page's own route. It need not start with the section's basePath:
   * a section may list a page that lives under another prefix, and the
   * section still expands for it (matching is by these routes first).
   * Absent on an entry that opens a dialog: it is never the current page.
   */
  route?: string
  /** Opens this dialog instead of a page. */
  dialog?: NavDialog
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
  /** See NavSection.writeArea. Not inherited from the section. */
  writeArea?: string
}

export interface NavSection {
  key: string
  /** Where the section link goes when it has no visible sub-page (the route's default). */
  route: string
  /**
   * Paths under this that no sub-page lists belong to the section (a redirect
   * like /waf, a detail page). Omitted when the sub-pages' routes are all of it.
   */
  basePath?: string
  labelKey: string
  icon: ComponentType<IconProps>
  /** Hue of the icon in the colourful theme (themes.css). */
  hue: 1 | 2 | 3 | 4 | 5 | 6
  visible: NavPredicate
  subPages?: NavSubPage[]
  /**
   * The one permission area whose `:write` lets the caller change this page.
   * Without it the page header says the page is read-only. Omitted where the
   * page has nothing to change or its changes span several areas.
   */
  writeArea?: string
}

export interface NavGroup {
  key: string
  /** Heading above the group. None for the first group. */
  labelKey?: string
  sections: NavSection[]
}

const area = (name: string): NavPredicate => (p) => p.canArea(name)
const perm = (name: string): NavPredicate => (p) => p.can(name)

/** Visible when the caller may open at least one of the sub-pages. */
const anyOf = (subPages: NavSubPage[]): NavPredicate => (p) => subPages.some((s) => !s.visible || s.visible(p))

// The Security group's three sections list pages of the WAF wrapper (gated by
// the waf area, as the old single WAF section was) and two Settings pages,
// which keep the settings gate SettingsPage applies to them.
const BLOCKING_SUB_PAGES: NavSubPage[] = [
  { key: 'banned-ips', route: '/waf/banned-ips', labelKey: 'sidebar.items.bannedIps', visible: area('waf'), writeArea: 'waf' },
  { key: 'block-check', route: '/waf/block-check', labelKey: 'sidebar.items.blockCheck', visible: area('waf') },
  { key: 'uri-blocks', route: '/waf/uri-blocks', labelKey: 'sidebar.items.uriBlocks', visible: area('waf') },
  { key: 'fail2ban', route: '/waf/fail2ban', labelKey: 'sidebar.items.fail2ban', visible: area('waf'), writeArea: 'proxy' },
  { key: 'global-fail2ban', route: '/waf/global-fail2ban', labelKey: 'sidebar.items.globalFail2ban', visible: area('waf'), writeArea: 'waf' },
  { key: 'filter-subscriptions', route: '/settings/filter-subscriptions', labelKey: 'sidebar.items.filterSubscriptions', visible: area('settings'), writeArea: 'waf' },
]

const WAF_SUB_PAGES: NavSubPage[] = [
  { key: 'settings', route: '/waf/settings', labelKey: 'sidebar.items.wafPolicy', visible: area('waf'), writeArea: 'waf' },
  { key: 'exploit-rules', route: '/waf/exploit-rules', labelKey: 'sidebar.items.exploitRules', visible: area('waf') },
  { key: 'waf-auto-ban', route: '/settings/waf-auto-ban', labelKey: 'sidebar.items.autoBan', visible: area('settings'), writeArea: 'settings' },
  { key: 'tester', route: '/waf/tester', labelKey: 'sidebar.items.tester', visible: area('waf'), writeArea: 'waf' },
]

const GLOBAL_DEFAULT_SUB_PAGES: NavSubPage[] = [
  { key: 'global-waf', route: '/waf/global-waf', labelKey: 'sidebar.items.globalWaf', visible: area('waf'), writeArea: 'waf' },
  { key: 'global-geo', route: '/waf/global-geo', labelKey: 'sidebar.items.globalGeo', visible: area('waf'), writeArea: 'waf' },
  { key: 'global-bot-filter', route: '/waf/global-bot-filter', labelKey: 'sidebar.items.globalBotFilter', visible: area('waf'), writeArea: 'waf' },
  { key: 'global-rate-limit', route: '/waf/global-rate-limit', labelKey: 'sidebar.items.globalRateLimit', visible: area('waf'), writeArea: 'waf' },
  { key: 'global-cloud', route: '/waf/global-cloud', labelKey: 'sidebar.items.globalCloud', visible: area('waf'), writeArea: 'waf' },
  { key: 'global-security-headers', route: '/waf/global-security-headers', labelKey: 'sidebar.items.globalSecurityHeaders', visible: area('waf'), writeArea: 'waf' },
]

const CERTIFICATE_SUB_PAGES: NavSubPage[] = [
  { key: 'certificates', route: '/certificates/list', labelKey: 'subTabs.certificates.list', writeArea: 'certificate' },
  { key: 'history', route: '/certificates/history', labelKey: 'subTabs.certificates.history' },
  { key: 'dns-providers', route: '/certificates/dns-providers', labelKey: 'subTabs.certificates.dnsProviders', visible: area('dnsprovider'), writeArea: 'dnsprovider' },
  { key: 'ddns', route: '/certificates/ddns', labelKey: 'subTabs.certificates.ddns', visible: area('ddns'), writeArea: 'ddns' },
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
  { key: 'raw-files', route: '/logs/raw-files', labelKey: 'subTabs.logs.rawFiles', visible: perm('settings:read'), writeArea: 'settings' },
]

// The gates are the ones pages/SettingsPage.tsx applies. Filter subscriptions
// and WAF auto-ban are Settings pages listed under Blocking and WAF.
const SETTINGS_SUB_PAGES: NavSubPage[] = [
  { key: 'global', route: '/settings/global', labelKey: 'subTabs.settings.global', visible: area('settings'), groupLabelKey: 'subTabs.settings.groups.general', writeArea: 'settings' },
  { key: 'ssl', route: '/settings/ssl', labelKey: 'subTabs.settings.ssl', visible: area('settings'), groupLabelKey: 'subTabs.settings.groups.general', writeArea: 'settings' },
  { key: 'error-pages', route: '/settings/error-pages', labelKey: 'subTabs.settings.errorPages', visible: area('settings'), groupLabelKey: 'subTabs.settings.groups.general', writeArea: 'settings' },
  { key: 'trusted-proxies', route: '/settings/trusted-proxies', labelKey: 'subTabs.settings.trustedProxies', visible: area('settings'), groupLabelKey: 'subTabs.settings.groups.general', writeArea: 'settings' },
  { key: 'dns-entries', route: '/settings/dns-entries', labelKey: 'subTabs.settings.dnsEntries', visible: area('settings'), groupLabelKey: 'subTabs.settings.groups.general' },
  { key: 'captcha', route: '/settings/captcha', labelKey: 'subTabs.settings.captcha', visible: area('settings'), groupLabelKey: 'subTabs.settings.groups.security', writeArea: 'settings' },
  { key: 'geoip', route: '/settings/geoip', labelKey: 'sidebar.items.geoipDatabase', visible: area('settings'), groupLabelKey: 'subTabs.settings.groups.security', writeArea: 'settings' },
  { key: 'botfilter', route: '/settings/botfilter', labelKey: 'sidebar.items.botLists', visible: area('settings'), groupLabelKey: 'subTabs.settings.groups.security', writeArea: 'settings' },
  { key: 'users', route: '/settings/users', labelKey: 'subTabs.settings.users', visible: area('user'), groupLabelKey: 'subTabs.settings.groups.access', writeArea: 'user' },
  { key: 'roles', route: '/settings/roles', labelKey: 'subTabs.settings.roles', visible: area('role'), groupLabelKey: 'subTabs.settings.groups.access', writeArea: 'role' },
  { key: 'sso', route: '/settings/sso', labelKey: 'subTabs.settings.sso', visible: area('user'), groupLabelKey: 'subTabs.settings.groups.access', writeArea: 'user' },
  { key: 'api-tokens', dialog: 'api-tokens', labelKey: 'subTabs.settings.apiTokens', visible: perm('apitoken:read'), groupLabelKey: 'subTabs.settings.groups.access' },
  { key: 'maintenance', route: '/settings/maintenance', labelKey: 'subTabs.settings.maintenance', visible: area('settings'), groupLabelKey: 'subTabs.settings.groups.operations', writeArea: 'settings' },
  { key: 'backups', route: '/settings/backups', labelKey: 'subTabs.settings.backups', visible: area('backup'), groupLabelKey: 'subTabs.settings.groups.operations' },
  { key: 'system-logs', route: '/settings/system-logs', labelKey: 'sidebar.items.systemLogCollection', visible: area('settings'), groupLabelKey: 'subTabs.settings.groups.operations', writeArea: 'settings' },
  { key: 'cloudflare-tunnel', route: '/settings/cloudflare-tunnel', labelKey: 'subTabs.settings.cloudflareTunnel', visible: area('settings'), groupLabelKey: 'subTabs.settings.groups.operations', writeArea: 'settings' },
  { key: 'notifications', route: '/settings/notifications', labelKey: 'subTabs.settings.notifications', visible: area('settings'), groupLabelKey: 'subTabs.settings.groups.operations', writeArea: 'settings' },
]

export const NAV_GROUPS: NavGroup[] = [
  {
    key: 'main',
    sections: [
      { key: 'dashboard', route: '/dashboard', basePath: '/dashboard', labelKey: 'menu.dashboard', icon: IconGrid, hue: 1, visible: area('dashboard') },
      { key: 'traffic', route: '/traffic', basePath: '/traffic', labelKey: 'menu.traffic', icon: IconPulse, hue: 3, visible: (p) => p.can('dashboard:read') },
    ],
  },
  {
    key: 'hosts',
    labelKey: 'sidebar.groups.hosts',
    sections: [
      { key: 'proxy-hosts', route: '/proxy-hosts', basePath: '/proxy-hosts', labelKey: 'menu.proxyHosts', icon: IconServer, hue: 1, visible: area('proxy'), writeArea: 'proxy' },
      { key: 'redirects', route: '/redirects', basePath: '/redirects', labelKey: 'menu.redirects', icon: IconRedirect, hue: 2, visible: area('redirect'), writeArea: 'redirect' },
    ],
  },
  {
    key: 'security',
    labelKey: 'sidebar.groups.security',
    sections: [
      { key: 'blocking', route: '/waf/banned-ips', labelKey: 'sidebar.sections.blocking', icon: IconBan, hue: 5, visible: anyOf(BLOCKING_SUB_PAGES), subPages: BLOCKING_SUB_PAGES },
      { key: 'waf', route: '/waf/settings', basePath: '/waf', labelKey: 'sidebar.sections.waf', icon: IconShield, hue: 4, visible: anyOf(WAF_SUB_PAGES), subPages: WAF_SUB_PAGES },
      { key: 'global-defaults', route: '/waf/global-waf', labelKey: 'sidebar.sections.globalDefaults', icon: IconGlobe, hue: 3, visible: anyOf(GLOBAL_DEFAULT_SUB_PAGES), subPages: GLOBAL_DEFAULT_SUB_PAGES },
      { key: 'access', route: '/access/lists', basePath: '/access', labelKey: 'menu.accessControl', icon: IconAccess, hue: 6, visible: area('access'), writeArea: 'access' },
      { key: 'auth-providers', route: '/auth-providers', basePath: '/auth-providers', labelKey: 'menu.authProviders', icon: IconLock, hue: 2, visible: area('authprovider'), writeArea: 'authprovider' },
    ],
  },
  {
    key: 'operations',
    labelKey: 'sidebar.groups.operations',
    sections: [
      { key: 'certificates', route: '/certificates/list', basePath: '/certificates', labelKey: 'menu.certificates', icon: IconCert, hue: 3, visible: area('certificate'), subPages: CERTIFICATE_SUB_PAGES },
      { key: 'logs', route: '/logs/access', basePath: '/logs', labelKey: 'menu.logs', icon: IconLogs, hue: 4, visible: area('logs'), subPages: LOG_SUB_PAGES },
      {
        key: 'settings',
        route: '/settings/global',
        basePath: '/settings',
        labelKey: 'menu.settings',
        icon: IconSettings,
        hue: 6,
        // Shown when any of its pages is: a hand-kept area list once offered the
        // section to roles that could open none of them. (The API token entry is
        // a dialog, also reachable from the account name, so it does not count.)
        visible: anyOf(SETTINGS_SUB_PAGES.filter((s) => s.route)),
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
    const subPage = section.subPages?.find((s) => s.route !== undefined && matchesRoute(s.route, pathname))
    if (subPage) return { section, subPage }
  }
  return { section: NAV_SECTIONS.find((s) => s.basePath !== undefined && matchesRoute(s.basePath, pathname)) }
}

/**
 * The `navigation` key of the label the sidebar shows for `pathname`: the
 * sub-page's on a sub-page, otherwise the section's. Undefined for a path no
 * section claims.
 */
export function navLabelKey(pathname: string): string | undefined {
  const { section, subPage } = findNavLocation(pathname)
  return (subPage ?? section)?.labelKey
}

/**
 * The permission area whose `:write` lets the caller change the page at
 * `pathname` (see NavSection.writeArea). Undefined where the page has no
 * single one: then nothing is said about it.
 */
export function pageWriteArea(pathname: string): string | undefined {
  const { section, subPage } = findNavLocation(pathname)
  return subPage ? subPage.writeArea : section?.writeArea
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
  return visibleSubPages(section, perms).find((s) => s.route)?.route ?? section.route
}

/**
 * Whether the sidebar offers `pathname`: its section is shown and, when the path
 * is one of the section's sub-pages, so is that sub-page. Undefined for a path no
 * section claims (`/`, an unknown path), which this does not judge. The route
 * guard renders a page only when this is not false, so the guard and the sidebar
 * cannot disagree.
 */
export function isPathOffered(pathname: string, perms: NavPermissions): boolean | undefined {
  const { section, subPage } = findNavLocation(pathname)
  if (!section) return undefined
  if (!section.visible(perms)) return false
  return !subPage?.visible || subPage.visible(perms)
}

/**
 * The first page the sidebar offers, in menu order: where a role lands and where
 * the no-permission screen points. A section whose link leads to a page the role
 * cannot open (Settings with only API-token access) is skipped.
 */
export function firstOfferedPage(perms: NavPermissions): { section: NavSection; route: string } | undefined {
  for (const section of NAV_SECTIONS) {
    if (!section.visible(perms)) continue
    const route = sectionTarget(section, perms)
    if (isPathOffered(route, perms)) return { section, route }
  }
  return undefined
}
