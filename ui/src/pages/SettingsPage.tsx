import { useTranslation } from 'react-i18next'
import GlobalSettings from '../components/GlobalSettings'
import ChallengeSettings from '../components/ChallengeSettings'
import GeoIPSettings from '../components/GeoIPSettings'
import SSLACMESettings from '../components/SSLACMESettings'
import MaintenanceSettings from '../components/MaintenanceSettings'
import BackupManager from '../components/BackupManager'
import BotFilterSettings from '../components/BotFilterSettings'
import WAFAutoBanSettings from '../components/WAFAutoBanSettings'
import TrustedProxySettings from '../components/settings/TrustedProxySettings'
import DnsEntrySettings from '../components/settings/DnsEntrySettings'
import SystemLogSettings from '../components/SystemLogSettings'
import FilterSubscriptionList from '../components/FilterSubscriptionList'
import CloudflareTunnelSettings from '../components/settings/CloudflareTunnelSettings'
import RoleManager from '../components/settings/RoleManager'
import SSOProviderManager from '../components/settings/SSOProviderManager'
import NotificationChannelManager from '../components/settings/NotificationChannelManager'
import UserManager from '../components/settings/UserManager'
import ErrorPageSettings from '../components/settings/error-pages/ErrorPageSettings'
import { usePermissions } from '../hooks/usePermissions'
import { NoPermissionPage } from '../components/shell/RouteGuard'
import { AutoBanTabs } from '../components/shell/PageTrail'

type SubTab =
  | 'global'
  | 'captcha'
  | 'geoip'
  | 'ssl'
  | 'maintenance'
  | 'backups'
  | 'botfilter'
  | 'waf-auto-ban'
  | 'trusted-proxies'
  | 'dns-entries'
  | 'system-logs'
  | 'filter-subscriptions'
  | 'cloudflare-tunnel'
  | 'users'
  | 'roles'
  | 'sso'
  | 'notifications'
  | 'error-pages'

export default function SettingsPage({ subTab }: { subTab: SubTab }) {
  const { t } = useTranslation('navigation')
  // Sub-tabs the caller has no permission for are hidden. Convenience only —
  // the server refuses the underlying endpoints regardless. (#222)
  const { canArea } = usePermissions()

  // The sub-pages this role may open. The sidebar lists them (navigation.ts,
  // same gates; two sit under Blocking and WAF); here they only decide whether
  // the requested one is shown or refused.
  const groups: { label: string; items: { key: SubTab; label: string }[] }[] = [
    {
      label: t('subTabs.settings.groups.general'),
      items: canArea('settings')
        ? [
          { key: 'global' as SubTab, label: t('subTabs.settings.global') },
          { key: 'ssl' as SubTab, label: t('subTabs.settings.ssl') },
          { key: 'error-pages' as SubTab, label: t('subTabs.settings.errorPages') },
        ]
        : [],
    },
    {
      label: t('subTabs.settings.groups.security'),
      items: canArea('settings')
        ? [
          { key: 'captcha' as SubTab, label: t('subTabs.settings.captcha') },
          { key: 'geoip' as SubTab, label: t('subTabs.settings.geoip') },
          { key: 'botfilter' as SubTab, label: t('subTabs.settings.botfilter') },
          { key: 'waf-auto-ban' as SubTab, label: t('subTabs.settings.wafAutoBan') },
          { key: 'trusted-proxies' as SubTab, label: t('subTabs.settings.trustedProxies') },
          { key: 'dns-entries' as SubTab, label: t('subTabs.settings.dnsEntries') },
        ]
        : [],
    },
    {
      // Listed under Blocking; its API is the WAF area's.
      label: t('subTabs.settings.filterSubscriptions'),
      items: canArea('waf') ? [{ key: 'filter-subscriptions' as SubTab, label: t('subTabs.settings.filterSubscriptions') }] : [],
    },
    {
      label: t('subTabs.settings.groups.access'),
      items: [
        ...(canArea('user') ? [{ key: 'users' as SubTab, label: t('subTabs.settings.users') }] : []),
        ...(canArea('role') ? [{ key: 'roles' as SubTab, label: t('subTabs.settings.roles') }] : []),
        ...(canArea('user') ? [{ key: 'sso' as SubTab, label: t('subTabs.settings.sso') }] : []),
      ],
    },
    {
      label: t('subTabs.settings.groups.operations'),
      items: [
        ...(canArea('settings') ? [{ key: 'maintenance' as SubTab, label: t('subTabs.settings.maintenance') }] : []),
        ...(canArea('backup') ? [{ key: 'backups' as SubTab, label: t('subTabs.settings.backups') }] : []),
        ...(canArea('settings')
          ? [
            { key: 'system-logs' as SubTab, label: t('subTabs.settings.systemLogs') },
            { key: 'cloudflare-tunnel' as SubTab, label: t('subTabs.settings.cloudflareTunnel') },
            { key: 'notifications' as SubTab, label: t('subTabs.settings.notifications') },
          ]
          : []),
      ],
    },
  ]

  const visibleGroups = groups.filter((g) => g.items.length > 0)
  const visibleKeys = new Set(visibleGroups.flatMap((g) => g.items.map((i) => i.key)))

  // Reaching a settings sub-tab the role cannot use (a bookmark, a typed URL)
  // would otherwise render a full tab bar whose every request 403s. Say so
  // instead. The server is what actually refuses; this is just honest UI.
  // RouteGuard already stops such a route with the same screen (same gates).
  if (!visibleKeys.has(subTab)) {
    return <NoPermissionPage />
  }

  return (
    <div className="space-y-6">
      {subTab === 'waf-auto-ban' && <AutoBanTabs />}
      {subTab === 'global' && <GlobalSettings />}
      {subTab === 'captcha' && <ChallengeSettings />}
      {subTab === 'geoip' && <GeoIPSettings />}
      {subTab === 'botfilter' && <BotFilterSettings />}
      {subTab === 'waf-auto-ban' && <WAFAutoBanSettings />}
      {subTab === 'trusted-proxies' && <TrustedProxySettings />}
      {subTab === 'dns-entries' && <DnsEntrySettings />}
      {subTab === 'ssl' && <SSLACMESettings />}
      {subTab === 'maintenance' && <MaintenanceSettings />}
      {subTab === 'backups' && <BackupManager />}
      {subTab === 'system-logs' && <SystemLogSettings />}
      {subTab === 'filter-subscriptions' && <FilterSubscriptionList />}
      {subTab === 'cloudflare-tunnel' && <CloudflareTunnelSettings />}
      {subTab === 'users' && <UserManager />}
      {subTab === 'roles' && <RoleManager />}
      {subTab === 'sso' && <SSOProviderManager />}
      {subTab === 'notifications' && <NotificationChannelManager />}
      {subTab === 'error-pages' && <ErrorPageSettings />}
    </div>
  )
}
