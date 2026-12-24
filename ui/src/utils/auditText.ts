import type { TFunction } from 'i18next'

/** The parts of an audit row that hold codes, and names NPG chose itself. */
interface AuditRow {
  action: string
  action_label: string
  resource_type?: string
  resource_name?: string
}

// Settings and groups of hosts have no name of their own, so the API stores a
// fixed one, in whichever language the code was written. Stored rows keep it.
const FIXED_NAMES: Record<string, string> = {
  'settings/전역 설정': 'audit.names.nginx',
  'settings/시스템 설정': 'audit.names.system',
  'settings/시스템 로그 설정': 'audit.names.systemLogs',
  'settings/GeoIP 데이터베이스': 'audit.names.geoip',
  'settings/로그 파일': 'audit.names.rawLogs',
  'settings/raw_log_reclaim': 'audit.names.rawCopies',
  'settings/error_pages': 'audit.names.errorPages',
  'settings/maintenance_page': 'audit.names.maintenancePage',
  'settings/CAPTCHA Challenge': 'audit.names.captcha',
  'settings/Cloud Provider': 'audit.names.cloud',
  'settings/Blocked Cloud Providers': 'audit.names.cloud',
  'settings/Global Cloud Provider Blocking': 'audit.names.cloud',
  'settings/Global WAF': 'audit.names.waf',
  'settings/Global Geo Restriction': 'audit.resources.geo_restriction',
  'settings/Global Bot Filter': 'audit.resources.bot_filter',
  'settings/Global Security Headers': 'audit.resources.security_headers',
  'settings/Global Rate Limit': 'audit.resources.rate_limit',
  'settings/dns_entry_settings': 'audit.names.allowedDomains',
  'settings/notification_channel_created': 'audit.names.channelAdded',
  'settings/notification_channel_updated': 'audit.names.channelEdited',
  'settings/notification_channel_deleted': 'audit.names.channelDeleted',
  'settings/sso_provider_created': 'audit.names.ssoAdded',
  'settings/sso_provider_updated': 'audit.names.ssoEdited',
  'settings/sso_provider_deleted': 'audit.names.ssoDeleted',
  'global_uri_block/global': 'audit.names.allHosts',
  'uri_block/bulk': 'audit.names.severalHosts',
  'fail2ban/(global)': 'audit.names.unknownDomains',
  'dns_entry/revoke': '', // the activity says it all
}

/** What was done, in the language of the screen. */
export const auditAction = (row: AuditRow, t: TFunction<'logs'>): string =>
  t(`audit.actions.${row.action}`, { defaultValue: row.action_label })

/** The kind of thing it was done to. An API call has its endpoint there, which stays as it is. */
export const auditType = (row: AuditRow, t: TFunction<'logs'>): string =>
  row.resource_type ? t(`audit.resources.${row.resource_type}`, { defaultValue: row.resource_type }) : ''

/** The thing itself: a domain, a file name, or one of the fixed names. */
export const auditName = (row: AuditRow, t: TFunction<'logs'>): string => {
  const fixed = FIXED_NAMES[`${row.resource_type}/${row.resource_name}`]
  return fixed === undefined ? (row.resource_name ?? '') : fixed && t(fixed)
}
