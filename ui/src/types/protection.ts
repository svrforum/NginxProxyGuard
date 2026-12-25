/** `default`: the host follows a default this role may not read. */
export type ProtectionLevel = 'off' | 'minimal' | 'normal' | 'strong' | 'custom' | 'default'
export type WafState = 'off' | 'log_only' | 'blocking'

/** A name for the exploit blocking and WAF values a host runs with. */
export interface HostProtection {
  level: ProtectionLevel
  waf: WafState
  sensitivity?: number
  score?: number
  block_exploits: boolean
  source: 'default' | 'host'
  since?: string
}

/** The fields of a host a level is a name for. */
export interface StoredProtection {
  block_exploits: boolean
  waf_use_global: boolean
  waf_enabled: boolean
  waf_mode: string
  waf_paranoia_level: number
  waf_anomaly_threshold: number
}

/** `default`: follows a default this role may not read. */
export type ProtectionState = 'on' | 'off' | 'default_on' | 'default_off' | 'default'
export type ProtectionKind = 'country' | 'cloud' | 'bots' | 'rate_limit' | 'headers' | 'fail2ban' | 'sign_in' | 'access_list'

export interface ProtectionOverviewHost {
  id: string
  name: string
  enabled: boolean
  proxy_type: 'http' | 'stream'
  config_status?: string
  tags: string[]
  protection?: HostProtection
  states?: Record<ProtectionKind, ProtectionState>
}

export interface ProtectionOverview {
  default?: HostProtection
  defaults?: Record<'country' | 'cloud' | 'bots' | 'rate_limit' | 'headers', boolean>
  hosts: ProtectionOverviewHost[]
}

export type ProtectionNote = 'stops_blocking' | 'starts_blocking' | 'blocks_unseen' | 'exploits_off' | 'exploits_stay_off' | 'holds_uploads'

export interface ProtectionChange {
  id: string
  name: string
  enabled: boolean
  before: HostProtection
  after: HostProtection
  /** What it had, and what it has now: values and expected of an undo. */
  stored: StoredProtection
  written: StoredProtection
  notes?: ProtectionNote[]
}

export interface ChangeProtectionRequest {
  host_ids?: string[]
  use_default?: boolean
  block_exploits?: boolean
  level?: Exclude<ProtectionLevel, 'custom' | 'default'>
  waf?: Exclude<WafState, 'off'>
  values?: Record<string, StoredProtection>
  expected?: Record<string, StoredProtection>
  dry_run?: boolean
}

export interface ChangeProtectionResponse {
  changes: ProtectionChange[]
  skipped: { id: string; name?: string; reason: 'stream' | 'missing' | 'unchanged' | 'changed' }[]
}

/** What a list of hosts can be narrowed to: a level, or what the WAF does. */
export const PROTECTION_FILTERS = ['off', 'minimal', 'normal', 'strong', 'custom', 'log_only', 'blocking'] as const
export type ProtectionFilter = (typeof PROTECTION_FILTERS)[number]
