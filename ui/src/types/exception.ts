export type ExceptionKind =
  | 'trusted' | 'priority' | 'country' | 'access_list' | 'rate_limit' | 'paths'
  | 'waf_rule' | 'exploit_rule' | 'exploit_paths' | 'bot' | 'sign_in' | 'blocklist'

/** Something that is let past a protection. Without a host it applies to all, or to the `hosts` that use what it belongs to. */
export interface Exception {
  kind: ExceptionKind
  value?: string
  is_name?: boolean
  host_id?: string
  host?: string
  hosts?: number
  ref_id?: string
  ref_name?: string
  rule_id?: string
  scope_type?: 'host' | 'uri' | 'param'
  scope_value?: string
  reason?: string
  by?: string
  at?: string
  /** Why it changes nothing at the moment. */
  unused?: 'host_off' | 'feature_off' | 'no_host' | 'ignored'
}

export interface ExceptionList {
  items: Exception[]
  trusted_skip_waf: boolean
  /** Rows the caller may not see, by the permission they need. */
  hidden: Record<string, number>
}
