export interface WafObservation {
  would_block: number
  matched: number
  last_seen?: string
}

export type ObservationVerdict = 'normal' | 'unsure' | 'attack'

export interface ObservationGroup {
  rules: { rule_id: number; message: string }[]
  attack_type?: string
  target?: string
  path: string
  paths: number
  methods: string[]
  requests: number
  clients: number
  days: number
  accepted: number
  unknown: number
  refused: number
  from_home: number
  verdict: ObservationVerdict
  reasons: string[]
  allowed: boolean
  offer?: { rule_ids: number[]; scope_type: 'host' | 'uri' | 'param'; scope_value: string }
  unreadable_body?: boolean
  log_id: string
  log_created_at: string
}

/** What a host whose WAF only logs would have blocked, and what else would start with blocking. */
export interface HostObservation extends WafObservation {
  since?: string
  refused_anyway: number
  groups: ObservationGroup[]
  too_many?: boolean
  /** Smaller groups that are counted and not listed. */
  more_groups?: number
  auto_ban?: { addresses: number; from_home: boolean }
  /** Whether automatic bans are on is not for this role to see. */
  auto_ban_hidden?: boolean
  fail2ban: boolean
  one_address?: string
}
