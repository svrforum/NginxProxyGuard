import { apiGet } from './client'

/** How many proxy hosts stand in each state toward one global security default. */
export interface GlobalDefaultUsage {
  /** Follow the global default. */
  inherit: number
  /** Run their own settings. */
  override: number
  /** Turned the feature off for themselves. */
  disable: number
}

/** `GET /api/v1/settings/global-defaults/usage`: every proxy host, counted once per feature. */
export interface GlobalDefaultsUsage {
  total_hosts: number
  waf: GlobalDefaultUsage
  geo: GlobalDefaultUsage
  bot_filter: GlobalDefaultUsage
  rate_limit: GlobalDefaultUsage
  cloud_providers: GlobalDefaultUsage
  security_headers: GlobalDefaultUsage
}

export type GlobalDefaultFeature = Exclude<keyof GlobalDefaultsUsage, 'total_hosts'>

/** Under 'proxy-hosts', so every host create, edit and delete refreshes the counts. */
export const GLOBAL_DEFAULTS_USAGE_KEY = ['proxy-hosts', 'global-defaults-usage'] as const

export async function fetchGlobalDefaultsUsage(): Promise<GlobalDefaultsUsage> {
  return apiGet<GlobalDefaultsUsage>('/api/v1/settings/global-defaults/usage')
}
