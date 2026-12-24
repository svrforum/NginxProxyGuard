import { apiGet } from './client';

export type BlockVerdict = 'blocks' | 'challenges' | 'login';

/** A setting that stops the address. Which fields are set depends on kind. */
export interface BlockCheck {
  kind: string;
  verdict: BlockVerdict;
  ban_id?: string;
  ban_global?: boolean;
  reason?: string;
  expires_at?: string;
  source_id?: string;
  source_name?: string;
  matched?: string;
  mode?: 'whitelist' | 'blacklist';
}

export interface BlockRecord {
  kind: string;
  rule_id?: number;
  rule_message?: string;
  /** Where the WAF rule found it: ARGS:content, REQUEST_URI_RAW, ... */
  target?: string;
  /** The rule has since been switched off for such a request. */
  excepted?: boolean;
  count: number;
  last_seen: string;
  last_uri: string;
  log_id: string;
  log_created_at: string;
}

export interface BlockCheckResult {
  host: string;
  host_id?: string;
  host_found: boolean;
  ip?: string;
  country_code?: string;
  country?: string;
  trusted: boolean;
  domain_entries: boolean;
  checks: BlockCheck[];
  recent: BlockRecord[];
  clients: { ip: string; count: number; last_seen: string }[];
  /** Without a host: the domains the address was blocked at. */
  hosts: { host: string; count: number; last_seen: string }[];
  window_hours: number;
  /** The role may not read logs: recent and clients are empty for that reason. */
  logs_hidden: boolean;
}

/** Why an address is blocked at a host; without an ip, which addresses were blocked there lately; without a host, where the ip was. */
export function fetchBlockCheck(host: string, ip: string): Promise<BlockCheckResult> {
  const params = new URLSearchParams();
  if (host) params.set('host', host);
  if (ip) params.set('ip', ip);
  return apiGet<BlockCheckResult>(`/api/v1/block-check?${params}`);
}
