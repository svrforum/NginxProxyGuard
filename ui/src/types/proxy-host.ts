import type { HostProtection } from './protection'
export type ProxyType = 'http' | 'stream'
export type ForwardScheme = 'http' | 'https' | 'tcp' | 'udp'
export type StreamProtocol = 'tcp' | 'udp'

/** How the HTTPS of a web host stands. Absent while it is off. */
export interface HostHTTPS {
  /** waiting and failed: the site answers over HTTP. */
  state: 'active' | 'waiting' | 'failed'
  expires_at?: string
  self_signed?: boolean
  /** From Let's Encrypt's test service: browsers warn. */
  test?: boolean
  /** Why it failed; dns_missing also while it waits for the name to appear in DNS. */
  code?: string
  message?: string
  next_retry?: string
  /** Whether HTTP is sent to HTTPS is decided when the certificate arrives. */
  redirect_pending?: boolean
}

export interface ProxyHost {
  id: string
  proxy_type: ProxyType
  domain_names: string[]
  tags: string[]
  forward_scheme: ForwardScheme
  forward_host: string
  forward_container_name?: string | null
  forward_container_network?: string | null
  forward_port: number
  stream_listen_host?: string
  stream_listen_port?: number
  stream_protocol?: StreamProtocol
  stream_ssl_preread?: boolean
  stream_accept_proxy_protocol?: boolean
  stream_send_proxy_protocol?: boolean
  stream_proxy_connect_timeout?: number
  stream_proxy_timeout?: number
  ssl_enabled: boolean
  ssl_force_https: boolean
  ssl_http2: boolean
  ssl_http3: boolean
  certificate_id?: string
  https?: HostHTTPS
  /** What the host is protected with, as nginx runs it. Not for TCP/UDP. */
  protection?: HostProtection
  allow_websocket_upgrade: boolean
  cache_enabled: boolean
  cache_static_only: boolean
  cache_ttl: string
  block_exploits: boolean
  block_exploits_exceptions?: string
  custom_locations?: unknown[]
  advanced_config?: string
  // Host-level proxy settings (override global)
  proxy_connect_timeout?: number
  proxy_send_timeout?: number
  proxy_read_timeout?: number
  proxy_buffering?: string
  proxy_request_buffering?: string
  client_max_body_size?: string
  proxy_max_temp_file_size?: string
  waf_enabled: boolean
  waf_mode: string
  waf_paranoia_level: number
  waf_anomaly_threshold: number
  waf_use_global: boolean
  // The WAF as it runs on the host, inheritance applied. The list fills it in.
  waf_effective?: { enabled: boolean; mode: string }
  // In maintenance mode (#419). The list fills it in.
  maintenance_enabled?: boolean
  access_list_id?: string
  auth_provider_id?: string
  auth_bypass_paths?: string[]
  ddns_enabled?: boolean
  ddns_provider_id?: string
  ddns_proxied?: boolean
  enabled: boolean
  is_favorite: boolean
  config_status: string
  config_error?: string
  meta?: Record<string, unknown>
  created_at: string
  updated_at: string
}

export interface CreateProxyHostRequest {
  proxy_type?: ProxyType
  domain_names: string[]
  tags?: string[]
  forward_scheme: ForwardScheme
  forward_host: string
  forward_container_name?: string | null
  forward_container_network?: string | null
  forward_port: number
  stream_listen_host?: string
  stream_listen_port?: number
  stream_protocol?: StreamProtocol
  stream_ssl_preread?: boolean
  stream_accept_proxy_protocol?: boolean
  stream_send_proxy_protocol?: boolean
  stream_proxy_connect_timeout?: number
  stream_proxy_timeout?: number
  ssl_enabled?: boolean
  ssl_force_https?: boolean
  ssl_http2?: boolean
  ssl_http3?: boolean
  certificate_id?: string
  access_list_id?: string
  auth_provider_id?: string
  auth_bypass_paths?: string[]
  allow_websocket_upgrade?: boolean
  cache_enabled?: boolean
  cache_static_only?: boolean
  cache_ttl?: string
  block_exploits?: boolean
  block_exploits_exceptions?: string
  // Host-level proxy settings (override global)
  proxy_connect_timeout?: number
  proxy_send_timeout?: number
  proxy_read_timeout?: number
  proxy_buffering?: string
  proxy_request_buffering?: string
  client_max_body_size?: string
  proxy_max_temp_file_size?: string
  waf_enabled?: boolean
  waf_mode?: 'blocking' | 'detection'
  waf_paranoia_level?: number
  waf_anomaly_threshold?: number
  waf_use_global?: boolean
  advanced_config?: string
  ddns_enabled?: boolean
  ddns_provider_id?: string
  ddns_proxied?: boolean
  enabled?: boolean
  /** The host gets HTTPS by itself; not together with ssl_enabled or certificate_id. */
  auto_https?: boolean
}

/** How a host with given names would get HTTPS. */
export interface HTTPSPlan {
  method: 'existing' | 'web' | 'dns' | 'self_signed' | 'none'
  reason?: 'not_public' | 'needs_dns_provider' | 'private_address' | 'needs_permission'
  certificate?: { id: string; name: string; expires_at?: string }
  dns_provider?: { id: string; name: string }
  tunnel?: boolean
  staging?: boolean
}

/** What creating a web host would meet. */
export interface ProxyHostPrecheck {
  names: Array<{
    name: string
    valid: boolean
    taken_by?: { kind: 'proxy' | 'redirect'; id: string }
    /** False when public DNS has no address for the name; absent when unknown. */
    resolves?: boolean
  }>
  https?: HTTPSPlan
  backend?: { scheme: 'http' | 'https'; host: string; port: number; valid: boolean; answers: boolean }
}

export interface UpdateProxyHostRequest {
  proxy_type?: ProxyType
  domain_names?: string[]
  tags?: string[]
  forward_scheme?: ForwardScheme
  forward_host?: string
  forward_container_name?: string | null
  forward_container_network?: string | null
  forward_port?: number
  stream_listen_host?: string
  stream_listen_port?: number
  stream_protocol?: StreamProtocol
  stream_ssl_preread?: boolean
  stream_accept_proxy_protocol?: boolean
  stream_send_proxy_protocol?: boolean
  stream_proxy_connect_timeout?: number
  stream_proxy_timeout?: number
  ssl_enabled?: boolean
  ssl_force_https?: boolean
  ssl_http2?: boolean
  ssl_http3?: boolean
  certificate_id?: string
  allow_websocket_upgrade?: boolean
  cache_enabled?: boolean
  cache_static_only?: boolean
  cache_ttl?: string
  block_exploits?: boolean
  block_exploits_exceptions?: string
  // Host-level proxy settings (override global)
  proxy_connect_timeout?: number
  proxy_send_timeout?: number
  proxy_read_timeout?: number
  proxy_buffering?: string
  proxy_request_buffering?: string
  client_max_body_size?: string
  proxy_max_temp_file_size?: string
  waf_enabled?: boolean
  waf_mode?: 'blocking' | 'detection'
  waf_paranoia_level?: number
  waf_anomaly_threshold?: number
  waf_use_global?: boolean
  access_list_id?: string
  auth_provider_id?: string
  auth_bypass_paths?: string[]
  advanced_config?: string
  ddns_enabled?: boolean
  ddns_provider_id?: string
  ddns_proxied?: boolean
  enabled?: boolean
}

export interface ProxyHostListResponse {
  data: ProxyHost[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

// Test result types
export interface ProxyHostTestResult {
  domain: string
  tested_at: string
  success: boolean
  response_time_ms: number
  status_code?: number
  error?: string
  stream?: StreamTestResult
  ssl?: SSLTestResult
  http?: HTTPTestResult
  cache?: CacheTestResult
  security?: SecurityTestResult
  ddns?: DDNSTestResult
  headers?: Record<string, string>
  // The public address was out of reach, so nginx was asked directly (#408)
  via_nginx?: boolean
  public_url_error?: string
}

export interface DDNSTestResult {
  enabled: boolean
  provider_name?: string
  provider_type?: string
  credentials_valid: boolean
  credential_error?: string
  last_status?: string
  last_ip?: string
  last_synced_at?: string
}

export interface StreamTestResult {
  protocol: StreamProtocol
  target_address: string
  upstream_address?: string
  ssl_preread: boolean
  proxy_protocol_in: boolean
  proxy_protocol_out: boolean
  remote_address_note?: string
}

export interface SSLTestResult {
  enabled: boolean
  valid: boolean
  protocol?: string
  cipher?: string
  issuer?: string
  subject?: string
  not_before?: string
  not_after?: string
  days_remaining?: number
  error?: string
}

export interface HTTPTestResult {
  http2_enabled: boolean
  http3_enabled: boolean
  alt_svc_header?: string
  protocol?: string
}

export interface CacheTestResult {
  enabled: boolean
  cache_status?: string
  cache_control?: string
  expires?: string
  etag?: string
  last_modified?: string
}

export interface SecurityTestResult {
  hsts: boolean
  hsts_value?: string
  x_frame_options?: string
  x_content_type_options?: string
  content_security_policy?: string
  xss_protection?: string
  referrer_policy?: string
  permissions_policy?: string
  server_header?: string
}

// ProxyHostListFilter narrows GET /proxy-hosts. Every field is optional; tags
// are AND semantics (the host must carry all of them).
export interface ProxyHostListFilter {
  tags?: string[]
  domain?: string
  upstream?: string
  enabled?: boolean
  protection?: string
}

export interface ProxyHostGroupCount {
  name: string
  count: number
}

// ProxyHostGroups is the read-only summary behind the list's filter panel.
export interface ProxyHostGroups {
  tags: ProxyHostGroupCount[]
  domains: ProxyHostGroupCount[]
  upstreams: ProxyHostGroupCount[]
  status: { enabled: number; disabled: number }
}
