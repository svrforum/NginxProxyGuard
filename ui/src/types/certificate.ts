// Key types a Let's Encrypt certificate is issued with (#364).
export type CertificateKeyType = 'rsa2048' | 'ec256' | 'ec384';

export interface Certificate {
  id: string;
  domain_names: string[];
  dns_provider_id?: string;
  status: 'pending' | 'issued' | 'expired' | 'error' | 'renewing';
  provider: 'letsencrypt' | 'selfsigned' | 'custom';
  auto_renew: boolean;
  key_type?: CertificateKeyType;
  expires_at?: string;
  issued_at?: string;
  renewal_attempted_at?: string;
  error_message?: string;
  /** error_message as a code (proxyHost:https.cause.*). */
  error_code?: string;
  /** When a certificate that was never issued is ordered again by itself. */
  next_retry?: string;
  /** From Let's Encrypt's test service: browsers warn. */
  test?: boolean;
  certificate_path?: string;
  private_key_path?: string;
  created_at: string;
  updated_at: string;
  dns_provider?: DNSProvider;
  days_until_expiry?: number;
  needs_renewal?: boolean;
  /**
   * Hosts referencing this certificate, resolved server-side. Proxy AND
   * redirect both — the delete guard counts both, so anything narrower
   * disagrees with the 409 it returns (#302).
   *
   * Optional only because a Certificate is also built from request shapes
   * that have no details; every list and detail response carries it, as [].
   */
  linked_hosts?: CertificateLinkedHost[];
}

export interface CertificateLinkedHost {
  kind: 'proxy' | 'redirect';
  /** Every name on the host, so "+N more" stays accurate. */
  domains: string[];
  enabled: boolean;
  /** Upstream for a proxy host, destination for a redirect — pre-rendered. */
  target: string;
  cloudflare_proxied: boolean;
}

export interface CreateCertificateRequest {
  domain_names: string[];
  dns_provider_id?: string;
  provider: 'letsencrypt' | 'selfsigned' | 'custom';
  auto_renew?: boolean;
  key_type?: CertificateKeyType; // Let's Encrypt only; rsa2048 when omitted
  validity_days?: number; // For self-signed
}

export interface UploadCertificateRequest {
  domain_names: string[];
  certificate_pem: string;
  private_key_pem: string;
  issuer_pem?: string;
}

export interface DNSProvider {
  id: string;
  name: string;
  provider_type: 'cloudflare' | 'route53' | 'duckdns' | 'dynu' | 'infomaniak' | 'ionos' | 'ovh' | 'manual';
  is_default: boolean;
  has_credentials: boolean;
  use_default_credentials?: boolean;
  endpoint?: string; // OVHcloud API region
  created_at: string;
  updated_at: string;
}

export interface CloudflareCredentials {
  api_token?: string;
  api_key?: string;
  email?: string;
  zone_id?: string;
}

export interface CreateDNSProviderRequest {
  name: string;
  provider_type: 'cloudflare' | 'route53' | 'duckdns' | 'dynu' | 'infomaniak' | 'ionos' | 'ovh' | 'manual';
  credentials: CloudflareCredentials | Record<string, string | boolean>;
  is_default?: boolean;
}

export interface CertificateListResponse {
  data: Certificate[];
  total: number;
  page: number;
  per_page: number;
  total_pages: number;
}

export interface DNSProviderListResponse {
  data: DNSProvider[];
  total: number;
  page: number;
  per_page: number;
  total_pages: number;
}

export interface CertificateLog {
  timestamp: string;
  level: 'info' | 'warn' | 'error' | 'success';
  message: string;
  step?: string;
}

export interface CertificateLogResponse {
  certificate_id: string;
  status: 'pending' | 'issued' | 'expired' | 'error' | 'renewing';
  logs: CertificateLog[];
  is_complete: boolean;
}

export interface CertificateHistory {
  id: string;
  certificate_id: string;
  action: 'issued' | 'renewed' | 'error' | 'expired';
  status: 'success' | 'error';
  message?: string;
  domain_names: string[];
  provider: 'letsencrypt' | 'selfsigned' | 'custom';
  expires_at?: string;
  logs?: string; // JSON array of CertificateLog
  created_at: string;
}

export interface CertificateHistoryListResponse {
  data: CertificateHistory[];
  total: number;
  page: number;
  per_page: number;
  total_pages: number;
}
