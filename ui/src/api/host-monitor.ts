import { apiGet, apiPut } from './client';

export type HostDownReason = 'backend_connect' | 'backend_gateway';

/** What the host monitor knows about one host. */
export interface HostMonitor {
  proxy_host_id: string;
  /** Off: the host is left out of the checks. */
  alerts: boolean;
  /** The monitor has settled on a state. */
  watched: boolean;
  down: boolean;
  reason?: HostDownReason;
  since?: string;
}

/** What the dashboard shows first; all empty means nothing to do. */
export interface Attention {
  /** `backend` is left out for a role that may not see hosts. */
  down_hosts: { proxy_host_id: string; domain: string; backend?: string; reason: HostDownReason; since: string }[];
  certificates: { id: string; domain: string; expires_at?: string; failed: boolean }[];
  blocks?: { last_hour: number; usual: number };
  backup_failed?: string;
  /** False while the monitor is switched off or has just started. */
  monitoring: boolean;
}

export const getAttention = () => apiGet<Attention>('/api/v1/dashboard/attention');

export const getHostMonitor = (hostId: string) => apiGet<HostMonitor>(`/api/v1/proxy-hosts/${hostId}/monitor`);

export const setHostAlerts = (hostId: string, alerts: boolean) =>
  apiPut<HostMonitor>(`/api/v1/proxy-hosts/${hostId}/monitor`, { alerts });
