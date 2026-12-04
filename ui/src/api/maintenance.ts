import { apiDelete, apiGet, apiPut } from './client';

/** A host's maintenance mode (#419). */
export interface HostMaintenance {
  proxy_host_id: string;
  enabled: boolean;
  /** The host's own page; empty uses the shared or built-in page. */
  html: string;
  updated_at?: string;
}

/** The page shared by the hosts in maintenance without their own. */
export interface MaintenancePageResponse {
  /** null while the built-in page is used. */
  page: { html: string; updated_at: string } | null;
  builtin: string;
}

export const getHostMaintenance = (hostId: string) =>
  apiGet<HostMaintenance>(`/api/v1/proxy-hosts/${hostId}/maintenance`);

export const updateHostMaintenance = (hostId: string, data: { enabled?: boolean; html?: string }) =>
  apiPut<HostMaintenance>(`/api/v1/proxy-hosts/${hostId}/maintenance`, data);

const PAGE = '/api/v1/settings/maintenance-page';

export const getMaintenancePage = () => apiGet<MaintenancePageResponse>(PAGE);

export const saveMaintenancePage = (html: string) => apiPut<MaintenancePageResponse>(PAGE, { html });

export const resetMaintenancePage = () => apiDelete(PAGE);
