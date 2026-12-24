import type {
  GlobalSettings,
  UpdateSettingsRequest,
  DashboardSummary,
  SystemHealth,
  Backup,
  BackupListResponse,
  BackupStats,
  CreateBackupRequest,
  DockerStatsSummary,
  SystemSettings,
  UpdateSystemSettingsRequest,
  GeoIPStatus,
  SystemLogConfig,
  LogFilesResponse,
  LogFileViewResponse,
  LogFileLocation,
} from '../types/settings';
import type { DNSConfirmRequest, DNSEntryStatus } from '../types/dnsEntries';
import { getAuthHeaders } from './auth';
import { apiPost, responseError } from './client';

const API_BASE = '/api/v1';

// Global Settings API
export async function getGlobalSettings(): Promise<GlobalSettings> {
  const res = await fetch(`${API_BASE}/settings`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch settings');
  return res.json();
}

export async function updateGlobalSettings(data: UpdateSettingsRequest): Promise<GlobalSettings> {
  const res = await fetch(`${API_BASE}/settings`, {
    method: 'PUT',
    headers: getAuthHeaders(),
    body: JSON.stringify(data),
  });
  if (!res.ok) throw await responseError(res, 'Failed to update settings');
  return res.json();
}

export async function resetGlobalSettings(): Promise<GlobalSettings> {
  const res = await fetch(`${API_BASE}/settings/reset`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw await responseError(res, 'Failed to reset settings');
  return res.json();
}

export async function getSettingsPresets(): Promise<Record<string, Partial<GlobalSettings>>> {
  const res = await fetch(`${API_BASE}/settings/presets`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch presets');
  return res.json();
}

export async function applySettingsPreset(preset: string): Promise<GlobalSettings> {
  const res = await fetch(`${API_BASE}/settings/preset/${preset}`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw await responseError(res, 'Failed to apply preset');
  return res.json();
}

// Dashboard API
export async function getDashboard(): Promise<DashboardSummary> {
  const res = await fetch(`${API_BASE}/dashboard`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch dashboard');
  return res.json();
}

export async function getSystemHealth(): Promise<SystemHealth> {
  const res = await fetch(`${API_BASE}/dashboard/health`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch system health');
  return res.json();
}

// System Health History for charts
export interface SystemHealthHistoryResponse {
  data: SystemHealth[];
  total: number;
  since: string;
  limit: number;
}

export async function getSystemHealthHistory(hours = 1, limit = 100): Promise<SystemHealthHistoryResponse> {
  const res = await fetch(`${API_BASE}/dashboard/health/history?hours=${hours}&limit=${limit}`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch system health history');
  return res.json();
}

export async function getContainerStats(): Promise<DockerStatsSummary> {
  const res = await fetch(`${API_BASE}/dashboard/containers`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch container stats');
  return res.json();
}

// GeoIP Stats for Globe Visualization
export interface GeoIPStat {
  country_code: string;
  country: string;
  count: number;
  percentage: number;
  lat: number;
  lng: number;
}

export interface GeoIPStatsResponse {
  data: GeoIPStat[];
  total_count: number;
}

export async function getGeoIPStats(hours = 24): Promise<GeoIPStatsResponse> {
  const res = await fetch(`${API_BASE}/dashboard/geoip-stats?hours=${hours}`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch GeoIP stats');
  return res.json();
}

// Backup API
export async function listBackups(page = 1, perPage = 20): Promise<BackupListResponse> {
  const res = await fetch(`${API_BASE}/backups?page=${page}&per_page=${perPage}`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch backups');
  return res.json();
}

export async function getBackup(id: string): Promise<Backup> {
  const res = await fetch(`${API_BASE}/backups/${id}`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch backup');
  return res.json();
}

export async function createBackup(data: CreateBackupRequest): Promise<Backup> {
  const res = await fetch(`${API_BASE}/backups`, {
    method: 'POST',
    headers: getAuthHeaders(),
    body: JSON.stringify(data),
  });
  if (!res.ok) throw new Error('Failed to create backup');
  return res.json();
}

export async function deleteBackup(id: string): Promise<void> {
  const res = await fetch(`${API_BASE}/backups/${id}`, {
    method: 'DELETE',
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to delete backup');
}

/** The answer to a restore. A 206 "partial" is a success to fetch, so status is what tells. */
export interface RestoreResult {
  status: 'success' | 'partial' | 'failed';
  message: string;
  nginx_config_error?: string;
  nginx_reload_error?: string;
}

export async function restoreBackup(id: string): Promise<RestoreResult> {
  const res = await fetch(`${API_BASE}/backups/${id}/restore`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to restore backup');
  return res.json();
}

export async function getBackupStats(): Promise<BackupStats> {
  const res = await fetch(`${API_BASE}/backups/stats`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch backup stats');
  return res.json();
}

export function getBackupDownloadUrl(id: string): string {
  return `${API_BASE}/backups/${id}/download`;
}

export async function downloadBackup(id: string, filename: string): Promise<void> {
  const res = await fetch(`${API_BASE}/backups/${id}/download`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to download backup');

  const blob = await res.blob();
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  window.URL.revokeObjectURL(url);
  document.body.removeChild(a);
}

// nginx answers 413 before the request reaches the API, so the caller cannot tell an
// upload-size rejection from a server error by the message alone. Carrying the status
// lets the component pick a translated explanation. (#303)
export class UploadRestoreError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = 'UploadRestoreError';
    this.status = status;
  }
}

export async function uploadAndRestoreBackup(file: File): Promise<{ result: RestoreResult; backup: Backup }> {
  const formData = new FormData();
  formData.append('backup', file);

  const token = localStorage.getItem('npg_token');
  const res = await fetch(`${API_BASE}/backups/upload-restore`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
    },
    body: formData,
  });
  if (!res.ok) {
    // A 413 is produced by nginx, not the API, so the body is an HTML error page and
    // res.json() rejects. Falling back to a bare string hid the real cause (#303) —
    // carry the status so the caller can say what actually happened. This layer is a
    // plain fetch wrapper with no i18n, so the wording stays with the component.
    const fallback = `Failed to upload and restore backup (HTTP ${res.status})`;
    const error = await res.json().catch(() => ({ error: fallback }));
    throw new UploadRestoreError(error.details || error.error || fallback, res.status);
  }
  return res.json();
}

// Self Check Result Type
export interface SelfCheckResult {
  status: string;
  checks: Record<string, {
    status: string;
    message?: string;
    latency?: number;
  }>;
  timestamp?: string;
}

// Test Endpoints
export async function runSelfCheck(): Promise<SelfCheckResult> {
  const res = await fetch(`${API_BASE}/test/system/self-check`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to run self-check');
  return res.json();
}

// Update check (#190) — display + guidance only; NPG does not update itself.
export interface UpdateInfo {
  current_version: string;
  latest_version: string;
  update_available: boolean;
  release_url: string;
  published_at: string;
  checked_at: string;
  check_failed: boolean;
}

export async function checkUpdate(force = false): Promise<UpdateInfo> {
  const res = await fetch(`${API_BASE}/system-settings/update/check${force ? '?force=true' : ''}`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to check for updates');
  return res.json();
}

// System Settings API (GeoIP, ACME, etc.)
export async function getSystemSettings(): Promise<SystemSettings> {
  const res = await fetch(`${API_BASE}/system-settings`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch system settings');
  return res.json();
}

export async function updateSystemSettings(data: UpdateSystemSettingsRequest): Promise<SystemSettings> {
  const res = await fetch(`${API_BASE}/system-settings`, {
    method: 'PUT',
    headers: getAuthHeaders(),
    body: JSON.stringify(data),
  });
  if (!res.ok) {
    // Keep the server's sentence: the trusted-proxy validation answers 400 with
    // the offending value and why it was refused, and a generic message here
    // would make every one of those invisible. Its field and code come along,
    // so the trusted list marks the domain a 400 names (#320).
    throw await responseError(res, 'Failed to update system settings');
  }
  return res.json();
}

/** Allows a global trusted domain in review again, with the values the operator was shown (#320). */
export async function confirmTrustedDNS(body: DNSConfirmRequest): Promise<DNSEntryStatus> {
  return apiPost<DNSEntryStatus>(`${API_BASE}/system-settings/trusted-dns-confirm`, body);
}

export async function getGeoIPStatus(): Promise<GeoIPStatus> {
  const res = await fetch(`${API_BASE}/system-settings/geoip/status`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch GeoIP status');
  return res.json();
}

export async function triggerGeoIPUpdate(force = false): Promise<{ status: string; message: string }> {
  const res = await fetch(`${API_BASE}/system-settings/geoip/update`, {
    method: 'POST',
    headers: getAuthHeaders(),
    body: JSON.stringify({ force }),
  });
  if (!res.ok) throw await responseError(res, 'Failed to trigger GeoIP update');
  return res.json();
}

export interface GeoIPUpdateHistory {
  id: string;
  status: 'pending' | 'running' | 'success' | 'failed';
  trigger_type: 'manual' | 'auto';
  started_at: string;
  completed_at?: string;
  duration_ms?: number;
  database_version?: string;
  country_db_size?: number;
  asn_db_size?: number;
  error_message?: string;
  created_at: string;
}

export interface GeoIPHistoryResponse {
  data: GeoIPUpdateHistory[];
  total: number;
  page: number;
  per_page: number;
  total_pages: number;
}

export async function getGeoIPHistory(page = 1, perPage = 10): Promise<GeoIPHistoryResponse> {
  const res = await fetch(`${API_BASE}/system-settings/geoip/history?page=${page}&per_page=${perPage}`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch GeoIP update history');
  return res.json();
}

// Log Files Management API

export interface LogFilesQuery {
  /** local (default) or archive. */
  location?: LogFileLocation;
  /** Page size (1-1000). Without it the server returns every file. */
  limit?: number;
  offset?: number;
}

/** The server's sentence for a failed log file request, or the fallback. */
async function logFileError(res: Response, fallback: string): Promise<Error> {
  const body = await res.json().catch(() => ({}));
  return new Error(body.error || fallback);
}

export async function getLogFiles(query: LogFilesQuery = {}): Promise<LogFilesResponse> {
  const params = new URLSearchParams();
  if (query.location && query.location !== 'local') params.set('location', query.location);
  if (query.limit !== undefined) params.set('limit', String(query.limit));
  if (query.offset !== undefined) params.set('offset', String(query.offset));
  const qs = params.toString();
  const res = await fetch(`${API_BASE}/system-settings/log-files${qs ? `?${qs}` : ''}`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw await logFileError(res, 'Failed to fetch log files');
  return res.json();
}

const locationQuery = (location: LogFileLocation) => (location === 'archive' ? 'location=archive' : '');

export async function viewLogFile(filename: string, lines = 100, location: LogFileLocation = 'local'): Promise<LogFileViewResponse> {
  const extra = locationQuery(location);
  const res = await fetch(`${API_BASE}/system-settings/log-files/${encodeURIComponent(filename)}/view?lines=${lines}${extra ? `&${extra}` : ''}`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw await logFileError(res, 'Failed to view log file');
  return res.json();
}

export async function downloadLogFile(filename: string, location: LogFileLocation = 'local'): Promise<void> {
  const extra = locationQuery(location);
  const res = await fetch(`${API_BASE}/system-settings/log-files/${encodeURIComponent(filename)}/download${extra ? `?${extra}` : ''}`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw await logFileError(res, 'Failed to download log file');

  const blob = await res.blob();
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  window.URL.revokeObjectURL(url);
  document.body.removeChild(a);
}

export async function deleteLogFile(filename: string, location: LogFileLocation = 'local'): Promise<void> {
  const extra = locationQuery(location);
  const res = await fetch(`${API_BASE}/system-settings/log-files/${encodeURIComponent(filename)}${extra ? `?${extra}` : ''}`, {
    method: 'DELETE',
    headers: getAuthHeaders(),
  });
  if (!res.ok) {
    const error = await res.json().catch(() => ({ error: 'Failed to delete log file' }));
    throw new Error(error.error || 'Failed to delete log file');
  }
}

/**
 * The server answers 200 for three outcomes it deliberately does not treat as
 * failures — nothing to cut, a cut that already happened, one already running —
 * and says so in `status`. A caller that only checks res.ok reports all three
 * as "rotation completed", which is the one thing they are not (#301).
 */
export type LogRotationSkipReason = 'empty' | 'already_rotated' | 'busy';
export type LogRotationResult = {
  status: 'completed' | 'skipped';
  /** Stable code for the skip, for screens that translate their own wording. */
  reason?: LogRotationSkipReason;
  /** English fallback sentence from the server. */
  message: string;
};

export async function triggerLogRotation(): Promise<LogRotationResult> {
  const res = await fetch(`${API_BASE}/system-settings/log-files/rotate`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  if (!res.ok) {
    const error = await res.json().catch(() => ({ error: 'Failed to trigger log rotation' }));
    throw new Error(error.error || 'Failed to trigger log rotation');
  }
  return res.json();
}

export async function getSystemLogConfig(): Promise<SystemLogConfig> {
  const res = await fetch(`${API_BASE}/system-settings/logs`, {
    headers: getAuthHeaders(),
  });
  if (!res.ok) throw new Error('Failed to fetch system log config');
  return res.json();
}

export async function updateSystemLogConfig(data: SystemLogConfig): Promise<SystemLogConfig> {
  const res = await fetch(`${API_BASE}/system-settings/logs`, {
    method: 'PUT',
    headers: getAuthHeaders(),
    body: JSON.stringify(data),
  });
  if (!res.ok) throw new Error('Failed to update system log config');
  return res.json();
}
