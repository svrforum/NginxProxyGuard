import type {
  Certificate,
  CreateCertificateRequest,
  UploadCertificateRequest,
  CertificateListResponse,
  CertificateLogResponse,
  CertificateHistoryListResponse,
} from '../types/certificate';
import { getAuthHeaders } from './auth';
// Uses the shared handler from client.ts so 403s get the operator-facing
// permission message instead of the raw API wording, and 401/502-504 behave the
// same as everywhere else. This module previously carried its own copy. (#222)
import { ApiError, handleResponse } from './client';

const API_BASE = '/api/v1';


export async function listCertificates(
  page = 1,
  perPage = 20,
  search = '',
  sortBy = '',
  sortOrder = '',
  status = '',
  provider = ''
): Promise<CertificateListResponse> {
  const params = new URLSearchParams();
  params.set('page', String(page));
  params.set('per_page', String(perPage));
  if (search) params.set('search', search);
  if (sortBy) params.set('sort_by', sortBy);
  if (sortOrder) params.set('sort_order', sortOrder);
  if (status) params.set('status', status);
  if (provider) params.set('provider', provider);

  const response = await fetch(`${API_BASE}/certificates?${params.toString()}`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<CertificateListResponse>(response);
}

/** Every certificate, for pickers: the API pages at most 100. */
export async function listAllCertificates(): Promise<Certificate[]> {
  const first = await listCertificates(1, 100);
  const all = [...first.data];
  for (let page = 2; page <= first.total_pages; page++) all.push(...(await listCertificates(page, 100)).data);
  return all;
}

export async function bulkDeleteErrorCertificates(): Promise<{ deleted: number }> {
  const response = await fetch(`${API_BASE}/certificates/errors`, {
    method: 'DELETE',
    headers: getAuthHeaders(),
  });
  return handleResponse<{ deleted: number }>(response);
}

export async function getCertificate(id: string): Promise<Certificate> {
  const response = await fetch(`${API_BASE}/certificates/${id}`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<Certificate>(response);
}

export async function createCertificate(data: CreateCertificateRequest): Promise<Certificate> {
  const response = await fetch(`${API_BASE}/certificates`, {
    method: 'POST',
    headers: getAuthHeaders(),
    body: JSON.stringify(data),
  });
  return handleResponse<Certificate>(response);
}

export async function uploadCertificate(data: UploadCertificateRequest): Promise<Certificate> {
  const response = await fetch(`${API_BASE}/certificates/upload`, {
    method: 'POST',
    headers: getAuthHeaders(),
    body: JSON.stringify(data),
  });
  return handleResponse<Certificate>(response);
}

export async function updateCertificate(id: string, data: UploadCertificateRequest): Promise<Certificate> {
  const response = await fetch(`${API_BASE}/certificates/${id}/upload`, {
    method: 'PUT',
    headers: getAuthHeaders(),
    body: JSON.stringify(data),
  });
  return handleResponse<Certificate>(response);
}

export async function deleteCertificate(id: string): Promise<void> {
  const response = await fetch(`${API_BASE}/certificates/${id}`, {
    method: 'DELETE',
    headers: getAuthHeaders(),
  });
  if (!response.ok) {
    const error = await response.json().catch(() => ({ error: 'Unknown error' }));
    // ApiError, not Error: the 409 the delete guard returns is a distinct
    // outcome the screen has its own wording for, and the server's sentence is
    // always English. Losing the status meant the caller could only show a
    // generic failure — or, as it did, nothing at all (#302).
    throw new ApiError(error.error || `HTTP ${response.status}`, response.status, error.details);
  }
}

export async function clearCertificateError(id: string): Promise<void> {
  const response = await fetch(`${API_BASE}/certificates/${id}/error`, {
    method: 'DELETE',
    headers: getAuthHeaders(),
  });
  if (!response.ok) {
    const error = await response.json().catch(() => ({ error: 'Unknown error' }));
    throw new Error(error.error || `HTTP ${response.status}`);
  }
}

export async function renewCertificate(id: string): Promise<void> {
  const response = await fetch(`${API_BASE}/certificates/${id}/renew`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  if (!response.ok) {
    const error = await response.json().catch(() => ({ error: 'Unknown error' }));
    throw new Error(error.error || `HTTP ${response.status}`);
  }
}

export async function getExpiringCertificates(days = 30): Promise<Certificate[]> {
  const response = await fetch(`${API_BASE}/certificates/expiring?days=${days}`, {
    headers: getAuthHeaders(),
  });
  const data = await handleResponse<{ data: Certificate[] }>(response);
  return data.data;
}

export async function getCertificateLogs(id: string): Promise<CertificateLogResponse> {
  const response = await fetch(`${API_BASE}/certificates/${id}/logs`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<CertificateLogResponse>(response);
}

export async function getCertificateHistory(page = 1, perPage = 20, certificateId?: string): Promise<CertificateHistoryListResponse> {
  let url = `${API_BASE}/certificates/history?page=${page}&per_page=${perPage}`;
  if (certificateId) {
    url += `&certificate_id=${certificateId}`;
  }
  const response = await fetch(url, {
    headers: getAuthHeaders(),
  });
  return handleResponse<CertificateHistoryListResponse>(response);
}

export type CertificateDownloadType = 'cert' | 'key' | 'chain' | 'fullchain' | 'all';

export async function downloadCertificate(id: string, type: CertificateDownloadType = 'all'): Promise<void> {
  const response = await fetch(`${API_BASE}/certificates/${id}/download?type=${type}`, {
    headers: getAuthHeaders(),
  });

  if (!response.ok) {
    const error = await response.json().catch(() => ({ error: 'Unknown error' }));
    throw new Error(error.error || `HTTP ${response.status}`);
  }

  // Get filename from Content-Disposition header
  const contentDisposition = response.headers.get('Content-Disposition');
  let filename = 'certificate';
  if (contentDisposition) {
    const match = contentDisposition.match(/filename="([^"]+)"/);
    if (match) {
      filename = match[1];
    }
  }

  // Download the file
  const blob = await response.blob();
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  window.URL.revokeObjectURL(url);
  document.body.removeChild(a);
}
