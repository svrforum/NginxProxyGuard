import { apiGet, apiPost } from './client'
import type { HostObservation, ObservationGroup, WafObservation } from '../types/observation'

export const observationsKey = ['waf-observations']
export const hostObservationKey = (id: string) => ['waf-observation', id]

export const fetchObservations = () => apiGet<{ hosts: Record<string, WafObservation> }>('/api/v1/waf/observations').then((r) => r.hosts)

export const fetchHostObservation = (hostId: string) => apiGet<HostObservation>(`/api/v1/waf/hosts/${hostId}/observation`)

/** One exception for all the rules a request tripped. */
export const allowGroup = (hostId: string, offer: NonNullable<ObservationGroup['offer']>, reason: string) =>
  apiPost<{ added: number[] }>(`/api/v1/waf/hosts/${hostId}/exclusions`, { ...offer, reason })
