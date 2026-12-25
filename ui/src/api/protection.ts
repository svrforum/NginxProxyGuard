import { apiGet, apiPut } from './client'
import type { ChangeProtectionRequest, ChangeProtectionResponse, ProtectionOverview } from '../types/protection'

const PATH = '/api/v1/proxy-hosts/protection'

export const protectionKey = ['protection']

export const fetchProtection = () => apiGet<ProtectionOverview>(PATH)

/** Changes all the hosts named or none of them; with dry_run it only tells what would change. */
export const changeProtection = (request: ChangeProtectionRequest) => apiPut<ChangeProtectionResponse>(PATH, request)
