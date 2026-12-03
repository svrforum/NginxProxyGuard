import { useState, useEffect, useRef, useCallback } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { HelpTip } from '../../common/HelpTip'

// Debounce hook for auto-save
function useDebouncedSave<T>(
  data: T,
  saveFn: (data: T) => void,
  delay: number,
  enabled: boolean
) {
  const timeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const initializedRef = useRef(false)
  const prevDataRef = useRef<string>('')
  // saveFn changes identity on every render (it closes over a mutation). As an
  // effect dependency, a render landing between an edit and the timer, such as
  // the previous save finishing its nginx reload, cleared the timer and the
  // edit was never sent.
  const saveFnRef = useRef(saveFn)
  useEffect(() => {
    saveFnRef.current = saveFn
  })

  useEffect(() => {
    if (!enabled) return

    const currentData = JSON.stringify(data)

    // Skip initial render
    if (!initializedRef.current) {
      initializedRef.current = true
      prevDataRef.current = currentData
      return
    }

    // Skip if data hasn't changed
    if (currentData === prevDataRef.current) return
    prevDataRef.current = currentData

    if (timeoutRef.current) {
      clearTimeout(timeoutRef.current)
    }

    timeoutRef.current = setTimeout(() => {
      saveFnRef.current(data)
    }, delay)

    return () => {
      if (timeoutRef.current) {
        clearTimeout(timeoutRef.current)
      }
    }
  }, [data, delay, enabled])
}
import type {
  CreateRateLimitRequest,
  CreateSecurityHeadersRequest,
} from '../../../types/security'
import {
  confirmProxyHostDNS,
  getRateLimit,
  updateRateLimit,
  getSecurityHeaders,
  updateSecurityHeaders,
} from '../../../api/security'
import { usePermissions } from '../../../hooks/usePermissions'
import { InheritOverrideControl, type InheritOverrideValue } from '../../common/InheritOverrideControl'
import { dnsNeedsPolling } from '../../common/dns/dnsName'
import { DNS_POLL_MS, dnsNamesErrorsOf } from '../../common/dns/dnsListField'
import { SecurityHeadersFields } from './security/SecurityHeadersFields'
import { RateLimitFields } from './security/RateLimitFields'

interface ProtectionTabProps {
  hostId: string
}

export function ProtectionTabContent({ hostId }: ProtectionTabProps) {
  const { t } = useTranslation(['proxyHost', 'common'])

  return (
    <div className="space-y-6">
      {/* Security Headers Section - Most important, placed at top */}
      <SecurityHeadersSection hostId={hostId} />

      {/* Rate Limit Section */}
      <RateLimitSection hostId={hostId} />

      {/* Fail2ban Link - Settings moved to WAF menu */}
      <div className="bg-slate-50 dark:bg-slate-800/50 rounded-lg overflow-hidden transition-colors">
        <Link
          to="/waf/fail2ban"
          className="w-full px-4 py-4 flex items-center justify-between hover:bg-slate-100 dark:hover:bg-slate-700/50 transition-colors"
        >
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-red-100 dark:bg-red-900/30 flex items-center justify-center">
              <svg className="w-5 h-5 text-red-600 dark:text-red-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
              </svg>
            </div>
            <div className="text-left">
              <div className="font-medium text-slate-900 dark:text-white">{t('form.protection.fail2ban.title')}</div>
              <div className="text-xs text-slate-500 dark:text-slate-400">{t('form.protection.fail2ban.linkDescription', 'Manage Fail2ban settings in WAF menu')}</div>
            </div>
          </div>
          <svg className="w-5 h-5 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
          </svg>
        </Link>
      </div>

      {/* Banned IPs Link */}
      <div className="bg-slate-50 dark:bg-slate-800/50 rounded-lg overflow-hidden transition-colors">
        <Link
          to="/waf/banned-ips"
          className="w-full px-4 py-4 flex items-center justify-between hover:bg-slate-100 dark:hover:bg-slate-700/50 transition-colors"
        >
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-slate-200 dark:bg-slate-700 flex items-center justify-center">
              <svg className="w-5 h-5 text-slate-400 dark:text-slate-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
              </svg>
            </div>
            <div className="text-left">
              <div className="font-medium text-slate-900 dark:text-white">{t('form.protection.bannedIPs.title', '차단된 IP 관리')}</div>
              <div className="text-xs text-slate-500 dark:text-slate-400">{t('form.protection.bannedIPs.description', '중앙에서 차단된 IP를 관리합니다')}</div>
            </div>
          </div>
          <svg className="w-5 h-5 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
          </svg>
        </Link>
      </div>
    </div>
  )
}

// Security Headers Section
function SecurityHeadersSection({ hostId }: { hostId: string }) {
  const { t } = useTranslation(['proxyHost', 'common'])
  const queryClient = useQueryClient()
  const { data, isLoading, error } = useQuery({
    queryKey: ['security-headers', hostId],
    queryFn: () => getSecurityHeaders(hostId),
    retry: false,
  })

  const [formData, setFormData] = useState<CreateSecurityHeadersRequest>({
    enabled: false,
    hsts_enabled: true,
    hsts_max_age: 31536000,
    hsts_include_subdomains: true,
    hsts_preload: false,
    x_frame_options: 'SAMEORIGIN',
    x_content_type_options: true,
    x_xss_protection: true,
    referrer_policy: 'strict-origin-when-cross-origin',
    content_security_policy: '',
    permissions_policy: '',
    disable_global: false,
  })

  const [initialized, setInitialized] = useState(false)

  useEffect(() => {
    if (data && !initialized) {
      setFormData({
        enabled: data.enabled,
        hsts_enabled: data.hsts_enabled,
        hsts_max_age: data.hsts_max_age,
        hsts_include_subdomains: data.hsts_include_subdomains,
        hsts_preload: data.hsts_preload,
        x_frame_options: data.x_frame_options,
        x_content_type_options: data.x_content_type_options,
        x_xss_protection: data.x_xss_protection,
        referrer_policy: data.referrer_policy,
        content_security_policy: data.content_security_policy || '',
        permissions_policy: data.permissions_policy || '',
        disable_global: data.disable_global ?? false,
      })
      setInitialized(true)
    } else if (error && !initialized) {
      setInitialized(true)
    }
  }, [data, error, initialized])

  const mutation = useMutation({
    mutationFn: (data: CreateSecurityHeadersRequest) => updateSecurityHeaders(hostId, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['security-headers', hostId] })
    },
    onError: (err) => console.error('Failed to save security headers:', err),
  })

  const handleSave = useCallback((data: CreateSecurityHeadersRequest) => {
    mutation.mutate(data)
  }, [mutation])

  useDebouncedSave(formData, handleSave, 1000, initialized)

  if (isLoading) return <div className="text-center py-4 text-sm text-slate-500 dark:text-slate-400">{t('common:status.loading')}</div>

  // Tri-state (mirrors GeoIPSettings/BotFilterSettings):
  //   enabled=true       → override (host uses its own headers)
  //   disable_global=true→ disable  (host has no security headers)
  //   otherwise          → inherit  (host uses the global default)
  const mode: InheritOverrideValue = formData.enabled
    ? 'override'
    : formData.disable_global
      ? 'disable'
      : 'inherit'

  const handleModeChange = (value: InheritOverrideValue) => {
    if (value === 'override') {
      setFormData((prev) => ({ ...prev, enabled: true, disable_global: false }))
    } else if (value === 'disable') {
      setFormData((prev) => ({ ...prev, enabled: false, disable_global: true }))
    } else {
      setFormData((prev) => ({ ...prev, enabled: false, disable_global: false }))
    }
  }

  return (
    <div className={`p-4 rounded-lg border-2 transition-colors ${formData.enabled ? 'bg-blue-50 dark:bg-blue-900/20 border-blue-200 dark:border-blue-800' : 'bg-slate-50 dark:bg-slate-800/50 border-slate-200 dark:border-slate-700'}`}>
      <div className="flex items-center gap-3 mb-3">
        <div className={`w-10 h-10 rounded-full flex items-center justify-center ${formData.enabled ? 'bg-blue-100 dark:bg-blue-900/40' : 'bg-slate-200 dark:bg-slate-700'}`}>
          <svg className={`w-5 h-5 ${formData.enabled ? 'text-blue-600 dark:text-blue-400' : 'text-slate-400 dark:text-slate-500'}`} fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
          </svg>
        </div>
        <div>
          <div className="flex items-center gap-2">
            <span className="text-sm font-medium text-slate-900 dark:text-white flex items-center gap-2">
              {t('form.protection.securityHeaders.title')}
              <HelpTip contentKey="help.protection.securityHeaders" />
            </span>
            <span className="px-2 py-0.5 bg-blue-100 dark:bg-blue-900/40 text-blue-800 dark:text-blue-300 text-xs font-medium rounded-full">{t('common:misc.recommended')}</span>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">{t('form.protection.securityHeaders.description')}</p>
        </div>
      </div>

      <InheritOverrideControl value={mode} onChange={handleModeChange} />

      {mode === 'inherit' && (
        <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">{t('form.protection.securityHeaders.inheritHint')}</p>
      )}
      {mode === 'disable' && (
        <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">{t('form.protection.securityHeaders.disableHint')}</p>
      )}

      {mode === 'override' && (
        <div className="mt-4 ml-13 pl-4 border-l-2 border-blue-200 dark:border-blue-800">
          <SecurityHeadersFields data={formData} setData={setFormData} />

          {mutation.isPending && (
            <div className="mt-4 text-xs text-slate-500 dark:text-slate-400 flex items-center gap-1">
              <svg className="w-3 h-3 animate-spin" fill="none" viewBox="0 0 24 24">
                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
              </svg>
              {t('common:status.saving')}
            </div>
          )}
        </div>
      )}
      {/* A save now regenerates the host's config, and nginx can refuse it (#416). */}
      {mutation.isError && (
        <p className="mt-2 text-xs text-red-600 dark:text-red-400">
          {mutation.error instanceof Error ? mutation.error.message : t('common:status.error')}
        </p>
      )}
    </div>
  )
}

// Rate Limit Section
function RateLimitSection({ hostId }: { hostId: string }) {
  const { t } = useTranslation(['proxyHost', 'common'])
  const queryClient = useQueryClient()
  const { can } = usePermissions()
  const { data, isLoading, error } = useQuery({
    queryKey: ['rate-limit', hostId],
    queryFn: () => getRateLimit(hostId),
    retry: false,
    // Only while an exception domain waits for its answer or for nginx (#320).
    // The form copies the record once, so a refetch never touches an edit.
    refetchInterval: (query) =>
      dnsNeedsPolling(query.state.data?.whitelist_hostname_status ?? []) ? DNS_POLL_MS : false,
  })

  const [formData, setFormData] = useState<CreateRateLimitRequest>({
    enabled: false,
    requests_per_second: 50,
    burst_size: 100,
    zone_size: '10m',
    limit_by: 'ip',
    limit_response: 429,
    whitelist_ips: '',
    disable_global: false,
  })

  const [initialized, setInitialized] = useState(false)

  useEffect(() => {
    if (data && !initialized) {
      setFormData({
        enabled: data.enabled,
        requests_per_second: data.requests_per_second,
        burst_size: data.burst_size,
        zone_size: data.zone_size,
        limit_by: data.limit_by,
        limit_response: data.limit_response,
        whitelist_ips: data.whitelist_ips || '',
        disable_global: data.disable_global ?? false,
        // Only once read: a save that leaves it out keeps the stored domains.
        whitelist_hostnames: data.whitelist_hostnames ?? [],
      })
      setInitialized(true)
    } else if (error && !initialized) {
      setInitialized(true)
    }
  }, [data, error, initialized])

  const mutation = useMutation({
    mutationFn: (data: CreateRateLimitRequest) => updateRateLimit(hostId, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['rate-limit', hostId] })
    },
    onError: (err) => console.error('Failed to save rate limit:', err),
  })

  const handleSave = useCallback((data: CreateRateLimitRequest) => {
    mutation.mutate(data)
  }, [mutation])

  useDebouncedSave(formData, handleSave, 1000, initialized)

  // A refused exception domain is marked on its chip; other refusals keep
  // their line under the fields (#320).
  const nameErrors = mutation.isError
    ? dnsNamesErrorsOf(mutation.error, 'whitelist_hostnames', mutation.variables?.whitelist_hostnames)
    : []

  if (isLoading) return <div className="text-center py-4 text-sm text-slate-500">{t('common:status.loading')}</div>

  // Tri-state (mirrors SecurityHeadersSection/BotFilterSettings):
  //   enabled=true       → override (host uses its own rate limit)
  //   disable_global=true→ disable  (host has no rate limit at all)
  //   otherwise          → inherit  (host uses the global default)
  const mode: InheritOverrideValue = formData.enabled
    ? 'override'
    : formData.disable_global
      ? 'disable'
      : 'inherit'

  const handleModeChange = (value: InheritOverrideValue) => {
    if (value === 'override') {
      setFormData((prev) => ({ ...prev, enabled: true, disable_global: false }))
    } else if (value === 'disable') {
      setFormData((prev) => ({ ...prev, enabled: false, disable_global: true }))
    } else {
      setFormData((prev) => ({ ...prev, enabled: false, disable_global: false }))
    }
  }

  return (
    <div className={`p-4 rounded-lg border-2 transition-colors ${formData.enabled ? 'bg-amber-50 dark:bg-amber-900/20 border-amber-200 dark:border-amber-800' : 'bg-slate-50 dark:bg-slate-800/50 border-slate-200 dark:border-slate-700'}`}>
      <div className="flex items-center gap-3 mb-3">
        <div className={`w-10 h-10 rounded-full flex items-center justify-center ${formData.enabled ? 'bg-amber-100 dark:bg-amber-900/40' : 'bg-slate-200 dark:bg-slate-700'}`}>
          <svg className={`w-5 h-5 ${formData.enabled ? 'text-amber-600 dark:text-amber-400' : 'text-slate-400 dark:text-slate-500'}`} fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
          </svg>
        </div>
        <div>
          <div className="flex items-center gap-2">
            <span className="text-sm font-medium text-slate-900 dark:text-white flex items-center gap-2">
              {t('form.protection.rateLimit.title')}
              <HelpTip contentKey="help.protection.rateLimit" />
            </span>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">{t('form.protection.rateLimit.description')}</p>
        </div>
      </div>

      <InheritOverrideControl value={mode} onChange={handleModeChange} />

      {mode === 'inherit' && (
        <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">{t('form.protection.rateLimit.inheritHint')}</p>
      )}
      {mode === 'disable' && (
        <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">{t('form.protection.rateLimit.disableHint')}</p>
      )}

      {mode === 'override' && (
        <div className="mt-4 ml-13 pl-4 border-l-2 border-amber-200 dark:border-amber-800 space-y-4">
          <RateLimitFields
            values={{
              requests_per_second: formData.requests_per_second ?? 50,
              burst_size: formData.burst_size ?? 100,
              limit_by: formData.limit_by ?? 'ip',
              limit_response: formData.limit_response ?? 429,
              whitelist_ips: formData.whitelist_ips ?? '',
              whitelist_hostnames: formData.whitelist_hostnames ?? [],
            }}
            onChange={(patch) => setFormData((prev) => ({ ...prev, ...patch }))}
            domains={{
              statuses: data?.whitelist_hostname_status,
              canWrite: can('proxy:write'),
              onConfirm: (req) => confirmProxyHostDNS(hostId, req),
              onRefetch: () => queryClient.invalidateQueries({ queryKey: ['rate-limit', hostId] }),
              errors: nameErrors,
            }}
          />

          {mutation.isPending && (
            <div className="text-xs text-slate-500 dark:text-slate-400 flex items-center gap-1">
              <svg className="w-3 h-3 animate-spin" fill="none" viewBox="0 0 24 24">
                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
              </svg>
              {t('common:status.saving')}
            </div>
          )}
          {/* Rejected saves used to vanish into console.error, so a 400 on the
              exception list read as "the toggle silently doesn't work" (#263). */}
          {mutation.isError && nameErrors.length === 0 && (
            <p className="text-xs text-red-600 dark:text-red-400">
              {mutation.error instanceof Error ? mutation.error.message : t('common:status.error')}
            </p>
          )}
        </div>
      )}
    </div>
  )
}
