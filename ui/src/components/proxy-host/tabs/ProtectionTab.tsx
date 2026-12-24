import { useState, useEffect, useRef, useCallback } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { HelpTip } from '../../common/HelpTip'
import { Badge, IconChevronRight, Section, Spinner } from '../../ui'

// Debounce hook for auto-save
function useDebouncedSave<T>(
  data: T,
  saveFn: (data: T) => void,
  delay: number,
  enabled: boolean
) {
  const timeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const pendingRef = useRef<{ data: T } | null>(null)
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

    pendingRef.current = { data }
    timeoutRef.current = setTimeout(() => {
      pendingRef.current = null
      saveFnRef.current(data)
    }, delay)

    return () => {
      if (timeoutRef.current) {
        clearTimeout(timeoutRef.current)
      }
    }
  }, [data, delay, enabled])

  // Leaving the tab before the timer runs saves what is waiting.
  useEffect(() => () => {
    if (pendingRef.current) saveFnRef.current(pendingRef.current.data)
    pendingRef.current = null
  }, [])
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
import { InheritedDefaultHint } from './security/InheritedDefaultHint'

interface ProtectionTabProps {
  hostId: string
}

export function ProtectionTabContent({ hostId }: ProtectionTabProps) {
  const { t } = useTranslation(['proxyHost', 'common'])

  const rowLink =
    'flex min-h-14 items-center justify-between gap-3 rounded-[10px] px-3.5 py-2.5 no-underline transition-[background-color] duration-150 ease-out hover:bg-hover'

  return (
    <>
      {/* Security Headers Section - Most important, placed at top */}
      <SecurityHeadersSection hostId={hostId} />

      {/* Rate Limit Section */}
      <RateLimitSection hostId={hostId} />

      {/* Fail2ban and banned IPs live in the WAF menu */}
      <Section variant="rows">
        <Link to="/waf/fail2ban" className={rowLink}>
          <span className="min-w-0">
            <span className="block text-[0.9375rem] font-semibold text-fg">{t('form.protection.fail2ban.title')}</span>
            <span className="block text-caption text-fg-subtle">{t('form.protection.fail2ban.linkDescription', 'Manage Fail2ban settings under Blocking')}</span>
          </span>
          <IconChevronRight size={18} className="text-fg-subtle" />
        </Link>
        <Link to="/waf/banned-ips" className={rowLink}>
          <span className="min-w-0">
            <span className="block text-[0.9375rem] font-semibold text-fg">{t('form.protection.bannedIPs.title', '차단된 IP 관리')}</span>
            <span className="block text-caption text-fg-subtle">{t('form.protection.bannedIPs.description', '중앙에서 차단된 IP를 관리합니다')}</span>
          </span>
          <IconChevronRight size={18} className="text-fg-subtle" />
        </Link>
      </Section>
    </>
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

  if (isLoading) return <LoadingSection />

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
    <Section
      title={
        <span className="inline-flex flex-wrap items-center gap-x-2">
          <span className="inline-flex items-center">
            {t('form.protection.securityHeaders.title')}
            <HelpTip contentKey="help.protection.securityHeaders" />
          </span>
          <Badge>{t('common:misc.recommended')}</Badge>
        </span>
      }
      description={t('form.protection.securityHeaders.description')}
      action={
        <InheritOverrideControl
          block={false}
          value={mode}
          onChange={handleModeChange}
          label={t('form.protection.securityHeaders.title')}
        />
      }
    >
      {mode === 'inherit' && (
        <InheritedDefaultHint feature="securityHeaders" hint={t('form.protection.securityHeaders.inheritHint')} />
      )}
      {mode === 'disable' && (
        <p className="text-caption text-fg-subtle">{t('form.protection.securityHeaders.disableHint')}</p>
      )}

      {mode === 'override' && (
        <>
          <SecurityHeadersFields data={formData} setData={setFormData} />
          {mutation.isPending && <SavingLine />}
        </>
      )}
      {/* A save now regenerates the host's config, and nginx can refuse it (#416). */}
      {mutation.isError && (
        <p role="alert" className="text-caption text-danger">
          {mutation.error instanceof Error ? mutation.error.message : t('common:status.error')}
        </p>
      )}
    </Section>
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

  if (isLoading) return <LoadingSection />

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
    <Section
      title={
        <span className="inline-flex items-center">
          {t('form.protection.rateLimit.title')}
          <HelpTip contentKey="help.protection.rateLimit" />
        </span>
      }
      description={t('form.protection.rateLimit.description')}
      action={
        <InheritOverrideControl
          block={false}
          value={mode}
          onChange={handleModeChange}
          label={t('form.protection.rateLimit.title')}
        />
      }
    >
      {mode === 'inherit' && (
        <InheritedDefaultHint feature="rateLimit" hint={t('form.protection.rateLimit.inheritHint')} />
      )}
      {mode === 'disable' && (
        <p className="text-caption text-fg-subtle">{t('form.protection.rateLimit.disableHint')}</p>
      )}

      {mode === 'override' && (
        <>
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

          {mutation.isPending && <SavingLine />}
          {/* Rejected saves used to vanish into console.error, so a 400 on the
              exception list read as "the toggle silently doesn't work" (#263). */}
          {mutation.isError && nameErrors.length === 0 && (
            <p role="alert" className="text-caption text-danger">
              {mutation.error instanceof Error ? mutation.error.message : t('common:status.error')}
            </p>
          )}
        </>
      )}
    </Section>
  )
}

/** The section's place while its settings load, so the tab does not jump. */
function LoadingSection() {
  const { t } = useTranslation('common')
  return (
    <Section>
      <p className="flex items-center justify-center gap-2 py-2 text-sm text-fg-subtle">
        <Spinner size={16} />
        {t('status.loading')}
      </p>
    </Section>
  )
}

/** An auto-save in flight. */
function SavingLine() {
  const { t } = useTranslation('common')
  return (
    <p role="status" className="flex items-center gap-1.5 text-caption text-fg-subtle">
      <Spinner size={14} />
      {t('status.saving')}
    </p>
  )
}
