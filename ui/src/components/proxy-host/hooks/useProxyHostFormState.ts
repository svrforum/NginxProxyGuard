import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { listAllCertificates } from '../../../api/certificates'
import { listDNSProviders } from '../../../api/dns-providers'
import { getAllAccessLists, getCountryCodes, getGeoRestriction } from '../../../api/access'
import { getAuthProviders } from '../../../api/auth-provider'
import { getBotFilter } from '../../../api/security'
import { getGeoIPStatus } from '../../../api/settings'
import { usePermissions } from '../../../hooks/usePermissions'
import { api } from '../../../api/client'
import type { ProxyHost, CreateProxyHostRequest } from '../../../types/proxy-host'
import type { CreateCertificateRequest } from '../../../types/certificate'
import type { BotFilterState, CertMode, FormErrors, GeoDataState, UnreadSettings } from '../types'
import type { CloudState } from './useProxyHostExtras'
import { savableAllowedIPs } from '../tabs/security/priorityAllowEntries'
import { dnsNeedsPolling } from '../../common/dns/dnsName'
import { DNS_POLL_MS, dnsConfigKey } from '../../common/dns/dnsListField'

/** Public return type is inferred from {@link useProxyHostFormState}. */
export type ProxyHostFormStateResult = ReturnType<typeof useProxyHostFormState>

/**
 * Owns all form-field state and the external data the form reads from the
 * API. Split out from useProxyHostForm so the composition hook stays thin.
 *
 * `live` is the same host with its HTTPS as it stands now (useHostHttps).
 *
 * NOTE: The submit orchestrator lives in a separate hook and receives this
 * whole object so it can call the same setters.
 */
export function useProxyHostFormState(host: ProxyHost, live: ProxyHost) {
  // The host as it was loaded: a save sends what differs from it.
  const [loaded, setLoaded] = useState(() => formOf(host))
  const [formData, setFormData] = useState(loaded)

  const [portInput, setPortInput] = useState(() => host.forward_port.toString())

  // Errors state
  const [errors, setErrors] = useState<FormErrors>({})

  // Certificate state. A host without a working certificate gets one by itself
  // unless the operator chooses otherwise.
  const { can, isLoading: permissionsLoading } = usePermissions()
  const mayGetHTTPS = can('certificate:write')
  const [chosenCertMode, setCertMode] = useState<CertMode | null>(null)
  const certMode: CertMode = chosenCertMode ?? (mayGetHTTPS && host.proxy_type !== 'stream' && live.https?.state !== 'active' ? 'auto' : 'select')
  const [newCertData, setNewCertData] = useState<CreateCertificateRequest>({
    domain_names: [],
    provider: 'letsencrypt',
    auto_renew: true,
  })

  // Bot filter state
  const [botFilterData, setBotFilterData] = useState<BotFilterState>({
    enabled: false,
    block_bad_bots: true,
    block_ai_bots: false,
    allow_search_engines: true,
    block_suspicious_clients: false,
    custom_blocked_agents: '',
    custom_allowed_agents: '',
    challenge_suspicious: false,
    disableGlobal: false,
  })

  // GeoIP state
  const [geoData, setGeoData] = useState<GeoDataState>({
    enabled: false,
    mode: 'blacklist',
    countries: [],
    allowed_ips: [],
    allow_private_ips: true,
    allow_search_bots: false,
    challenge_mode: false,
    disableGlobal: false,
  })
  const [geoSearchTerm, setGeoSearchTerm] = useState('')
  const [allowedIPsInput, setAllowedIPsInput] = useState('')

  // Cloud provider blocking state
  const [blockedCloudProviders, setBlockedCloudProviders] = useState<string[]>([])
  const [cloudProviderChallengeMode, setCloudProviderChallengeMode] = useState(false)
  const [cloudProviderAllowSearchBots, setCloudProviderAllowSearchBots] = useState(false)
  const [cloudDisableGlobal, setCloudDisableGlobal] = useState(false)

  // These three as they were read. Until one has been read it is not sent: what
  // the form shows then are its defaults, not the host's.
  const [storedExtras, setStoredExtras] = useState<{ botFilter?: string; geo?: string; cloud?: string; ips?: string }>({})
  const cloud: CloudState = {
    blocked_providers: blockedCloudProviders,
    challenge_mode: cloudProviderChallengeMode,
    allow_search_bots: cloudProviderAllowSearchBots,
    cloud_disable_global: cloudDisableGlobal,
  }
  const edited = <T,>(value: T, stored: string | undefined) => (stored !== undefined && stored !== JSON.stringify(value) ? value : undefined)
  const changedExtras = {
    botFilter: edited(botFilterData, storedExtras.botFilter),
    geo: edited(geoData, storedExtras.geo),
    cloud: edited(cloud, storedExtras.cloud),
  }

  // ───── Queries ────────────────────────────────────────────────────────
  // The lists behind the pickers sit under their own areas: a role that may
  // edit hosts but not read, say, certificates got a 403 for each on every
  // form open. Without the right the list stays empty and the host's own
  // choice (certificate_id, access_list_id, ...) is kept as it is.
  const mayRead = (area: string) => !permissionsLoading && can(`${area}:read`)

  const { data: certificates } = useQuery({
    queryKey: ['certificates', 'all'],
    queryFn: listAllCertificates,
    enabled: mayRead('certificate'),
  })

  const { data: accessListsData } = useQuery({
    queryKey: ['accessLists'],
    queryFn: getAllAccessLists,
    enabled: mayRead('access'),
  })

  const { data: authProvidersData } = useQuery({
    queryKey: ['authProviders'],
    queryFn: () => getAuthProviders(1, 100),
    enabled: mayRead('authprovider'),
  })

  const { data: dnsProvidersData } = useQuery({
    queryKey: ['dnsProviders'],
    queryFn: () => listDNSProviders(1, 100),
    enabled: mayRead('dnsprovider'),
  })

  const { data: existingBotFilter, isError: botFilterFailed, refetch: readBotFilter } = useQuery({
    queryKey: ['botFilter', host.id],
    queryFn: () => getBotFilter(host.id),
  })

  // The status sits under system settings: a role without settings:read got a
  // 403 on every form open. Without it GeoIP reads as not available.
  const { data: geoipStatus } = useQuery({
    queryKey: ['geoipStatus'],
    queryFn: getGeoIPStatus,
    enabled: can('settings:read'),
  })

  const isGeoIPAvailable =
    geoipStatus?.status === 'active' || (geoipStatus?.enabled && geoipStatus?.country_db)

  const { data: countryCodes } = useQuery({
    queryKey: ['countryCodes'],
    queryFn: getCountryCodes,
    enabled: !!isGeoIPAvailable,
  })

  // Always load geo restriction record when editing — Priority Allow IPs
  // are stored here and must rehydrate on reopen even when the GeoIP DB is
  // not active. (Country selection UI still gates on isGeoIPAvailable.)
  const { data: existingGeoRestriction, isError: geoFailed, refetch: readGeo } = useQuery({
    queryKey: ['geoRestriction', host.id],
    queryFn: () => getGeoRestriction(host.id),
    // Only while a priority allow domain waits for its answer or for nginx
    // (#320); the hydration below ignores a refetch that only moves that state.
    refetchInterval: (query) =>
      dnsNeedsPolling(query.state.data?.allowed_hostname_status ?? []) ? DNS_POLL_MS : false,
  })

  const { data: existingCloudProviderSettings, isError: cloudFailed, refetch: readCloud } = useQuery({
    queryKey: ['blockedCloudProviders', host.id],
    queryFn: async () => {
      const response = await api.get<{
        blocked_providers: string[]
        challenge_mode: boolean
        allow_search_bots: boolean
        cloud_disable_global: boolean
      }>(`/api/v1/proxy-hosts/${host.id}/blocked-cloud-providers`)
      return {
        blocked_providers: response.blocked_providers || [],
        challenge_mode: response.challenge_mode || false,
        allow_search_bots: response.allow_search_bots || false,
        cloud_disable_global: response.cloud_disable_global || false,
      }
    },
  })

  // Settings that could not be read: the form shows no fields for them, as an
  // edit of what it does not know would be lost.
  const unread: UnreadSettings = {
    botFilter: botFilterFailed && storedExtras.botFilter === undefined ? () => void readBotFilter() : undefined,
    geo: geoFailed && storedExtras.geo === undefined ? () => void readGeo() : undefined,
    cloud: cloudFailed && storedExtras.cloud === undefined ? () => void readCloud() : undefined,
  }

  // ───── Derived data ──────────────────────────────────────────────────
  const availableCerts = certificates?.filter((c) => c.status === 'issued') ?? []
  const pendingCerts = certificates?.filter((c) => c.status === 'pending') ?? []
  const availableAccessLists = accessListsData || []
  const availableAuthProviders = authProvidersData?.data || []
  const dnsProviders = dnsProvidersData?.data || []

  // ───── Effects: hydrate form state from server data ──────────────────
  useEffect(() => {
    if (existingBotFilter) {
      const stored: BotFilterState = {
        enabled: existingBotFilter.enabled,
        block_bad_bots: existingBotFilter.block_bad_bots,
        block_ai_bots: existingBotFilter.block_ai_bots,
        allow_search_engines: existingBotFilter.allow_search_engines,
        block_suspicious_clients: existingBotFilter.block_suspicious_clients,
        custom_blocked_agents: existingBotFilter.custom_blocked_agents || '',
        custom_allowed_agents: existingBotFilter.custom_allowed_agents || '',
        challenge_suspicious: existingBotFilter.challenge_suspicious,
        disableGlobal: existingBotFilter.disable_global ?? false,
      }
      setBotFilterData(stored)
      setStoredExtras((prev) => ({ ...prev, botFilter: JSON.stringify(stored) }))
    }
  }, [existingBotFilter])

  // Copies the record into the form when it loads and when it changes. A
  // refetch that only moves the priority allow domains' state (#320) must not
  // throw away what the operator is editing.
  const hydratedGeoKey = useRef<string | null>(null)
  useEffect(() => {
    if (!existingGeoRestriction) return
    const key = dnsConfigKey(existingGeoRestriction)
    if (key === hydratedGeoKey.current) return
    hydratedGeoKey.current = key
    const stored: GeoDataState = {
      enabled: existingGeoRestriction.enabled && existingGeoRestriction.countries?.length > 0,
      mode: existingGeoRestriction.mode,
      countries: existingGeoRestriction.countries || [],
      // An entry saved before the API checked them is shown in the text area.
      // One the server reports it leaves out (#320, allowed_ips_ignored) goes
      // back as it is, which the API takes, until moved or removed; any other
      // is not sent back, or the save would fail.
      allowed_ips: savableAllowedIPs(existingGeoRestriction.allowed_ips || [], existingGeoRestriction.allowed_ips_ignored ?? []),
      allow_private_ips: existingGeoRestriction.allow_private_ips ?? true,
      allow_search_bots: existingGeoRestriction.allow_search_bots ?? false,
      challenge_mode: existingGeoRestriction.challenge_mode || false,
      disableGlobal: existingGeoRestriction.disable_global ?? false,
      // Set only once read, so a save before that keeps the stored domains.
      allowed_hostnames: existingGeoRestriction.allowed_hostnames ?? [],
    }
    setGeoData(stored)
    const ips = (existingGeoRestriction.allowed_ips || []).join('\n')
    setAllowedIPsInput(ips)
    setStoredExtras((prev) => ({ ...prev, geo: JSON.stringify(stored), ips }))
  }, [existingGeoRestriction])

  useEffect(() => {
    if (existingCloudProviderSettings) {
      setBlockedCloudProviders(existingCloudProviderSettings.blocked_providers)
      setCloudProviderChallengeMode(existingCloudProviderSettings.challenge_mode)
      setCloudProviderAllowSearchBots(existingCloudProviderSettings.allow_search_bots || false)
      setCloudDisableGlobal(existingCloudProviderSettings.cloud_disable_global || false)
      setStoredExtras((prev) => ({ ...prev, cloud: JSON.stringify(existingCloudProviderSettings) }))
    }
  }, [existingCloudProviderSettings])

  useEffect(() => {
    const domains = formData.domain_names.filter((d) => d.trim())
    if (domains.length > 0 && certMode === 'create') {
      setNewCertData((prev) => ({ ...prev, domain_names: domains }))
    }
  }, [formData.domain_names, certMode])

  // The certificate may arrive while the form is open: the server then switches
  // the redirect on by itself, which a later save must not undo. A field the
  // operator has edited meanwhile keeps the edit.
  const loadedRef = useRef(loaded)
  useEffect(() => {
    loadedRef.current = loaded
  }, [loaded])
  const { ssl_enabled, ssl_force_https, certificate_id } = live
  useEffect(() => {
    const server = { ssl_enabled, ssl_force_https, certificate_id }
    const before = loadedRef.current
    setFormData((prev) => {
      const untouched = Object.entries(server).filter(([key]) => prev[key as keyof typeof server] === before[key as keyof typeof server])
      return { ...prev, ...Object.fromEntries(untouched) }
    })
    setLoaded((prev) => ({ ...prev, ...server }))
  }, [ssl_enabled, ssl_force_https, certificate_id])

  /**
   * The host's own fields are stored: what the server answered is what the next
   * save is compared with, also when a later step of this one fails. `keep` is
   * what was asked for and is not stored yet.
   */
  const markSaved = (saved: ProxyHost, keep?: Partial<CreateProxyHostRequest>) => {
    const stored = formOf(saved)
    setLoaded(stored)
    setFormData({ ...stored, ...keep })
    setPortInput(stored.forward_port.toString())
  }

  // Whether leaving now would lose something.
  const dirty =
    JSON.stringify(formData) !== JSON.stringify(loaded) ||
    portInput !== loaded.forward_port.toString() ||
    certMode === 'create' ||
    !!(changedExtras.botFilter || changedExtras.geo || changedExtras.cloud) ||
    (storedExtras.ips !== undefined && storedExtras.ips !== allowedIPsInput)

  return {
    // Form data
    dirty,
    markSaved,
    changedExtras,
    unread,
    loaded,
    formData,
    setFormData,
    portInput,
    setPortInput,
    errors,
    setErrors,

    // Certificate form
    mayGetHTTPS,
    certMode,
    setCertMode,
    newCertData,
    setNewCertData,

    // Bot filter
    botFilterData,
    setBotFilterData,

    // GeoIP
    geoData,
    setGeoData,
    geoSearchTerm,
    setGeoSearchTerm,
    allowedIPsInput,
    setAllowedIPsInput,

    // Cloud provider blocking
    blockedCloudProviders,
    setBlockedCloudProviders,
    cloudProviderChallengeMode,
    setCloudProviderChallengeMode,
    cloudProviderAllowSearchBots,
    setCloudProviderAllowSearchBots,
    cloudDisableGlobal,
    setCloudDisableGlobal,

    // External data
    availableCerts,
    pendingCerts,
    availableAccessLists,
    availableAuthProviders,
    dnsProviders,
    geoipStatus,
    countryCodes,
    existingGeoRestriction,
    existingBotFilter,
  }
}

/** The host's own fields, the way the form edits them. */
function formOf(host: ProxyHost): CreateProxyHostRequest {
  return {
    proxy_type: host.proxy_type || 'http',
    domain_names: host.domain_names,
    tags: host.tags ?? [],
    forward_scheme: host.forward_scheme,
    forward_host: host.forward_host,
    forward_container_name: host.forward_container_name ?? undefined,
    forward_container_network: host.forward_container_network ?? undefined,
    forward_port: host.forward_port,
    stream_listen_host: host.stream_listen_host || '',
    stream_listen_port: host.stream_listen_port || 0,
    stream_protocol: host.stream_protocol || 'tcp',
    stream_ssl_preread: host.stream_ssl_preread || false,
    stream_accept_proxy_protocol: host.stream_accept_proxy_protocol || false,
    stream_send_proxy_protocol: host.stream_send_proxy_protocol || false,
    stream_proxy_connect_timeout: host.stream_proxy_connect_timeout || 0,
    stream_proxy_timeout: host.stream_proxy_timeout || 0,
    ssl_enabled: host.ssl_enabled,
    ssl_force_https: host.ssl_force_https,
    ssl_http2: host.ssl_http2,
    ssl_http3: host.ssl_http3,
    certificate_id: host.certificate_id,
    access_list_id: host.access_list_id,
    auth_provider_id: host.auth_provider_id,
    auth_bypass_paths: host.auth_bypass_paths || [],
    allow_websocket_upgrade: host.allow_websocket_upgrade,
    cache_enabled: host.cache_enabled,
    cache_static_only: host.cache_static_only ?? true,
    cache_ttl: host.cache_ttl || '7d',
    block_exploits: host.block_exploits,
    // Host-level proxy settings
    client_max_body_size: host.client_max_body_size || '',
    proxy_max_temp_file_size: host.proxy_max_temp_file_size || '',
    proxy_buffering: host.proxy_buffering || '',
    proxy_request_buffering: host.proxy_request_buffering || '',
    waf_enabled: host.waf_enabled,
    waf_mode: (host.waf_mode as 'blocking' | 'detection') || 'blocking',
    waf_paranoia_level: host.waf_paranoia_level || 1,
    waf_anomaly_threshold: host.waf_anomaly_threshold || 5,
    waf_use_global: host.waf_use_global ?? false,
    advanced_config: host.advanced_config || '',
    ddns_enabled: host.ddns_enabled ?? false,
    ddns_provider_id: host.ddns_provider_id || undefined,
    ddns_proxied: host.ddns_proxied ?? false,
    enabled: host.enabled,
  }
}
