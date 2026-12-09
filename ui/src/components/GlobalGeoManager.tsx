import { useState, useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { confirmGlobalGeoDNS, getGlobalGeo, updateGlobalGeo, type GlobalGeoRestriction } from '../api/global-geo'
import { getCountryCodes } from '../api/access'
import { getGeoIPStatus } from '../api/settings'
import { usePermissions } from '../hooks/usePermissions'
import type { GeoDataState } from './proxy-host/types'
import { GeoRestrictionFields } from './proxy-host/tabs/security/GeoRestrictionFields'
import { PriorityAllowIPs } from './proxy-host/tabs/security/PriorityAllowIPs'
import { savableAllowedIPs } from './proxy-host/tabs/security/priorityAllowEntries'
import { dnsNeedsPolling } from './common/dns/dnsName'
import { DNS_POLL_MS, dnsConfigKey, dnsNamesErrorsOf, type DnsNamesError } from './common/dns/dnsListField'
import { GlobalDefaultLayout } from './global-defaults/GlobalDefaultLayout'
import { useSaveFeedback } from './global-defaults/useSaveFeedback'
import { Card, EmptyState, IconChevronRight, IconGlobe, Section, buttonClasses } from './ui'
import { GLOBAL_DEFAULTS_USAGE_KEY } from '../api/global-defaults-usage'

const EMPTY_GEO: GeoDataState = {
  enabled: false,
  mode: 'blacklist',
  countries: [],
  allowed_ips: [],
  allow_private_ips: true,
  allow_search_bots: false,
  challenge_mode: false,
}

export function GlobalGeoManager() {
  const { t } = useTranslation('waf')
  const { t: tHost } = useTranslation('proxyHost')
  const queryClient = useQueryClient()
  // The global default's PUT and its confirm route need waf:write (#320).
  const { can, canArea, isLoading: permissionsLoading } = usePermissions()
  // Whether GeoIP is set up is a settings read; a role without it (the
  // built-in viewer and operator) got a 403 here. It is not asked: the stored
  // default is shown read-only, since nobody can tell it would take effect.
  // Nor while /auth/me loads, when usePermissions allows everything.
  const canReadGeoIPStatus = can('settings:read')
  const readOnly = !can('waf:write') || !canReadGeoIPStatus

  const [geoData, setGeoData] = useState<GeoDataState>(EMPTY_GEO)
  const [allowedIPsInput, setAllowedIPsInput] = useState('')
  const [geoSearchTerm, setGeoSearchTerm] = useState('')
  const [dirty, setDirty] = useState(false)
  const { feedback, showSuccess, showError, clear } = useSaveFeedback()
  const [nameErrors, setNameErrors] = useState<DnsNamesError[]>([])

  const { data: global, isLoading, isError, refetch } = useQuery({
    queryKey: ['global-geo'],
    queryFn: getGlobalGeo,
    // Faster only while a priority allow domain waits for its answer or for nginx.
    refetchInterval: (query) =>
      dnsNeedsPolling(query.state.data?.allowed_hostname_status ?? []) ? DNS_POLL_MS : 60000,
  })

  const { data: geoipStatus, isLoading: geoipLoading } = useQuery({
    queryKey: ['geoipStatus'],
    queryFn: getGeoIPStatus,
    enabled: !permissionsLoading && canReadGeoIPStatus,
  })

  const isGeoIPAvailable =
    !canReadGeoIPStatus || geoipStatus?.status === 'active' || (geoipStatus?.enabled && geoipStatus?.country_db)

  const { data: countryCodes } = useQuery({
    queryKey: ['countryCodes'],
    queryFn: getCountryCodes,
    enabled: !!isGeoIPAvailable,
  })

  // Hydrate local state whenever the server record loads, and whenever it
  // changes. A refetch that only moves the domains' state (#320) leaves an
  // unsaved edit alone.
  const hydratedKey = useRef<string | null>(null)
  useEffect(() => {
    if (!global) return
    const key = dnsConfigKey(global)
    if (key === hydratedKey.current) return
    hydratedKey.current = key
    setGeoData({
      enabled: global.enabled,
      mode: global.mode,
      countries: global.countries || [],
      allowed_ips: savableAllowedIPs(global.allowed_ips || [], global.allowed_ips_ignored ?? []),
      allow_private_ips: global.allow_private_ips ?? true,
      allow_search_bots: global.allow_search_bots ?? false,
      challenge_mode: global.challenge_mode ?? false,
      allowed_hostnames: global.allowed_hostnames ?? [],
    })
    setAllowedIPsInput((global.allowed_ips || []).join('\n'))
    setDirty(false)
  }, [global])

  // Wrapped setters so any edit flips the dirty flag (reveals the save banner).
  const setGeoDataDirty: React.Dispatch<React.SetStateAction<GeoDataState>> = (action) => {
    setGeoData(action)
    setDirty(true)
    clear()
  }
  const setAllowedIPsInputDirty = (value: string) => {
    setAllowedIPsInput(value)
    setDirty(true)
    clear()
  }

  const mutation = useMutation({
    mutationFn: (req: Partial<GlobalGeoRestriction>) => updateGlobalGeo(req),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['global-geo'] })
      queryClient.invalidateQueries({ queryKey: GLOBAL_DEFAULTS_USAGE_KEY })
      setDirty(false)
      setNameErrors([])
      showSuccess(t('globalGeo.saveSuccess'))
    },
    onError: (err, req) => {
      // A refused domain is marked on its chip (#320).
      setNameErrors(dnsNamesErrorsOf(err, 'allowed_hostnames', req.allowed_hostnames))
      showError(t('globalGeo.saveFailed'), err)
    },
  })

  const save = () =>
    mutation.mutate({
      enabled: geoData.enabled,
      mode: geoData.mode,
      countries: geoData.countries,
      allowed_ips: geoData.allowed_ips,
      allow_private_ips: geoData.allow_private_ips,
      allow_search_bots: geoData.allow_search_bots,
      challenge_mode: geoData.challenge_mode,
      // Left out until read, which keeps the stored domains.
      allowed_hostnames: geoData.allowed_hostnames,
    })

  const handleDiscard = () => {
    if (global) {
      setGeoData({
        enabled: global.enabled,
        mode: global.mode,
        countries: global.countries || [],
        allowed_ips: savableAllowedIPs(global.allowed_ips || [], global.allowed_ips_ignored ?? []),
        allow_private_ips: global.allow_private_ips ?? true,
        allow_search_bots: global.allow_search_bots ?? false,
        challenge_mode: global.challenge_mode ?? false,
        allowed_hostnames: global.allowed_hostnames ?? [],
      })
      setAllowedIPsInput((global.allowed_ips || []).join('\n'))
    } else {
      setGeoData(EMPTY_GEO)
      setAllowedIPsInput('')
    }
    setDirty(false)
    setNameErrors([])
  }

  return (
    <GlobalDefaultLayout
      usage="geo"
      title={t('navigation:sidebar.items.globalGeo')}
      description={t('globalGeo.subtitle')}
      loading={isLoading || permissionsLoading || (canReadGeoIPStatus && geoipLoading)}
      loadFailed={isError && !global}
      onRetry={() => refetch()}
      readOnly={readOnly}
      unavailable={
        !isGeoIPAvailable && (
          <Card>
            <EmptyState
              icon={<IconGlobe />}
              title={t('globalGeo.notAvailable')}
              description={t('globalGeo.notAvailableDescription')}
              action={
                canArea('settings') && (
                  <Link to="/settings/geoip" className={buttonClasses({ variant: 'secondary' })}>
                    {t('navigation:sidebar.items.geoipDatabase')}
                    <IconChevronRight size={16} />
                  </Link>
                )
              }
            />
          </Card>
        )
      }
      card={{
        title: t('globalGeo.enableTitle'),
        description: t('globalGeo.enableDescription'),
        enabled: {
          checked: geoData.enabled,
          onChange: (enabled) => setGeoDataDirty((prev) => ({ ...prev, enabled })),
        },
      }}
      after={
        // Priority allow IPs (bypass the global restriction)
        geoData.enabled && (
          <Section title={tHost('form.security.priorityAllowIPs.title')}>
            <PriorityAllowIPs
              allowedIPsInput={allowedIPsInput}
              setAllowedIPsInput={setAllowedIPsInputDirty}
              geoData={geoData}
              setGeoData={setGeoDataDirty}
              domains={{
                statuses: global?.allowed_hostname_status,
                ignored: global?.allowed_ips_ignored,
                canWrite: !readOnly,
                onConfirm: confirmGlobalGeoDNS,
                onRefetch: () => queryClient.invalidateQueries({ queryKey: ['global-geo'] }),
                errors: nameErrors,
              }}
            />
          </Section>
        )
      }
      info={{ title: t('globalGeo.infoTitle'), description: t('globalGeo.infoDesc') }}
      save={{
        dirty,
        saving: mutation.isPending,
        onSave: save,
        onDiscard: handleDiscard,
        unsavedText: t('globalGeo.unsavedChanges'),
        feedback,
        onDismissFeedback: clear,
      }}
    >
      {geoData.enabled && (
        <GeoRestrictionFields
          geoData={geoData}
          setGeoData={setGeoDataDirty}
          geoSearchTerm={geoSearchTerm}
          setGeoSearchTerm={setGeoSearchTerm}
          countryCodes={countryCodes}
        />
      )}
    </GlobalDefaultLayout>
  )
}
