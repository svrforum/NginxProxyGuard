import { useState, useEffect, useCallback, useId, type ReactNode } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import type { CreateProxyHostRequest } from '../../../types/proxy-host'
import type { BotFilterState, GeoDataState, UnreadSettings } from '../types'
import type { CreateFail2banRequest } from '../../../types/security'
import { WAFSettings } from './security/WAFSettings'
import { BotFilterSettings } from './security/BotFilterSettings'
import { GeoIPSettings } from './security/GeoIPSettings'
import { PriorityAllowIPs } from './security/PriorityAllowIPs'
import { CloudProviderBlocking } from './security/CloudProviderBlocking'
import { AuthProviderSettings } from './security/AuthProviderSettings'
import { CollapsibleSection } from './security/CollapsibleSection'
import { useTranslation } from 'react-i18next'
import { HelpTip } from '../../common/HelpTip'
import { Link } from 'react-router-dom'
import { confirmProxyHostDNS, getFail2ban, updateFail2ban } from '../../../api/security'
import type { AccessListItem, GeoRestriction } from '../../../types/access'
import { usePermissions } from '../../../hooks/usePermissions'
import { DnsLoginBypassWarning } from '../../common/dns/DnsLoginBypassWarning'
import { advancedConfigHasAuth } from '../../common/dns/advancedConfigAuth'
import type { DnsNamesError } from '../../common/dns/dnsListField'
import { ErrorBanner, Field, IconChevronRight, Notice, Section, Select, Spinner, Switch } from '../../ui'
import { OptionCheckbox } from '../OptionCheckbox'

interface SecurityTabProps {
  unread: UnreadSettings
  hostId?: string
  formData: CreateProxyHostRequest
  setFormData: React.Dispatch<React.SetStateAction<CreateProxyHostRequest>>
  botFilterData: BotFilterState
  setBotFilterData: React.Dispatch<React.SetStateAction<BotFilterState>>
  geoData: GeoDataState
  setGeoData: React.Dispatch<React.SetStateAction<GeoDataState>>
  geoSearchTerm: string
  setGeoSearchTerm: (value: string) => void
  allowedIPsInput: string
  setAllowedIPsInput: (value: string) => void
  blockedCloudProviders: string[]
  setBlockedCloudProviders: (providers: string[]) => void
  cloudProviderChallengeMode: boolean
  setCloudProviderChallengeMode: (enabled: boolean) => void
  cloudProviderAllowSearchBots: boolean
  setCloudProviderAllowSearchBots: (enabled: boolean) => void
  cloudDisableGlobal: boolean
  setCloudDisableGlobal: (disabled: boolean) => void
  availableAccessLists: Array<{
    id: string
    name: string
    satisfy_any: boolean
    items?: Array<Pick<AccessListItem, 'kind'>>
  }>
  availableAuthProviders: Array<{
    id: string
    name: string
    type: string
    enabled?: boolean
  }>
  geoipStatus: { status: string; enabled?: boolean; country_db?: boolean } | undefined
  countryCodes: Record<string, string> | undefined
  /** The stored geo restriction: its priority allow domains' state (#320). */
  geoRestriction?: GeoRestriction | null
  /** What the last save's geo restriction refused in the priority allow domains (#320). */
  priorityAllowErrors?: readonly DnsNamesError[]
}

export function SecurityTabContent({
  unread,
  hostId,
  formData,
  setFormData,
  botFilterData,
  setBotFilterData,
  geoData,
  setGeoData,
  geoSearchTerm,
  setGeoSearchTerm,
  allowedIPsInput,
  setAllowedIPsInput,
  blockedCloudProviders,
  setBlockedCloudProviders,
  cloudProviderChallengeMode,
  setCloudProviderChallengeMode,
  cloudProviderAllowSearchBots,
  setCloudProviderAllowSearchBots,
  cloudDisableGlobal,
  setCloudDisableGlobal,
  availableAccessLists,
  availableAuthProviders,
  geoipStatus,
  countryCodes,
  geoRestriction,
  priorityAllowErrors,
}: SecurityTabProps) {
  const { t } = useTranslation(['proxyHost', 'common', 'authProvider'])
  const fid = useId()
  const queryClient = useQueryClient()
  const { can } = usePermissions()
  // The form does not fetch a list the role may not read; the host's own choice
  // is kept on save, so say why there is nothing to pick instead of "none".
  const canReadAccessLists = can('access:read')
  const canReadAuthProviders = can('authprovider:read')

  // ForwardAuth and managed challenges (geo/cloud CAPTCHA) both emit an
  // auth_request in `location /`; nginx allows only one. Enforce mutual
  // exclusion: when a provider is selected the challenge toggles are
  // disabled; when a challenge is enabled the provider is cleared.
  const challengeActive = geoData.challenge_mode || cloudProviderChallengeMode

  // #320: with a login on this host, a satisfy-any list's domain entries let a
  // client at a domain's address in without logging in. The form cannot see the
  // global challenge that suppresses "satisfy any", so it may warn where nginx
  // would still ask for the login.
  const selectedAccessList = availableAccessLists.find((list) => list.id === formData.access_list_id)
  const selectedAuthProvider = availableAuthProviders.find((p) => p.id === formData.auth_provider_id)
  const domainsSkipLogin =
    !!selectedAccessList?.satisfy_any &&
    (selectedAccessList.items ?? []).some((item) => item.kind === 'hostname') &&
    (selectedAuthProvider?.enabled === true || advancedConfigHasAuth(formData.advanced_config))

  const clearAuthProvider = () =>
    setFormData((prev) => ({ ...prev, auth_provider_id: undefined, auth_bypass_paths: [] }))

  const setGeoDataWithLock: React.Dispatch<React.SetStateAction<GeoDataState>> = (value) => {
    setGeoData((prev) => {
      const next = typeof value === 'function' ? (value as (p: GeoDataState) => GeoDataState)(prev) : value
      if (next.challenge_mode && !prev.challenge_mode) clearAuthProvider()
      return next
    })
  }

  const setCloudChallengeWithLock = (enabled: boolean) => {
    if (enabled) clearAuthProvider()
    setCloudProviderChallengeMode(enabled)
  }

  // Fail2ban state management
  const [fail2banEnabled, setFail2banEnabled] = useState(false)
  const [fail2banInitialized, setFail2banInitialized] = useState(false)

  const fail2banQuery = useQuery({
    queryKey: ['fail2ban', hostId],
    queryFn: () => getFail2ban(hostId!),
    enabled: !!hostId,
    retry: false,
  })

  useEffect(() => {
    if (fail2banQuery.data && !fail2banInitialized) {
      setFail2banEnabled(fail2banQuery.data.enabled)
      setFail2banInitialized(true)
    } else if (fail2banQuery.error && !fail2banInitialized) {
      setFail2banInitialized(true)
    }
  }, [fail2banQuery.data, fail2banQuery.error, fail2banInitialized])

  const fail2banMutation = useMutation({
    mutationFn: (data: CreateFail2banRequest) => updateFail2ban(hostId!, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['fail2ban', hostId] })
    },
  })

  // Only the switch: the server keeps the rest. Sending the defaults when the
  // settings had not loaded turned a permanent ban into an hour (#425).
  const handleFail2banToggle = useCallback((enabled: boolean) => {
    setFail2banEnabled(enabled)
    if (hostId) {
      fail2banMutation.mutate({ enabled })
    }
  }, [hostId, fail2banMutation])

  const modeLabel = (mode: 'inherit' | 'override' | 'disable') => t(`common:inheritOverride.${mode}`)
  const registered = (geoData.allowed_ips?.length ?? 0) + (geoData.allowed_hostnames?.length ?? 0)
  const geoAvailable =
    geoipStatus?.status === 'active' || (!!geoipStatus?.enabled && !!geoipStatus?.country_db)

  return (
    <>
      {/* Priority Allow IPs - Always visible at the top */}
      <CollapsibleSection
        title={t('form.security.priorityAllowIPs.title')}
        summary={unread.geo ? t('common:messages.loadingError') : registered > 0 ? t('form.security.priorityAllowIPs.registeredCount', { count: registered }) : t('common:status.off')}
      >
        <Unread retry={unread.geo}>
          <PriorityAllowIPs
            allowedIPsInput={allowedIPsInput}
            setAllowedIPsInput={setAllowedIPsInput}
            geoData={geoData}
            setGeoData={setGeoData}
            domains={{
              statuses: geoRestriction?.allowed_hostname_status,
              ignored: geoRestriction?.allowed_ips_ignored,
              canWrite: can('proxy:write'),
              // A new host has no saved domain, so nothing to confirm yet.
              onConfirm: (req) => confirmProxyHostDNS(hostId ?? '', req),
              onRefetch: () => queryClient.invalidateQueries({ queryKey: ['geoRestriction', hostId] }),
              errors: priorityAllowErrors,
            }}
          />
        </Unread>
      </CollapsibleSection>

      {/* Block Exploits */}
      <CollapsibleSection
        title={t('form.security.blockExploits')}
        summary={formData.block_exploits ? t('common:status.on') : t('common:status.off')}
      >
        {/* The section already says "Block Exploits": the box states what it does. */}
        <OptionCheckbox
          id={`${fid}-block-exploits`}
          checked={formData.block_exploits ?? false}
          onChange={(checked) => setFormData((prev) => ({ ...prev, block_exploits: checked }))}
          title={t('form.security.blockExploitsDescription')}
          titleExtra={<HelpTip contentKey="help.security.blockExploits" />}
        />

        {/* Link to Exploit Rules Management - shown when block_exploits is enabled */}
        {formData.block_exploits && (
          <LinkRow
            to="/waf/exploit-rules"
            title={t('form.security.exploitRulesManagement')}
            description={t('form.security.exploitRulesDescription')}
            action={t('form.security.manageRules')}
          />
        )}
      </CollapsibleSection>

      {/* Fail2ban - Auto IP Ban: applies at once, so a switch */}
      {hostId && (
        <Section
          title={
            <span className="inline-flex items-center gap-2">
              <span className="inline-flex items-center">
                {t('form.security.fail2ban')}
                <HelpTip contentKey="help.security.fail2ban" />
              </span>
              {fail2banMutation.isPending && <Spinner size={14} label={t('common:status.saving')} />}
            </span>
          }
          description={t('form.security.fail2banDescription')}
          action={
            <Switch
              checked={fail2banEnabled}
              onChange={handleFail2banToggle}
              disabled={fail2banMutation.isPending}
              aria-label={t('form.security.fail2ban')}
            />
          }
        >
          {fail2banMutation.isError && (
            <p role="alert" className="text-caption text-danger">
              {fail2banMutation.error instanceof Error ? fail2banMutation.error.message : t('common:status.error')}
            </p>
          )}
          {/* Link to Fail2ban Settings - shown when fail2ban is enabled */}
          {fail2banEnabled && (
            <LinkRow
              to="/waf/fail2ban"
              title={t('form.security.fail2banSettings')}
              description={t('form.security.fail2banSettingsDescription')}
              action={t('form.security.configureSettings')}
            />
          )}
        </Section>
      )}

      {/* WAF Settings */}
      <CollapsibleSection title={t('form.waf.title')} summary={modeLabel(wafMode(formData))}>
        <WAFSettings formData={formData} setFormData={setFormData} />
      </CollapsibleSection>

      {/* Access Control */}
      <CollapsibleSection
        title={t('form.security.accessList')}
        summary={canReadAccessLists ? selectedAccessList?.name ?? t('form.security.noAccessList') : t('common:noPermission')}
      >
        {!canReadAccessLists ? (
          <Notice>{t('common:noPermission')}</Notice>
        ) : (
        /* The section title is the label; the select is named after it. */
        <Field
          htmlFor={`${fid}-access-list`}
          hint={
            <span className="inline-flex items-center">
              {t('form.security.selectAccessList')}
              <HelpTip contentKey="help.security.accessList" />
            </span>
          }
        >
          <Select
            id={`${fid}-access-list`}
            aria-label={t('form.security.accessList')}
            value={formData.access_list_id || ''}
            onChange={(e) =>
              setFormData((prev) => ({
                ...prev,
                access_list_id: e.target.value || '',
              }))
            }
          >
            <option value="">{t('form.security.noAccessList')}</option>
            {availableAccessLists.map((list) => (
              <option key={list.id} value={list.id}>
                {list.name} ({t(list.satisfy_any ? 'form.security.matchAny' : 'form.security.matchAll')})
              </option>
            ))}
          </Select>
        </Field>
        )}
      </CollapsibleSection>

      {domainsSkipLogin && <DnsLoginBypassWarning forThisHost />}

      {/* Auth Provider (ForwardAuth / SSO) */}
      <CollapsibleSection
        title={t('form.security.authProvider')}
        summary={canReadAuthProviders ? selectedAuthProvider?.name ?? t('authProvider:list.none') : t('common:noPermission')}
      >
        {!canReadAuthProviders ? (
          <Notice>{t('common:noPermission')}</Notice>
        ) : (
        <AuthProviderSettings
          availableAuthProviders={availableAuthProviders}
          selectedProviderId={formData.auth_provider_id || ''}
          bypassPaths={formData.auth_bypass_paths || []}
          challengeActive={challengeActive}
          onSelect={(id) =>
            setFormData((prev) => ({ ...prev, auth_provider_id: id || undefined }))
          }
          onBypassChange={(paths) =>
            setFormData((prev) => ({ ...prev, auth_bypass_paths: paths }))
          }
        />
        )}
      </CollapsibleSection>

      {/* Bot Filter Settings */}
      <CollapsibleSection
        title={t('form.security.botFilter.title')}
        summary={unread.botFilter ? t('common:messages.loadingError') : modeLabel(botFilterData.enabled ? 'override' : botFilterData.disableGlobal ? 'disable' : 'inherit')}
      >
        <Unread retry={unread.botFilter}>
          <BotFilterSettings botFilterData={botFilterData} setBotFilterData={setBotFilterData} />
        </Unread>
      </CollapsibleSection>

      {/* GeoIP Settings */}
      <CollapsibleSection
        title={t('form.security.geoip.title')}
        summary={
          unread.geo ? t('common:messages.loadingError') : geoAvailable
            ? modeLabel(geoData.enabled ? 'override' : geoData.disableGlobal ? 'disable' : 'inherit')
            : t('form.security.geoip.notAvailable')
        }
      >
        <Unread retry={unread.geo}>
          <GeoIPSettings
            geoData={geoData}
            setGeoData={setGeoDataWithLock}
            geoSearchTerm={geoSearchTerm}
            setGeoSearchTerm={setGeoSearchTerm}
            geoipStatus={geoipStatus}
            countryCodes={countryCodes}
          />
        </Unread>
      </CollapsibleSection>

      {/* Cloud Provider Blocking */}
      <CollapsibleSection
        title={t('form.security.cloudProvider.title')}
        summary={unread.cloud ? t('common:messages.loadingError') : modeLabel(blockedCloudProviders.length > 0 ? 'override' : cloudDisableGlobal ? 'disable' : 'inherit')}
      >
        <Unread retry={unread.cloud}>
          <CloudProviderBlocking
            blockedProviders={blockedCloudProviders}
            setBlockedProviders={setBlockedCloudProviders}
            challengeMode={cloudProviderChallengeMode}
            setChallengeMode={setCloudChallengeWithLock}
            allowSearchBots={cloudProviderAllowSearchBots}
            setAllowSearchBots={setCloudProviderAllowSearchBots}
            cloudDisableGlobal={cloudDisableGlobal}
            setCloudDisableGlobal={setCloudDisableGlobal}
          />
        </Unread>
      </CollapsibleSection>
    </>
  )
}

/** The fields of a section, or that its settings could not be read. */
function Unread({ retry, children }: { retry?: () => void; children: ReactNode }) {
  const { t } = useTranslation('common')
  return retry ? <ErrorBanner title={t('messages.loadingError')} onRetry={retry} /> : children
}

/** The WAF's tri-state, as WAFSettings derives it. */
function wafMode(formData: CreateProxyHostRequest): 'inherit' | 'override' | 'disable' {
  return formData.waf_use_global ? 'inherit' : formData.waf_enabled ? 'override' : 'disable'
}

/** A settings page elsewhere in the app, one row: what it is, and a way there. */
function LinkRow({ to, title, description, action }: { to: string; title: string; description: string; action: string }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-control bg-well px-4 py-3">
      <div className="min-w-0 flex-1">
        <p className="text-sm font-semibold text-fg">{title}</p>
        <p className="text-caption text-fg-muted">{description}</p>
      </div>
      <Link
        to={to}
        className="inline-flex h-9 shrink-0 items-center gap-1 rounded-control-sm bg-control px-3.5 text-sm font-semibold text-fg no-underline transition-[background-color] duration-150 ease-out hover:bg-control-hover"
      >
        {action}
        <IconChevronRight size={16} />
      </Link>
    </div>
  )
}
