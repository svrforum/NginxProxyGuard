import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  createProxyHost,
  regenerateHostConfig,
  updateProxyHost,
} from '../../../api/proxy-hosts'
import { ApiError, isNginxReloadRefusal } from '../../../api/client'
import type { CreateProxyHostRequest, ProxyHost } from '../../../types/proxy-host'
import { isFormValid, normalizeDomains, validateProxyHostForm } from './proxyHostValidation'
import { allowedAgentsSaveIssue } from '../tabs/security/allowedAgents'
import { dnsNamesErrorsOf, type DnsNamesError } from '../../common/dns/dnsListField'
import type { ProxyHostCertificate } from './useProxyHostCertificate'
import type { ProxyHostExtras } from './useProxyHostExtras'
import type { ProxyHostFormStateResult } from './useProxyHostFormState'
import { announceHostAction, hostLabel, type HostActionEvent } from '../../proxy-host-list/hostActionStatus'

/** Save progress modal state. */
export interface SaveProgressState {
  isOpen: boolean
  currentStep: number
  error: string | null
  errorDetails: string | null
  /**
   * Set when the host is saved but nginx refused to load it (409
   * nginx_reload_rejected), or a create's geo restriction was not saved
   * (#320): the modal stays open on the warning, and closing it closes the
   * form, since the host exists.
   */
  warning?: string | null
  warningDetails?: string | null
}

interface UseProxyHostSubmitArgs {
  host: ProxyHost | null | undefined
  state: ProxyHostFormStateResult
  cert: ProxyHostCertificate
  extras: ProxyHostExtras
  onClose: () => void
}

/** Request fields only a stream (TCP/UDP) host uses. */
const STREAM_FIELDS = [
  'stream_listen_host',
  'stream_listen_port',
  'stream_protocol',
  'stream_ssl_preread',
  'stream_accept_proxy_protocol',
  'stream_send_proxy_protocol',
  'stream_proxy_connect_timeout',
  'stream_proxy_timeout',
] as const satisfies readonly (keyof CreateProxyHostRequest)[]

/** Fresh save-progress state — closed modal, no error. */
const INITIAL_PROGRESS: SaveProgressState = {
  isOpen: false,
  currentStep: 0,
  error: null,
  errorDetails: null,
}

/**
 * Orchestrates the submit flow for the proxy host form. Responsible
 * for the multi-step pipeline:
 *
 *  1. Validation (fail → early return)
 *  2. Cert create + poll (when SSL on and certMode === 'create')
 *  3. POST / PUT the proxy host itself
 *  4. Fan-out additional settings saves (bot/geo/cloud w/ skip_reload=true)
 *  5. Single nginx config regenerate
 *  6. Close modal + invalidate queries
 */
export function useProxyHostSubmit({
  host,
  state,
  cert,
  extras,
  onClose,
}: UseProxyHostSubmitArgs) {
  const queryClient = useQueryClient()
  const { t } = useTranslation('proxyHost')
  const isEditing = !!host
  const isStreamMode = state.formData.proxy_type === 'stream'

  const [saveProgress, setSaveProgress] = useState<SaveProgressState>(INITIAL_PROGRESS)
  // What the last save's geo restriction refused in the priority allow domains
  // (#320), worked out against the names that save sent: marked on the chip,
  // or under the list for a limit.
  const [geoNameErrors, setGeoNameErrors] = useState<DnsNamesError[]>([])
  // Switching DDNS off used to drop the managed records from NPG only, silently
  // leaving the public DNS entry pointing here. Ask first, exactly like the
  // DDNS record menu does. (#219)
  const [ddnsConfirmOpen, setDdnsConfirmOpen] = useState(false)

  /**
   * Helper to close the progress modal after a short delay. The list behind
   * then says what was saved (and brings a new host's row into view).
   */
  function closeProgressWithDelay(done: HostActionEvent, delay = 800) {
    setTimeout(() => {
      setSaveProgress(INITIAL_PROGRESS)
      onClose()
      announceHostAction(done)
    }, delay)
  }

  /**
   * Translate a thrown error into the `error` + `errorDetails` shape
   * used by the SaveProgressModal.
   */
  function errorToProgress(err: unknown, fallback: string) {
    const isApiError = err instanceof ApiError
    return {
      error: err instanceof Error ? err.message : fallback,
      errorDetails: isApiError ? err.details || null : null,
    }
  }

  /**
   * Steps 1-2 of a create, once the host is saved: the form's other settings,
   * the regenerate that applies them, and closing. refusal is the 409 the
   * create answered when nginx refused to load the saved host: the rest still
   * runs, and the refusal is shown as a warning at the end.
   */
  async function finishCreate(hostId: string, proxyType: string | undefined, name: string, refusal?: ApiError) {
    // Step 1: Additional settings
    setSaveProgress((prev) => ({ ...prev, currentStep: 1 }))

    const { savedAny, geoError } = proxyType === 'stream'
      ? { savedAny: false, geoError: undefined }
      : await extras.saveExtrasForCreate({
        hostId,
        botFilterData: state.botFilterData,
        geoData: state.geoData,
        blockedCloudProviders: state.blockedCloudProviders,
        cloudProviderChallengeMode: state.cloudProviderChallengeMode,
        cloudProviderAllowSearchBots: state.cloudProviderAllowSearchBots,
        cloudDisableGlobal: state.cloudDisableGlobal,
      })

    let warning = refusal
    if (savedAny) {
      // Regenerate config for this specific host to apply additional settings
      try {
        await regenerateHostConfig(hostId)
      } catch (err) {
        // nginx refusing this one too leaves the settings saved as well.
        if (!isNginxReloadRefusal(err)) {
          if (refusal) queryClient.invalidateQueries({ queryKey: ['proxy-hosts'] })
          setSaveProgress((prev) => ({
            ...prev,
            ...errorToProgress(err, 'Failed to apply nginx config'),
          }))
          return
        }
        warning = err
      }
    }

    // Step 2: Complete
    queryClient.invalidateQueries({ queryKey: ['proxy-hosts'] })
    // The form is the only place a brand-new tag is typed, so the group
    // panel's buckets go stale here unless it is invalidated too.
    queryClient.invalidateQueries({ queryKey: ['proxy-host-groups'] })
    if (geoError) {
      // The host is live without the geo restriction it was created with, and
      // Create again would only answer that the domain exists: say what was
      // not saved. Closing it closes the form, as for the warning below (#320).
      const reload = warning ? [t('saveProgress.reloadRejected'), warning.message, warning.details] : []
      setSaveProgress((prev) => ({
        ...prev,
        currentStep: 1,
        warning: t('saveProgress.geoNotSavedOnCreate', { detail: geoError.message }),
        warningDetails: reload.filter(Boolean).join('\n\n') || null,
      }))
      return
    }
    if (warning) {
      const warningDetails = [warning.message, warning.details].filter(Boolean).join('\n\n')
      setSaveProgress((prev) => ({ ...prev, currentStep: 2, warning: t('saveProgress.reloadRejected'), warningDetails }))
      return
    }
    setSaveProgress((prev) => ({ ...prev, currentStep: 2 }))
    closeProgressWithDelay({ action: 'created', name, hostId })
  }

  // ───── Create mutation ──────────────────────────────────────────────
  const createMutation = useMutation({
    mutationFn: createProxyHost,
    onMutate: () => {
      // Step 0: Server processing (DB + config + test + reload)
      setSaveProgress((prev) => ({ ...prev, currentStep: 0 }))
    },
    onSuccess: (newHost) => finishCreate(newHost.id, newHost.proxy_type, hostLabel(newHost)),
    onError: async (error, data) => {
      // Saved, but nginx refused to load it: finish the create with the
      // saved host's id. A retry would answer that the domain exists.
      if (isNginxReloadRefusal(error) && error.id) {
        await finishCreate(error.id, data.proxy_type, hostLabel(data), error)
        return
      }
      setSaveProgress((prev) => ({
        ...prev,
        ...errorToProgress(error, 'Failed to create proxy host'),
      }))
    },
  })

  // ───── Update mutation ──────────────────────────────────────────────
  const updateMutation = useMutation({
    mutationFn: ({
      id,
      data,
      ddnsRemoveProvider,
    }: {
      id: string
      data: CreateProxyHostRequest
      ddnsRemoveProvider?: boolean
    }) => updateProxyHost(id, data, true, ddnsRemoveProvider),
    onMutate: () => {
      // Step 0: Server processing (DB save, nginx deferred to regenerate)
      setSaveProgress((prev) => ({ ...prev, currentStep: 0 }))
    },
    onSuccess: async (_, variables) => {
      // Step 1: Additional settings
      setSaveProgress((prev) => ({ ...prev, currentStep: 1 }))

      let geoError: Error | undefined
      if (variables.data.proxy_type !== 'stream') {
        const result = await extras.saveExtrasForUpdate({
          hostId: variables.id,
          botFilterData: state.botFilterData,
          geoData: state.geoData,
          blockedCloudProviders: state.blockedCloudProviders,
          cloudProviderChallengeMode: state.cloudProviderChallengeMode,
          cloudProviderAllowSearchBots: state.cloudProviderAllowSearchBots,
          cloudDisableGlobal: state.cloudDisableGlobal,
          existingGeoRestriction: state.existingGeoRestriction,
        })
        geoError = result.geoError
        if (geoError) setGeoNameErrors(dnsNamesErrorsOf(geoError, 'allowed_hostnames', state.geoData.allowed_hostnames))
      }

      // Single nginx config generation + test + reload (all settings applied at once)
      try {
        await regenerateHostConfig(variables.id)
      } catch (err) {
        setSaveProgress((prev) => ({
          ...prev,
          ...errorToProgress(err, 'Failed to apply nginx config'),
        }))
        return
      }

      if (geoError) {
        // The rest is saved and applied. The form stays open on what the geo
        // save refused, marked in its priority allow (#320).
        queryClient.invalidateQueries({ queryKey: ['proxy-hosts'] })
        queryClient.invalidateQueries({ queryKey: ['proxy-host-groups'] })
        const shown = { ...errorToProgress(geoError, ''), error: t('saveProgress.geoNotSaved', { detail: geoError.message }) }
        setSaveProgress((prev) => ({ ...prev, ...shown }))
        return
      }

      // Step 2: Complete
      setSaveProgress((prev) => ({ ...prev, currentStep: 2 }))
      queryClient.invalidateQueries({ queryKey: ['proxy-hosts'] })
      // An edit can add, rename or drop a tag, so the panel's counts move with
      // it — invalidate the buckets alongside the list.
      queryClient.invalidateQueries({ queryKey: ['proxy-host-groups'] })
      closeProgressWithDelay({ action: 'saved', name: hostLabel(variables.data) })
    },
    onError: (error) => {
      setSaveProgress((prev) => ({
        ...prev,
        ...errorToProgress(error, 'Failed to update proxy host'),
      }))
    },
  })

  const mutation = isEditing ? updateMutation : createMutation

  /** True when saving would drop this host's managed DDNS records. (#219) */
  const ddnsOptOut = isEditing && !!host?.ddns_enabled && !state.formData.ddns_enabled

  // ───── Submit handler ──────────────────────────────────────────────
  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    // Ask BEFORE the progress modal opens — opening the question on top of it
    // would stack two modals with no defined cancel path. Validate first so the
    // user is never asked about deleting DNS for a form that cannot be saved;
    // runSubmit re-validates (pure) for the resume-after-confirm path.
    if (ddnsOptOut) {
      const errs = validateProxyHostForm({
        formData: state.formData,
        portInput: state.portInput,
        certMode: state.certMode,
        t,
      })
      state.setErrors(errs)
      if (!isFormValid(errs)) return
      setDdnsConfirmOpen(true)
      return
    }
    await runSubmit(false)
  }

  /** Answer to "also delete the records at the DNS provider?"; resumes the save. */
  async function confirmDdnsRemoval(removeProvider: boolean) {
    setDdnsConfirmOpen(false)
    await runSubmit(removeProvider)
  }

  async function runSubmit(ddnsRemoveProvider: boolean) {
    // Step 0: Validation — open modal first, close on early return
    setSaveProgress({ isOpen: true, currentStep: 0, error: null, errorDetails: null })
    setGeoNameErrors([])

    const newErrors = validateProxyHostForm({
      formData: state.formData,
      portInput: state.portInput,
      certMode: state.certMode,
      t,
    })
    state.setErrors(newErrors)
    if (!isFormValid(newErrors)) {
      setSaveProgress(INITIAL_PROGRESS)
      return
    }

    // The bot filter is saved after the host and a failure there is only
    // logged, so a 400 for an unusable allowed-agent line would report success
    // while dropping the whole bot-filter write, mode change included. Check it
    // here, in any mode, by the server's rule (#313).
    const badAllowed = isStreamMode ? null : allowedAgentsSaveIssue(
      state.botFilterData.custom_allowed_agents || '', state.existingBotFilter?.custom_allowed_agents || '', t)
    if (badAllowed) {
      setSaveProgress((prev) => ({ ...prev, error: t('form.security.botFilter.allowedAgentsInvalidSave', badAllowed) }))
      return
    }

    const domains = normalizeDomains(state.formData.domain_names)
    let certificateId = state.formData.certificate_id

    // Step 1: Create certificate if SSL + create mode
    if (!isStreamMode && state.formData.ssl_enabled && state.certMode === 'create') {
      if (domains.length === 0) {
        state.setErrors({ domain_names: t('validation.addDomainsBeforeCert') })
        setSaveProgress(INITIAL_PROGRESS)
        return
      }

      // Close save progress modal while cert is being created (cert has its own UI).
      setSaveProgress(INITIAL_PROGRESS)

      const result = await cert.ensureCertificate(domains, state.newCertData)
      if (!result.ok) {
        // ensureCertificate already handled UI state; don't reset cert modal here.
        return
      }
      certificateId = result.certificateId

      // Re-open save progress modal after cert is created
      setSaveProgress({ isOpen: true, currentStep: 0, error: null, errorDetails: null })
    }

    // Step 2+: Fire the host mutation
    const data: CreateProxyHostRequest = {
      ...state.formData,
      domain_names: domains,
      forward_port: parseInt(state.portInput) || 80,
      certificate_id: certificateId,
      auth_provider_id: state.formData.auth_provider_id,
      auth_bypass_paths: state.formData.auth_bypass_paths,
    }

    if (data.proxy_type !== 'stream') {
      // The stream fields belong to stream hosts only. The form fills them with
      // defaults (tcp, port 0), which a save of an HTTP host used to write over
      // whatever the host held; the API keeps an omitted field as it is.
      for (const key of STREAM_FIELDS) delete data[key]
    } else {
      const protocol = data.stream_protocol || 'tcp'
      data.forward_scheme = protocol
      // Stream TLS termination (ssl_enabled + certificate) is allowed for TCP and
      // is mutually exclusive with passthrough (ssl_preread); preserve it. The
      // other SSL flags are HTTP-only and stay off. (#156)
      const isStreamTerminate = !!data.ssl_enabled && !!data.certificate_id && protocol !== 'udp' && !data.stream_ssl_preread
      data.ssl_enabled = isStreamTerminate
      data.ssl_force_https = false
      data.ssl_http2 = false
      data.ssl_http3 = false
      if (!isStreamTerminate) data.certificate_id = undefined
      data.allow_websocket_upgrade = false
      data.cache_enabled = false
      data.block_exploits = false
      data.waf_enabled = false
      data.waf_use_global = false
      data.access_list_id = undefined
      data.auth_provider_id = undefined
      data.auth_bypass_paths = []
      if (protocol === 'udp') {
        data.stream_ssl_preread = false
        data.stream_accept_proxy_protocol = false
        data.stream_send_proxy_protocol = false
      }
    }

    if (isEditing && host) {
      // Manual edit of forward_host clears forward_container_name/network in
      // form state (sets them to undefined). JSON.stringify omits undefined →
      // backend's pointer-merge treats omitted as "no change", so the reconcile
      // scheduler keeps overriding the user's manually-typed IP. Send explicit
      // "" instead so the backend's "*req == "" → clear" semantic fires. Safe
      // no-op when the host never had a container binding. (#151)
      data.forward_container_name = data.forward_container_name ?? ''
      data.forward_container_network = data.forward_container_network ?? ''
      updateMutation.mutate({ id: host.id, data, ddnsRemoveProvider })
    } else {
      createMutation.mutate(data)
    }

    cert.setCertCreating(false)
  }

  /**
   * Close the save-progress modal (e.g. when the user dismisses an error).
   * After a warning the host is saved, so the form closes too.
   */
  function closeSaveProgress() {
    const saved = !!saveProgress.warning
    setSaveProgress(INITIAL_PROGRESS)
    if (saved) onClose()
  }

  return {
    saveProgress,
    closeSaveProgress,
    geoNameErrors,
    handleSubmit,
    mutation,
    ddnsConfirmOpen,
    confirmDdnsRemoval,
    cancelDdnsConfirm: () => setDdnsConfirmOpen(false),
  }
}

/** Public return type, inferred. */
export type ProxyHostSubmit = ReturnType<typeof useProxyHostSubmit>
