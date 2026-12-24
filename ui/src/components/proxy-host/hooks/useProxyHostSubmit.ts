import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { enableHostHTTPS, regenerateHostConfig, updateProxyHost } from '../../../api/proxy-hosts'
import { ApiError } from '../../../api/client'
import type { CreateProxyHostRequest, ProxyHost, UpdateProxyHostRequest } from '../../../types/proxy-host'
import { isFormValid, normalizeDomains, validateProxyHostForm } from './proxyHostValidation'
import { allowedAgentsSaveIssue } from '../tabs/security/allowedAgents'
import { dnsNamesErrorsOf, type DnsNamesError } from '../../common/dns/dnsListField'
import type { ProxyHostCertificate } from './useProxyHostCertificate'
import type { ProxyHostExtras } from './useProxyHostExtras'
import type { ProxyHostFormStateResult } from './useProxyHostFormState'
import { hostChanges } from './hostChanges'
import { hostHttpsKey } from '../../../hooks/useHostHttps'

/** Save progress modal state. */
export interface SaveProgressState {
  isOpen: boolean
  currentStep: number
  error: string | null
  errorDetails: string | null
}

interface UseProxyHostSubmitArgs {
  host: ProxyHost
  state: ProxyHostFormStateResult
  cert: ProxyHostCertificate
  extras: ProxyHostExtras
  /** Everything is saved and applied. */
  onSaved: (name: string) => void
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
 *  3. PUT the host's fields that changed
 *  4. Save the bot, country and cloud settings that changed (skip_reload=true)
 *  5. Single nginx config regenerate
 *  6. Get HTTPS for a host that asked for it by itself
 *  7. Report, invalidate queries
 */
export function useProxyHostSubmit({
  host,
  state,
  cert,
  extras,
  onSaved,
}: UseProxyHostSubmitArgs) {
  const queryClient = useQueryClient()
  const { t } = useTranslation('proxyHost')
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

  /** Closes the progress modal after a moment, and reports. */
  function closeProgressWithDelay(name: string, delay = 800) {
    setTimeout(() => {
      setSaveProgress(INITIAL_PROGRESS)
      onSaved(name)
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

  // ───── Update mutation ──────────────────────────────────────────────
  const mutation = useMutation({
    mutationFn: async ({ data, ddnsRemoveProvider, getHTTPS, signIn }: { data: UpdateProxyHostRequest; ddnsRemoveProvider?: boolean; getHTTPS: boolean; signIn?: UpdateProxyHostRequest }) => {
      if (Object.keys(data).length === 0) return
      const saved = await updateProxyHost(host.id, data, true, ddnsRemoveProvider)
      state.markSaved(saved, getHTTPS ? { ssl_enabled: true, ...signIn } : undefined)
    },
    onMutate: () => {
      // Step 0: Server processing (DB save, nginx deferred to regenerate)
      setSaveProgress((prev) => ({ ...prev, currentStep: 0 }))
    },
    onSuccess: async (_, variables) => {
      // Step 1: Additional settings
      setSaveProgress((prev) => ({ ...prev, currentStep: 1 }))
      const failed = variables.data.proxy_type === 'stream' || isStreamMode
        ? {}
        : await extras.saveExtras({ hostId: host.id, ...state.changedExtras, existingGeoRestriction: state.existingGeoRestriction })
      if (failed.geo) setGeoNameErrors(dnsNamesErrorsOf(failed.geo, 'allowed_hostnames', state.geoData.allowed_hostnames))

      // Single nginx config generation + test + reload (all settings applied at once)
      try {
        await regenerateHostConfig(host.id)
      } catch (err) {
        setSaveProgress((prev) => ({
          ...prev,
          ...errorToProgress(err, t('saveProgress.applyFailed')),
        }))
        return
      }
      let httpsError: unknown
      let signInError: unknown
      if (variables.getHTTPS) {
        await enableHostHTTPS(host.id)
          .then((updated) => state.markSaved(updated, variables.signIn))
          .catch((err) => { httpsError = err })
        if (variables.signIn && !httpsError) {
          await updateProxyHost(host.id, variables.signIn)
            .then((updated) => state.markSaved(updated))
            .catch((err) => { signInError = err })
        }
      }
      queryClient.invalidateQueries({ queryKey: ['proxy-hosts'] })
      queryClient.invalidateQueries({ queryKey: hostHttpsKey(host.id) })
      // An edit can add, rename or drop a tag, so the panel's counts move with
      // it — invalidate the buckets alongside the list.
      queryClient.invalidateQueries({ queryKey: ['proxy-host-groups'] })

      // The rest is saved and applied. The form stays open on what was refused;
      // a domain the geo save refused is marked in its priority allow (#320).
      if (httpsError) {
        const reason = httpsError instanceof ApiError && httpsError.code ? t(`add.plan.${httpsError.code}`, { defaultValue: '' }) : ''
        const detail = reason || (httpsError as Error).message
        state.setErrors({ certificate_id: detail })
        const error = [t('saveProgress.httpsNotSaved', { detail }), variables.signIn && t('saveProgress.signInWaits')].filter(Boolean).join(' ')
        setSaveProgress((prev) => ({ ...prev, ...errorToProgress(httpsError, ''), error }))
        return
      }
      if (signInError) {
        setSaveProgress((prev) => ({ ...prev, ...errorToProgress(signInError, ''), error: t('saveProgress.signInNotSaved', { detail: (signInError as Error).message }) }))
        return
      }
      const first = failed.geo ?? failed.botFilter ?? failed.cloud
      if (first) {
        const what = failed.geo ? 'geoNotSaved' : failed.botFilter ? 'botFilterNotSaved' : 'cloudNotSaved'
        setSaveProgress((prev) => ({ ...prev, ...errorToProgress(first, ''), error: t(`saveProgress.${what}`, { detail: first.message }) }))
        return
      }

      // Step 2: Complete
      setSaveProgress((prev) => ({ ...prev, currentStep: 2 }))
      closeProgressWithDelay(variables.data.domain_names?.[0] ?? host.domain_names[0])
    },
    onError: (error) => {
      setSaveProgress((prev) => ({
        ...prev,
        ...errorToProgress(error, t('messages.updateFailed')),
      }))
    },
  })

  /** True when saving would drop this host's managed DDNS records. (#219) */
  const ddnsOptOut = !!state.loaded.ddns_enabled && !state.formData.ddns_enabled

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

    // The bot filter is saved after the host, so an unusable allowed-agent line
    // would only be refused once the rest is saved. Check it here, in any mode,
    // by the server's rule (#313).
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

    // HTTPS that NPG gets by itself: asked for once the rest is saved, when it
    // was just switched on, or when the certificate on its way is for other names.
    const getHTTPS =
      !isStreamMode && !!data.ssl_enabled && state.certMode === 'auto' &&
      (!state.loaded.ssl_enabled || domains.join() !== state.loaded.domain_names.join())
    if (!isStreamMode && state.certMode === 'auto') {
      // The certificate is NPG's business here, whatever was picked before the
      // choice went back to automatic.
      data.certificate_id = state.loaded.certificate_id
    }
    const first = getHTTPS && !state.loaded.ssl_enabled
    if (first) {
      data.ssl_enabled = false
      data.ssl_force_https = state.loaded.ssl_force_https
    }
    let changes = hostChanges(state.loaded, data)
    let signIn: UpdateProxyHostRequest | undefined
    if (first && changes.auth_provider_id) {
      // Authelia and Authentik are refused without HTTPS: the sign-in follows it.
      const { auth_provider_id, auth_bypass_paths, ...rest } = changes
      signIn = { auth_provider_id, ...(auth_bypass_paths && { auth_bypass_paths }) }
      changes = rest
    }

    mutation.mutate({ data: changes, ddnsRemoveProvider, getHTTPS, signIn })

    cert.setCertCreating(false)
  }

  /** Close the save-progress modal (e.g. when the user dismisses an error). */
  function closeSaveProgress() {
    setSaveProgress(INITIAL_PROGRESS)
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
