import type { ProxyHost } from '../../../types/proxy-host'
import { useHostHttps } from '../../../hooks/useHostHttps'
import { useProxyHostFormState } from './useProxyHostFormState'
import { useProxyHostCertificate } from './useProxyHostCertificate'
import { useProxyHostExtras } from './useProxyHostExtras'
import { useProxyHostSubmit } from './useProxyHostSubmit'

/**
 * Thin container hook that composes the proxy-host form from four
 * focused sub-hooks:
 *
 *  - {@link useProxyHostFormState}  – field values, setters, queries
 *  - {@link useProxyHostCertificate} – cert create + 2s polling
 *  - {@link useProxyHostExtras}     – bot/geo/cloud saves (skip_reload)
 *  - {@link useProxyHostSubmit}     – the save, step by step
 */
export function useProxyHostForm(host: ProxyHost, onSaved: (name: string) => void) {
  const live = useHostHttps(host)
  const state = useProxyHostFormState(host, live)
  const cert = useProxyHostCertificate()
  const extras = useProxyHostExtras()
  const submit = useProxyHostSubmit({ host, state, cert, extras, onSaved })

  // Domain list helpers — small inline operations on formData.domain_names
  const addDomain = () => {
    state.setFormData((prev) => ({
      ...prev,
      domain_names: [...prev.domain_names, ''],
    }))
  }

  const removeDomain = (index: number) => {
    state.setFormData((prev) => ({
      ...prev,
      domain_names: prev.domain_names.filter((_, i) => i !== index),
    }))
  }

  const updateDomain = (index: number, value: string) => {
    state.setFormData((prev) => ({
      ...prev,
      domain_names: prev.domain_names.map((d, i) => (i === index ? value : d)),
    }))
  }

  const certState = cert.buildCertState(state.certMode, state.newCertData)

  return {
    // Form data + errors
    formData: state.formData,
    setFormData: state.setFormData,
    portInput: state.portInput,
    setPortInput: state.setPortInput,
    errors: state.errors,
    setErrors: state.setErrors,
    dirty: state.dirty,
    loaded: state.loaded,
    live,

    // Certificate form + creation
    mayGetHTTPS: state.mayGetHTTPS,
    certState,
    setCertMode: state.setCertMode,
    setNewCertData: state.setNewCertData,
    certCreating: cert.certCreating,
    pendingCertId: cert.pendingCertId,
    closeCertLogModal: cert.closeCertLogModal,

    // Bot, country and cloud settings that could not be read
    unread: state.unread,

    // Bot filter
    botFilterData: state.botFilterData,
    setBotFilterData: state.setBotFilterData,

    // GeoIP
    geoData: state.geoData,
    setGeoData: state.setGeoData,
    geoSearchTerm: state.geoSearchTerm,
    setGeoSearchTerm: state.setGeoSearchTerm,
    allowedIPsInput: state.allowedIPsInput,
    setAllowedIPsInput: state.setAllowedIPsInput,

    // Cloud provider blocking
    blockedCloudProviders: state.blockedCloudProviders,
    setBlockedCloudProviders: state.setBlockedCloudProviders,
    cloudProviderChallengeMode: state.cloudProviderChallengeMode,
    setCloudProviderChallengeMode: state.setCloudProviderChallengeMode,
    cloudProviderAllowSearchBots: state.cloudProviderAllowSearchBots,
    setCloudProviderAllowSearchBots: state.setCloudProviderAllowSearchBots,
    cloudDisableGlobal: state.cloudDisableGlobal,
    setCloudDisableGlobal: state.setCloudDisableGlobal,

    // External data
    availableCerts: state.availableCerts,
    pendingCerts: state.pendingCerts,
    availableAccessLists: state.availableAccessLists,
    availableAuthProviders: state.availableAuthProviders,
    dnsProviders: state.dnsProviders,
    geoipStatus: state.geoipStatus,
    countryCodes: state.countryCodes,
    // The stored geo restriction, for its priority allow domains' state (#320)
    existingGeoRestriction: state.existingGeoRestriction,

    // Submit + progress
    mutation: submit.mutation,
    saveProgress: submit.saveProgress,
    closeSaveProgress: submit.closeSaveProgress,
    geoNameErrors: submit.geoNameErrors,
    handleSubmit: submit.handleSubmit,
    ddnsConfirmOpen: submit.ddnsConfirmOpen,
    confirmDdnsRemoval: submit.confirmDdnsRemoval,
    cancelDdnsConfirm: submit.cancelDdnsConfirm,

    // Domain helpers
    addDomain,
    removeDomain,
    updateDomain,
  }
}
