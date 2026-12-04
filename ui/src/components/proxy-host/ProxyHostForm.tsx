import type { ProxyHost } from '../../types/proxy-host'
import { useProxyHostForm } from './hooks/useProxyHostForm'
import { BasicTabContent } from './tabs/BasicTab'
import { SSLTabContent } from './tabs/SSLTab'
import { SecurityTabContent } from './tabs/SecurityTab'
import { PerformanceTabContent } from './tabs/PerformanceTab'
import { AdvancedTabContent } from './tabs/AdvancedTab'
import { ProtectionTabContent } from './tabs/ProtectionTab'
import { UpstreamTabContent } from './tabs/UpstreamTab'
import { SaveProgressModal } from './SaveProgressModal'
import { DDNSRemovalConfirmModal } from './DDNSRemovalConfirmModal'
import { CertificateLogModal } from '../CertificateLogModal'
import type { TabType } from './types'
import { useMemo, useState, useEffect, useId, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { useEscapeKey } from '../../hooks/useEscapeKey'
import { useDialogFocus } from '../../hooks/useDialogFocus'
import { isNginxReloadRefusal } from '../../api/client'

interface ProxyHostFormProps {
  host?: ProxyHost | null
  initialTab?: TabType
  onClose: () => void
}

export function ProxyHostForm({ host, initialTab, onClose }: ProxyHostFormProps) {
  const { t } = useTranslation(['proxyHost', 'common'])
  const [activeTab, setActiveTab] = useState<TabType>(initialTab || 'basic')

  const {
    // State
    formData,
    setFormData,
    portInput,
    setPortInput,
    errors,
    setErrors,
    isEditing,

    // Certificate
    certState,
    setCertMode,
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

    // Data from queries
    availableCerts,
    pendingCerts,
    availableAccessLists,
    availableAuthProviders,
    dnsProviders,
    geoipStatus,
    countryCodes,
    existingGeoRestriction,

    // Mutations
    mutation,
    certCreating,

    // Save progress
    saveProgress,
    closeSaveProgress,
    geoNameErrors,
    ddnsConfirmOpen,
    confirmDdnsRemoval,
    cancelDdnsConfirm,

    // Certificate log modal
    pendingCertId,
    closeCertLogModal,

    hydrationVersion,

    // Handlers
    handleSubmit,
    addDomain,
    removeDomain,
    updateDomain,
  } = useProxyHostForm(host, onClose)

  const isStream = formData.proxy_type === 'stream'

  const tabs = useMemo(() => (
    isStream
      ? [
        { id: 'basic' as TabType, label: t('form.tabs.basic'), icon: '🌐' },
        { id: 'advanced' as TabType, label: t('form.tabs.advanced'), icon: '⚙️' },
      ]
      : [
        { id: 'basic' as TabType, label: t('form.tabs.basic'), icon: '🌐' },
        { id: 'ssl' as TabType, label: t('form.tabs.ssl'), icon: '🔒' },
        { id: 'security' as TabType, label: t('form.tabs.security'), icon: '🛡️' },
        { id: 'protection' as TabType, label: t('form.tabs.protection'), icon: '🚫' },
        { id: 'performance' as TabType, label: t('form.tabs.performance'), icon: '⚡' },
        { id: 'upstream' as TabType, label: t('form.tabs.upstream'), icon: '⚖️' },
        { id: 'advanced' as TabType, label: t('form.tabs.advanced'), icon: '⚙️' },
      ]
  ), [isStream, t])

  const titleId = useId()
  const { panelRef, onKeyDown: onPanelKeyDown } = useDialogFocus()

  // Escape, the × and Cancel used to drop every unsaved edit without a word.
  // The baseline follows the form until the operator first touches it, and is
  // taken again whenever the host's own settings arrive (they load after the
  // form opens), so an untouched edit form never counts as changed.
  const formSnapshot = JSON.stringify([
    formData, portInput, certState.mode, certState.data, botFilterData, geoData, allowedIPsInput,
    blockedCloudProviders, cloudProviderChallengeMode, cloudProviderAllowSearchBots, cloudDisableGlobal,
  ])
  const baselineRef = useRef<string | null>(null)
  const touchedRef = useRef(false)
  const baselineHydrationRef = useRef(hydrationVersion)
  useEffect(() => {
    if (!touchedRef.current || baselineHydrationRef.current !== hydrationVersion) {
      baselineHydrationRef.current = hydrationVersion
      baselineRef.current = formSnapshot
    }
  }, [formSnapshot, hydrationVersion])
  const markTouched = () => {
    touchedRef.current = true
  }
  const requestClose = () => {
    const dirty = touchedRef.current && baselineRef.current !== formSnapshot
    if (!dirty || window.confirm(t('form.discardConfirm'))) onClose()
  }

  // ESC to close. Both this and ModalShell listen for ESC on document, so
  // while the DDNS confirm or the save progress modal is open ESC would
  // dismiss it AND close the form. Let the open modal own the key: the save
  // progress modal closes the form itself once the host is saved, and on an
  // error it returns to the form with the edits intact.
  useEscapeKey(requestClose, !ddnsConfirmOpen && !saveProgress.isOpen)

  useEffect(() => {
    if (!tabs.some(tab => tab.id === activeTab)) {
      setActiveTab('basic')
    }
  }, [activeTab, tabs])

  // Auto-switch to tab with error on validation failure
  useEffect(() => {
    if (Object.keys(errors).length > 0) {
      if (errors.domain_names || errors.forward_host || errors.forward_port || errors.stream_listen_port || errors.ddns_provider_id) {
        setActiveTab('basic')
      } else if (errors.certificate_id) {
        // Stream TLS termination has no SSL tab — the cert dropdown lives in
        // the Basic tab. HTTP certs live in the SSL tab.
        setActiveTab(isStream ? 'basic' : 'ssl')
      }
    }
  }, [errors, isStream])

  // After a refused submit, put focus on the first field that needs fixing,
  // once its tab is the one on screen. Blur validation never moves focus.
  const focusErrorRef = useRef(false)
  useEffect(() => {
    if (!focusErrorRef.current) return
    if (Object.keys(errors).length === 0) {
      focusErrorRef.current = false
      return
    }
    const invalid = panelRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')
    if (invalid) {
      focusErrorRef.current = false
      invalid.focus()
    }
  }, [errors, activeTab, panelRef])

  return (
    <div role="dialog" aria-modal="true" aria-labelledby={titleId} className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4 overflow-y-auto">
      <div
        ref={panelRef}
        tabIndex={-1}
        onKeyDown={onPanelKeyDown}
        onPointerDownCapture={markTouched}
        onKeyDownCapture={markTouched}
        className="bg-white dark:bg-slate-800 rounded-xl shadow-xl w-full max-w-4xl min-h-[min(600px,90dvh)] max-h-[90dvh] overflow-hidden flex flex-col transition-colors outline-none"
      >
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-700 flex items-center justify-between bg-slate-50 dark:bg-slate-800/50">
          <div className="flex items-center gap-4">
            <div>
              <h2 id={titleId} className="text-xl font-semibold text-slate-900 dark:text-white">
                {isEditing ? t('form.editTitle') : t('form.addTitle')}
              </h2>
              {isEditing && host && (
                <p className="text-sm text-slate-500 dark:text-slate-400 mt-0.5">{host.domain_names.join(', ')}</p>
              )}
            </div>
            {/* Enable/Disable Toggle */}
            <button
              type="button"
              role="switch"
              aria-checked={formData.enabled}
              aria-label={t('list.status.active')}
              onClick={() => setFormData(prev => ({ ...prev, enabled: !prev.enabled }))}
              className={`relative inline-flex h-7 w-14 flex-shrink-0 items-center rounded-full transition-colors ${formData.enabled ? 'bg-green-700' : 'bg-slate-300 dark:bg-slate-600'
                }`}
              title={formData.enabled ? t('actions.disable') : t('actions.enable')}
            >
              <span
                className={`inline-block h-5 w-5 transform rounded-full bg-white shadow-sm transition-transform ${formData.enabled ? 'translate-x-8' : 'translate-x-1'
                  }`}
              />
              <span aria-hidden="true" className={`absolute text-[10px] font-bold ${formData.enabled ? 'left-1.5 text-white' : 'right-1.5 text-slate-500'}`}>
                {formData.enabled ? 'ON' : 'OFF'}
              </span>
            </button>
          </div>
          <button
            onClick={requestClose}
            aria-label={t('common:buttons.close')}
            className="p-2 text-slate-500 dark:text-slate-400 hover:text-slate-600 dark:hover:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors"
          >
            <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>

        {/* Tabs */}
        <div className="px-6 border-b border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800">
          <nav className="flex flex-wrap gap-1 -mb-px">
            {tabs.map(tab => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`px-3 py-3 text-sm font-medium border-b-2 transition-colors flex items-center gap-1.5 whitespace-nowrap ${activeTab === tab.id
                  ? 'border-primary-600 text-primary-600 dark:text-primary-400'
                  : 'border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:border-slate-300 dark:hover:border-slate-600'
                  }`}
              >
                <span>{tab.icon}</span>
                {tab.label}
              </button>
            ))}
          </nav>
        </div>

        {/* Form Content */}
        <form
          onSubmit={(e) => {
            focusErrorRef.current = true
            void handleSubmit(e)
          }}
          className="flex-1 overflow-y-auto"
        >
          {/* Config Error Banner */}
          {isEditing && host?.config_status === 'error' && host.config_error && (() => {
            const err = host.config_error.toLowerCase()
            let guideKey: string
            let targetTab: TabType | null = null

            if (err.includes('ssl_certificate') || err.includes('ssl_cert') || err.includes('fullchain.pem') || err.includes('privkey.pem') || err.includes('certificate')) {
              guideKey = 'form.configError.guides.ssl'
              targetTab = 'ssl'
            } else if (err.includes('unknown directive') || err.includes('invalid number of arguments') || err.includes('directive is not allowed') || err.includes('unexpected "}"') || err.includes('unexpected end of file')) {
              guideKey = 'form.configError.guides.advanced'
              targetTab = 'advanced'
            } else if (err.includes('waf') || err.includes('modsec') || err.includes('modsecurity')) {
              guideKey = 'form.configError.guides.waf'
              targetTab = 'security'
            } else if (err.includes('upstream') || err.includes('proxy_pass') || err.includes('host not found') || err.includes('could not be resolved')) {
              guideKey = 'form.configError.guides.upstream'
              targetTab = 'basic'
            } else if (err.includes('limit_req') || err.includes('rate_limit') || err.includes('limit_req_zone')) {
              guideKey = 'form.configError.guides.rateLimit'
              targetTab = 'security'
            } else if (err.includes('access') || err.includes('deny') || err.includes('allow')) {
              guideKey = 'form.configError.guides.accessList'
              targetTab = 'protection'
            } else {
              guideKey = 'form.configError.guides.general'
            }

            return (
              <div className="mx-6 mt-4 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg p-4 flex items-start gap-3">
                <svg className="w-5 h-5 text-red-500 flex-shrink-0 mt-0.5" fill="currentColor" viewBox="0 0 20 20">
                  <path fillRule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zM8.707 7.293a1 1 0 00-1.414 1.414L8.586 10l-1.293 1.293a1 1 0 101.414 1.414L10 11.414l1.293 1.293a1 1 0 001.414-1.414L11.414 10l1.293-1.293a1 1 0 00-1.414-1.414L10 8.586 8.707 7.293z" clipRule="evenodd" />
                </svg>
                <div className="flex-1 min-w-0">
                  <h4 className="text-sm font-medium text-red-800 dark:text-red-300">{t('form.configError.title')}</h4>
                  <p className="mt-1 text-xs text-red-700 dark:text-red-400 font-mono break-all">{host.config_error}</p>
                  <div className="mt-2 flex items-center gap-2">
                    <p className="text-xs text-red-600 dark:text-red-500">{t(guideKey)}</p>
                    {targetTab && (
                      <button
                        type="button"
                        onClick={() => setActiveTab(targetTab!)}
                        className="text-xs font-medium text-red-700 dark:text-red-300 underline hover:text-red-900 dark:hover:text-red-200 transition-colors"
                      >
                        {t('form.configError.goToTab', { tab: t(`form.tabs.${targetTab}`) })}
                      </button>
                    )}
                  </div>
                </div>
              </div>
            )
          })()}
          <div className="p-6">
            {/* Basic Tab */}
            {activeTab === 'basic' && (
              <BasicTabContent
                formData={formData}
                setFormData={setFormData}
                portInput={portInput}
                setPortInput={setPortInput}
                errors={errors}
                setErrors={setErrors}
                addDomain={addDomain}
                removeDomain={removeDomain}
                updateDomain={updateDomain}
                availableCerts={availableCerts}
                dnsProviders={dnsProviders}
              />
            )}

            {/* SSL Tab */}
              {activeTab === 'ssl' && !isStream && (
              <SSLTabContent
                formData={formData}
                setFormData={setFormData}
                certState={certState}
                setCertMode={setCertMode}
                setNewCertData={setNewCertData}
                errors={errors}
                availableCerts={availableCerts}
                pendingCerts={pendingCerts}
                dnsProviders={dnsProviders}
              />
            )}

            {/* Security Tab */}
              {activeTab === 'security' && !isStream && (
              <SecurityTabContent
                hostId={host?.id}
                formData={formData}
                setFormData={setFormData}
                botFilterData={botFilterData}
                setBotFilterData={setBotFilterData}
                geoData={geoData}
                setGeoData={setGeoData}
                geoSearchTerm={geoSearchTerm}
                setGeoSearchTerm={setGeoSearchTerm}
                allowedIPsInput={allowedIPsInput}
                setAllowedIPsInput={setAllowedIPsInput}
                blockedCloudProviders={blockedCloudProviders}
                setBlockedCloudProviders={setBlockedCloudProviders}
                cloudProviderChallengeMode={cloudProviderChallengeMode}
                setCloudProviderChallengeMode={setCloudProviderChallengeMode}
                cloudProviderAllowSearchBots={cloudProviderAllowSearchBots}
                setCloudProviderAllowSearchBots={setCloudProviderAllowSearchBots}
                cloudDisableGlobal={cloudDisableGlobal}
                setCloudDisableGlobal={setCloudDisableGlobal}
                availableAccessLists={availableAccessLists}
                availableAuthProviders={availableAuthProviders}
                geoipStatus={geoipStatus}
                countryCodes={countryCodes}
                geoRestriction={existingGeoRestriction}
                priorityAllowErrors={geoNameErrors}
              />
            )}

            {/* Performance Tab */}
              {activeTab === 'performance' && !isStream && (
              <PerformanceTabContent
                formData={formData}
                setFormData={setFormData}
              />
            )}

            {/* Upstream Tab */}
              {activeTab === 'upstream' && !isStream && (
                isEditing && host ? (
                  <UpstreamTabContent hostId={host.id} />
                ) : (
                  <div className="text-center py-10 px-6 text-slate-500 dark:text-slate-400">
                    <div className="text-3xl mb-3">⚖️</div>
                    <p className="text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
                      {t('form.upstream.createFirstTitle', '로드 밸런싱은 호스트 저장 후 설정할 수 있어요')}
                    </p>
                    <p className="text-xs max-w-sm mx-auto leading-relaxed">
                      {t('form.upstream.createFirstHint', '먼저 이 프록시 호스트를 생성한 다음, 목록에서 이 호스트를 수정하면 여러 백엔드 서버와 분배 방식(라운드 로빈/least_conn/IP 해시/랜덤), 헬스 체크를 설정할 수 있습니다.')}
                    </p>
                  </div>
                )
            )}

            {/* Advanced Tab */}
            {activeTab === 'advanced' && (
              <AdvancedTabContent
                formData={formData}
                setFormData={setFormData}
                hostId={isEditing && host ? host.id : undefined}
                isStream={isStream}
              />
            )}

            {/* Protection Tab */}
              {activeTab === 'protection' && !isStream && (
              isEditing && host ? (
                <ProtectionTabContent hostId={host.id} />
              ) : (
                <div className="flex flex-col items-center justify-center py-12 text-center">
                  <div className="w-16 h-16 rounded-full bg-slate-100 dark:bg-slate-700 flex items-center justify-center mb-4">
                    <svg className="w-8 h-8 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
                    </svg>
                  </div>
                  <h3 className="text-lg font-medium text-slate-900 dark:text-white mb-2">{t('form.protection.notAvailable.title')}</h3>
                  <p className="text-sm text-slate-500 dark:text-slate-400 max-w-md">{t('form.protection.notAvailable.description')}</p>
                </div>
              )
            )}
          </div>

          {/* Error message (a refused reload is the save progress warning instead) */}
          {mutation.isError && !isNginxReloadRefusal(mutation.error) && (
            <div className="mx-6 mb-4 bg-red-50 border border-red-200 rounded-lg p-4 text-red-700 text-sm">
              {(mutation.error as Error).message}
            </div>
          )}

          {/* Footer Actions */}
          {/* Footer Actions */}
          <div className="px-6 py-4 bg-slate-50 dark:bg-slate-800/50 border-t border-slate-200 dark:border-slate-700 flex items-center justify-between">
            <div className="text-xs text-slate-500 dark:text-slate-400">
              {isEditing ? t('form.editTitle') : (
                formData.ssl_enabled && certState.mode === 'create'
                  ? t('form.ssl.creatingCertificate')
                  : t('form.addTitle')
              )}
            </div>
            <div className="flex gap-3">
              <button
                type="button"
                onClick={requestClose}
                disabled={certCreating || mutation.isPending}
                className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors disabled:opacity-50"
              >
                {t('common:buttons.cancel')}
              </button>

              {/* Wizard Navigation (only for Create mode) */}
              {!isEditing && (
                <>
                  {/* Previous Button */}
                  {tabs.findIndex(t => t.id === activeTab) > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        const currentIndex = tabs.findIndex(t => t.id === activeTab)
                        if (currentIndex > 0) {
                          setActiveTab(tabs[currentIndex - 1].id)
                        }
                      }}
                      disabled={certCreating || mutation.isPending}
                      className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors disabled:opacity-50"
                    >
                      {t('common:buttons.previous')}
                    </button>
                  )}

                  {/* Next Button */}
                  {tabs.findIndex(t => t.id === activeTab) < tabs.length - 1 && (
                    <button
                      type="button"
                      onClick={() => {
                        const currentIndex = tabs.findIndex(t => t.id === activeTab)
                        if (currentIndex < tabs.length - 1) {
                          setActiveTab(tabs[currentIndex + 1].id)
                        }
                      }}
                      disabled={certCreating || mutation.isPending}
                      className="bg-primary-600 hover:bg-primary-700 disabled:bg-primary-400 text-white px-6 py-2 rounded-lg shadow-sm text-sm font-medium transition-colors"
                    >
                      {t('common:buttons.next')}
                    </button>
                  )}
                </>
              )}

              {/* Save/Create Button (Always visible in Edit mode, or last tab in Create mode) */}
              {(isEditing || tabs.findIndex(t => t.id === activeTab) === tabs.length - 1) && (
                <button
                  type="submit"
                  disabled={certCreating || mutation.isPending}
                  className="bg-primary-600 hover:bg-primary-700 disabled:bg-primary-400 text-white px-6 py-2 rounded-lg shadow-sm text-sm font-medium transition-colors flex items-center gap-2"
                >
                  {(certCreating || mutation.isPending) && (
                    <svg className="animate-spin w-4 h-4" fill="none" viewBox="0 0 24 24">
                      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                      <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" />
                    </svg>
                  )}
                  {certCreating ? t('form.ssl.creatingCertificate') : (
                    isEditing ? t('common:buttons.save') : t('common:buttons.create')
                  )}
                </button>
              )}
            </div>
          </div>
        </form>
      </div>

      {/* Turning DDNS off: offer to delete the records at the provider too (#219) */}
      <DDNSRemovalConfirmModal
        isOpen={ddnsConfirmOpen}
        title={t('form.basic.ddnsDisableTitle')}
        message={t('form.basic.ddnsDisableMessage')}
        hostnames={host?.domain_names ?? []}
        providerCanDelete={
          dnsProviders.length === 0
            ? undefined
            : dnsProviders.find((p) => p.id === host?.ddns_provider_id)?.provider_type === 'cloudflare'
        }
        defaultRemoveProvider
        confirmLabel={t('common:buttons.save')}
        onCancel={cancelDdnsConfirm}
        onConfirm={confirmDdnsRemoval}
      />

      {/* Save Progress Modal */}
      <SaveProgressModal
        isOpen={saveProgress.isOpen}
        isEditing={isEditing}
        currentStep={saveProgress.currentStep}
        error={saveProgress.error}
        errorDetails={saveProgress.errorDetails}
        warning={saveProgress.warning}
        warningDetails={saveProgress.warningDetails}
        onClose={() => {
          // A domain the geo save refused is marked in the Security tab (#320).
          if (geoNameErrors.length > 0) setActiveTab('security')
          closeSaveProgress()
        }}
      />

      {/* Certificate Log Modal */}
      <CertificateLogModal
        isOpen={!!pendingCertId}
        certificateId={pendingCertId}
        onClose={closeCertLogModal}
      />
    </div>
  )
}
