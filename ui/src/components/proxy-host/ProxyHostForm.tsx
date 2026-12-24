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
import { HostTrouble } from './HostTrouble'
import { tabOfError } from './hooks/proxyHostValidation'
import { useMemo, useState, useEffect, useId, useRef, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { usePermissions } from '../../hooks/usePermissions'
import { UnsavedGuard } from '../shell/UnsavedGuard'
import {
  Button,
  IconAlert,
  IconBan,
  IconCode,
  IconGlobe,
  IconLock,
  IconShield,
  IconSplit,
  IconZap,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalShell,
  ModalTabs,
  Notice,
  Switch,
  Tab,
  focusField,
} from '../ui'

interface ProxyHostFormProps {
  host: ProxyHost
  tab: TabType
  onTabChange: (tab: TabType) => void
  onClose: () => void
  /** Everything is saved and applied; the form closes. */
  onSaved: () => void
}

/** The settings of a host. Leaving with edits asks first (UnsavedGuard); changing tabs does not. */
export function ProxyHostForm({ host, tab, onTabChange, onClose, onSaved }: ProxyHostFormProps) {
  const { t } = useTranslation(['proxyHost', 'common'])
  const [done, setDone] = useState(false)

  const {
    // State
    formData,
    setFormData,
    portInput,
    setPortInput,
    errors,
    setErrors,
    dirty,
    loaded,
    live,

    // Certificate
    mayGetHTTPS,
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

    // Handlers
    handleSubmit,
    addDomain,
    removeDomain,
    updateDomain,
  } = useProxyHostForm(host, () => setDone(true))

  // Once the guard below has let go: closing would ask about the saved edits.
  const finish = useRef(() => {})
  useEffect(() => {
    finish.current = () => {
      onClose()
      onSaved()
    }
  })
  useEffect(() => {
    if (done) finish.current()
  }, [done])

  const isStream = formData.proxy_type === 'stream'
  // A role without proxy:write (viewer) sees the form read-only: every control
  // is disabled by the fieldset, and nothing that would be refused is sent.
  const { can } = usePermissions()
  const readOnly = !can('proxy:write')

  const tabs = useMemo(() => {
    const all: Array<{ id: TabType; label: string; icon: ReactNode }> = [
      { id: 'basic', label: t('form.tabs.basic'), icon: <IconGlobe /> },
      { id: 'ssl', label: t('form.tabs.ssl'), icon: <IconLock /> },
      { id: 'security', label: t('form.tabs.security'), icon: <IconShield /> },
      { id: 'protection', label: t('form.tabs.protection'), icon: <IconBan /> },
      { id: 'performance', label: t('form.tabs.performance'), icon: <IconZap /> },
      { id: 'upstream', label: t('form.tabs.upstream'), icon: <IconSplit /> },
      { id: 'advanced', label: t('form.tabs.advanced'), icon: <IconCode /> },
    ]
    return isStream ? all.filter((tab) => tab.id === 'basic' || tab.id === 'advanced') : all
  }, [isStream, t])

  const titleId = useId()
  const rootRef = useRef<HTMLDivElement>(null)

  // ESC to close. ModalShell and every dialog opened over the form listen for
  // ESC on document, so ESC in the DDNS confirm, the save progress, the
  // upstream delete confirm or the container picker would dismiss it AND
  // close the form. Only the topmost dialog acts on the key: the save
  // progress modal closes the form itself once the host is saved, and on an
  // error it returns to the form with the edits intact.
  const closeOnEscape = () => {
    if (ddnsConfirmOpen || saveProgress.isOpen) return
    const dialogs = document.querySelectorAll('[role="dialog"][aria-modal="true"]')
    const own = rootRef.current?.closest('[role="dialog"]')
    if (own && dialogs[dialogs.length - 1] !== own) return
    onClose()
  }

  // A TCP/UDP host has two tabs, and an address may name one that is not there.
  const activeTab = tabs.some((each) => each.id === tab) ? tab : 'basic'

  // Tabs holding a field error, or a domain the geo save refused (#320): each
  // gets a mark. Clicking a tab still switches freely.
  const errorTabs = useMemo(() => {
    const marked = new Set<TabType>()
    for (const [field, message] of Object.entries(errors)) if (message) marked.add(tabOfError(field, isStream))
    if (geoNameErrors.length > 0) marked.add('security')
    return marked
  }, [errors, geoNameErrors, isStream])

  // After a refused save, show the first tab that holds an error and put focus
  // on its first invalid field. Blur validation never moves focus or switches tabs.
  const focusErrorRef = useRef(false)
  useEffect(() => {
    if (!focusErrorRef.current) return
    const target = tabs.find((each) => errorTabs.has(each.id))?.id
    if (!target) {
      focusErrorRef.current = false
      return
    }
    if (target !== activeTab) {
      onTabChange(target)
      return
    }
    const invalid = rootRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')
    if (invalid) {
      focusErrorRef.current = false
      focusField(invalid)
    }
  }, [errorTabs, activeTab, tabs, onTabChange])

  const busy = certCreating || mutation.isPending

  return (
    <>
      <ModalShell
        isOpen
        onClose={closeOnEscape}
        closeOnBackdrop={false}
        labelledById={titleId}
        bodyScroll
        panelClassName="max-w-4xl min-h-[min(600px,90dvh)]"
      >
        {/* display: contents — the regions stay ModalShell's flex children. */}
        <div ref={rootRef} className="contents">
          <UnsavedGuard when={dirty && !done} />
          <ModalHeader
            titleId={titleId}
            title={t('form.editTitle')}
            subtitle={
              // One line: a long domain used to take three lines of a phone's header.
              <span className="block truncate" title={host.domain_names.join(', ')}>
                {host.domain_names.join(', ')}
              </span>
            }
            onClose={onClose}
            closeLabel={t('common:buttons.close')}
          >
            {/* The host's on/off state in words next to its switch. */}
            <span className={`inline-flex shrink-0 items-center gap-1.5 text-[0.8125rem] font-semibold ${formData.enabled ? 'text-success' : 'text-fg-subtle'}`}>
              <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
              {formData.enabled ? t('list.status.active') : t('list.status.disabled')}
            </span>
            <Switch
              checked={formData.enabled ?? false}
              onChange={(enabled) => setFormData(prev => ({ ...prev, enabled }))}
              aria-label={t('list.status.active')}
              title={readOnly ? t('common:noPermission') : formData.enabled ? t('actions.disable') : t('actions.enable')}
              disabled={readOnly}
            />
          </ModalHeader>

          {/* One scrolling line: at 390px a wrapped row took three lines (~130px)
              of a short dialog on every tab. The scrollbar and faded edge show
              there is more. */}
          <ModalTabs overflow="scroll" aria-label={t('form.editTitle')}>
            {tabs.map((each) => (
              <Tab key={each.id} selected={activeTab === each.id} icon={each.icon} onClick={() => onTabChange(each.id)}>
                {each.label}
                {errorTabs.has(each.id) && (
                  <>
                    <IconAlert size={14} className="shrink-0 text-danger" aria-hidden="true" />
                    <span className="sr-only">{t('form.tabHasErrors')}</span>
                  </>
                )}
              </Tab>
            ))}
          </ModalTabs>

          <form
            onSubmit={(e) => {
              focusErrorRef.current = true
              void handleSubmit(e)
            }}
            className="flex min-h-0 flex-1 flex-col"
          >
            <ModalBody>
              <HostTrouble host={host} live={live} onGoToTab={onTabChange} />

              <fieldset disabled={readOnly} className="m-0 flex min-w-0 flex-col gap-3 border-0 p-0">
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

                {activeTab === 'ssl' && !isStream && (
                  <SSLTabContent
                    live={live}
                    stored={loaded}
                    mayGetHTTPS={mayGetHTTPS}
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

                {activeTab === 'security' && !isStream && (
                  <SecurityTabContent
                    hostId={host.id}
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

                {activeTab === 'performance' && !isStream && (
                  <PerformanceTabContent formData={formData} setFormData={setFormData} />
                )}

                {activeTab === 'upstream' && !isStream && <UpstreamTabContent hostId={host.id} />}

                {activeTab === 'advanced' && (
                  <AdvancedTabContent formData={formData} setFormData={setFormData} hostId={host.id} isStream={isStream} />
                )}

                {activeTab === 'protection' && !isStream && <ProtectionTabContent hostId={host.id} />}
              </fieldset>

              {mutation.isError && (
                <Notice tone="danger" role="alert">
                  {(mutation.error as Error).message}
                </Notice>
              )}
            </ModalBody>

            <ModalFooter>
              {readOnly && <p className="me-auto text-caption text-fg-subtle">{t('common:noPermission')}</p>}
              <Button onClick={onClose} disabled={busy}>
                {t('common:buttons.cancel')}
              </Button>
              {/* Save checks every tab and shows the first field that would refuse the host. */}
              <Button
                type="submit"
                variant="primary"
                loading={busy}
                disabled={readOnly}
                title={readOnly ? t('common:noPermission') : undefined}
              >
                {certCreating ? t('form.ssl.creatingCertificate') : t('common:buttons.save')}
              </Button>
            </ModalFooter>
          </form>

        </div>
      </ModalShell>

      {/* Turning DDNS off: offer to delete the records at the provider too (#219) */}
      <DDNSRemovalConfirmModal
        isOpen={ddnsConfirmOpen}
        title={t('form.basic.ddnsDisableTitle')}
        message={t('form.basic.ddnsDisableMessage')}
        hostnames={host.domain_names}
        providerCanDelete={
          dnsProviders.length === 0
            ? undefined
            : dnsProviders.find((p) => p.id === loaded.ddns_provider_id)?.provider_type === 'cloudflare'
        }
        defaultRemoveProvider
        confirmLabel={t('common:buttons.save')}
        onCancel={cancelDdnsConfirm}
        onConfirm={confirmDdnsRemoval}
      />

      {/* Save Progress Modal */}
      <SaveProgressModal
        isOpen={saveProgress.isOpen}
        currentStep={saveProgress.currentStep}
        error={saveProgress.error}
        errorDetails={saveProgress.errorDetails}
        onClose={() => {
          // What was not saved is marked in its tab.
          if (errors.certificate_id) onTabChange('ssl')
          if (geoNameErrors.length > 0) onTabChange('security')
          closeSaveProgress()
        }}
      />

      {/* Certificate Log Modal */}
      <CertificateLogModal
        isOpen={!!pendingCertId}
        certificateId={pendingCertId}
        onClose={closeCertLogModal}
      />
    </>
  )
}
