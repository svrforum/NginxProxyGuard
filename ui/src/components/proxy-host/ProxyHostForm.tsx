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
import { ConfigErrorNotice } from './ConfigErrorNotice'
import { tabOfError, validateProxyHostForm } from './hooks/proxyHostValidation'
import { useMemo, useState, useEffect, useId, useRef, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { usePermissions } from '../../hooks/usePermissions'
import { isNginxReloadRefusal } from '../../api/client'
import {
  Button,
  EmptyState,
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
  Section,
  Switch,
  Tab,
  focusField,
  useConfirm,
} from '../ui'

interface ProxyHostFormProps {
  host?: ProxyHost | null
  initialTab?: TabType
  onClose: () => void
}

export function ProxyHostForm({ host, initialTab, onClose }: ProxyHostFormProps) {
  const { t } = useTranslation(['proxyHost', 'common'])
  const confirm = useConfirm()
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
  // Esc reaches every open dialog's listener, so with the question open one key
  // press can ask to close again; ignore requests until the answer is in.
  const askingDiscardRef = useRef(false)
  const requestClose = async () => {
    if (askingDiscardRef.current) return
    const dirty = touchedRef.current && baselineRef.current !== formSnapshot
    if (dirty) {
      askingDiscardRef.current = true
      const discard = await confirm({ title: t('form.discardConfirm'), confirmLabel: t('form.discard'), tone: 'danger' })
      setTimeout(() => {
        askingDiscardRef.current = false
      }, 0)
      if (!discard) return
    }
    onClose()
  }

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
    requestClose()
  }

  useEffect(() => {
    if (!tabs.some(tab => tab.id === activeTab)) {
      setActiveTab('basic')
    }
  }, [activeTab, tabs])

  // Tabs holding a field error, or a domain the geo save refused (#320): each
  // gets a mark. Clicking a tab still switches freely.
  const errorTabs = useMemo(() => {
    const marked = new Set<TabType>()
    for (const [field, message] of Object.entries(errors)) if (message) marked.add(tabOfError(field, isStream))
    if (geoNameErrors.length > 0) marked.add('security')
    return marked
  }, [errors, geoNameErrors, isStream])

  // After a refused Next or Save, show the tab that holds the error (Next: the
  // tab it was leaving; Save: the first in order) and put focus on its first
  // invalid field. Blur validation never moves focus or switches tabs.
  const pendingFocusRef = useRef<TabType | 'first' | null>(null)
  useEffect(() => {
    const pending = pendingFocusRef.current
    if (!pending) return
    const holdsError = (tab: TabType) =>
      Object.entries(errors).some(([field, message]) => message && tabOfError(field, isStream) === tab)
    const target = pending === 'first' ? tabs.find((tab) => holdsError(tab.id))?.id : holdsError(pending) ? pending : undefined
    if (!target) {
      pendingFocusRef.current = null
      return
    }
    if (target !== activeTab) {
      setActiveTab(target)
      return
    }
    const invalid = rootRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')
    if (invalid) {
      pendingFocusRef.current = null
      focusField(invalid)
    }
  }, [errors, activeTab, tabs, isStream])

  // Next checks the fields of the tab it leaves, as Create would: one that
  // would refuse the host keeps the wizard here with the error at the field.
  const goNext = () => {
    const leaving = activeTab
    const found = validateProxyHostForm({ formData, portInput, certMode: certState.mode, t: (key) => t(key) })
    const here = Object.fromEntries(Object.entries(found).filter(([field]) => tabOfError(field, isStream) === leaving))
    setErrors((prev) => ({
      ...Object.fromEntries(Object.entries(prev).filter(([field]) => tabOfError(field, isStream) !== leaving)),
      ...here,
    }))
    if (Object.keys(here).length > 0) {
      pendingFocusRef.current = leaving
      return
    }
    setActiveTab(tabs[tabs.findIndex((tab) => tab.id === leaving) + 1].id)
  }

  const busy = certCreating || mutation.isPending
  const tabIndex = tabs.findIndex((tab) => tab.id === activeTab)
  const isLastTab = tabIndex === tabs.length - 1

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
        <div ref={rootRef} className="contents" onPointerDownCapture={markTouched} onKeyDownCapture={markTouched}>
          <ModalHeader
            titleId={titleId}
            title={isEditing ? t('form.editTitle') : t('form.addTitle')}
            subtitle={
              isEditing && host ? (
                // One line: a long domain used to take three lines of a phone's header.
                <span className="block truncate" title={host.domain_names.join(', ')}>
                  {host.domain_names.join(', ')}
                </span>
              ) : undefined
            }
            onClose={requestClose}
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
              there is more, and the wizard's Next walks through every tab. */}
          <ModalTabs overflow="scroll" aria-label={isEditing ? t('form.editTitle') : t('form.addTitle')}>
            {tabs.map((tab) => (
              <Tab key={tab.id} selected={activeTab === tab.id} icon={tab.icon} onClick={() => setActiveTab(tab.id)}>
                {tab.label}
                {errorTabs.has(tab.id) && (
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
              pendingFocusRef.current = 'first'
              void handleSubmit(e)
            }}
            className="flex min-h-0 flex-1 flex-col"
          >
            <ModalBody>
              {isEditing && host?.config_status === 'error' && host.config_error && (
                <ConfigErrorNotice configError={host.config_error} onGoToTab={setActiveTab} />
              )}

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

                {activeTab === 'performance' && !isStream && (
                  <PerformanceTabContent formData={formData} setFormData={setFormData} />
                )}

                {activeTab === 'upstream' && !isStream && (
                  isEditing && host ? (
                    <UpstreamTabContent hostId={host.id} />
                  ) : (
                    <Section>
                      <EmptyState
                        icon={<IconSplit />}
                        title={t('form.upstream.createFirstTitle', '로드 밸런싱은 호스트 저장 후 설정할 수 있어요')}
                        description={t('form.upstream.createFirstHint', '먼저 이 프록시 호스트를 생성한 다음, 목록에서 이 호스트를 수정하면 여러 백엔드 서버와 분배 방식(라운드 로빈/least_conn/IP 해시/랜덤), 헬스 체크를 설정할 수 있습니다.')}
                      />
                    </Section>
                  )
                )}

                {activeTab === 'advanced' && (
                  <AdvancedTabContent
                    formData={formData}
                    setFormData={setFormData}
                    hostId={isEditing && host ? host.id : undefined}
                    isStream={isStream}
                  />
                )}

                {activeTab === 'protection' && !isStream && (
                  isEditing && host ? (
                    <ProtectionTabContent hostId={host.id} />
                  ) : (
                    <Section>
                      <EmptyState
                        icon={<IconLock />}
                        title={t('form.protection.notAvailable.title')}
                        description={t('form.protection.notAvailable.description')}
                      />
                    </Section>
                  )
                )}
              </fieldset>

              {/* Error message (a refused reload is the save progress warning instead) */}
              {mutation.isError && !isNginxReloadRefusal(mutation.error) && (
                <Notice tone="danger" role="alert">
                  {(mutation.error as Error).message}
                </Notice>
              )}
            </ModalBody>

            <ModalFooter>
              {/* Why Save is off for a read-only role. (The old "Creating certificate…"
                  caption showed before anything was created; the Create button says it
                  while it happens.) */}
              {readOnly && <p className="me-auto text-caption text-fg-subtle">{t('common:noPermission')}</p>}

              <Button onClick={requestClose} disabled={busy}>
                {t('common:buttons.cancel')}
              </Button>

              {/* Wizard Navigation (only for Create mode) */}
              {!isEditing && tabIndex > 0 && (
                <Button onClick={() => setActiveTab(tabs[tabIndex - 1].id)} disabled={busy}>
                  {t('common:buttons.previous')}
                </Button>
              )}
              {!isEditing && !isLastTab && (
                <Button onClick={goNext} disabled={busy}>
                  {t('common:buttons.next')}
                </Button>
              )}

              {/* Save/Create is on every tab: the other tabs are optional, so a host
                  can be created from the first one. It checks every tab and shows
                  the first field that would refuse the host. */}
              <Button
                type="submit"
                variant="primary"
                loading={busy}
                disabled={readOnly}
                title={readOnly ? t('common:noPermission') : undefined}
              >
                {certCreating ? t('form.ssl.creatingCertificate') : (
                  isEditing ? t('common:buttons.save') : t('common:buttons.create')
                )}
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
    </>
  )
}
