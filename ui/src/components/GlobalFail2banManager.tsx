import { useState, useEffect, useId, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { getGlobalFail2ban, updateGlobalFail2ban } from '../api/global-fail2ban'
import { HelpTip } from './common/HelpTip'
import { BAN_DURATIONS, CUSTOM_DURATION, isCustomDuration } from './banned-ip/banDurations'
import { Button, Checkbox, ErrorBanner, Field, Input, Notice, PageHeader, Section, Select, Skeleton, Switch } from './ui'
import { usePermissions } from '../hooks/usePermissions'
import { UnsavedGuard } from './shell/UnsavedGuard'

/** The blast-radius text marks its key phrase with **…**; render it bold. */
function withBold(text: string) {
  return text.split('**').map((part, i) => (i % 2 === 1 ? <strong key={i} className="font-semibold">{part}</strong> : part))
}

/** A setting that is one line of text and a switch at the end. */
function SwitchRow({ title, help, checked, onChange }: { title: string; help: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="flex items-start justify-between gap-4 py-3.5 first:pt-0 last:pb-0">
      <div className="min-w-0">
        <p className="text-sm font-semibold text-fg">{title}</p>
        <p className="mt-0.5 text-caption text-fg-subtle">{help}</p>
      </div>
      <Switch checked={checked} onChange={onChange} aria-label={title} />
    </div>
  )
}

/**
 * The global jail acts on requests that matched no configured host — the
 * catch-all traffic a per-host jail can never see, which is why adding 444 to a
 * host's fail codes does nothing.
 *
 * Its bans apply to EVERY host, so the screen leads with that rather than
 * burying it: a false positive here is an instance-wide outage, not one site's
 * problem. The server enforces the same thing by refusing to switch the jail on
 * while Trusted Proxies are empty, unless the operator confirms that nothing
 * sits in front of NPG (#400).
 */
export function GlobalFail2banManager() {
  const { t } = useTranslation(['fail2ban', 'common', 'waf'])
  const queryClient = useQueryClient()
  const canWrite = usePermissions().can('waf:write')

  const { data, isLoading, error: loadError, refetch } = useQuery({
    queryKey: ['global-fail2ban'],
    queryFn: getGlobalFail2ban,
  })

  const [enabled, setEnabled] = useState(false)
  const [maxRetries, setMaxRetries] = useState(5)
  const [findTime, setFindTime] = useState(600)
  const [banTime, setBanTime] = useState(3600)
  const [failCodes, setFailCodes] = useState('400,444')
  const [action, setAction] = useState('log')
  const [ignorePrivate, setIgnorePrivate] = useState(false)
  const [countBinary, setCountBinary] = useState(false)
  const [confirmNoProxy, setConfirmNoProxy] = useState(false)
  // Picking "custom" keeps the current value, which is usually one of the
  // offered durations, so the choice has to be remembered on its own (#420).
  const [customDuration, setCustomDuration] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  const confirmId = useId()
  const errorId = useId()
  const confirmRef = useRef<HTMLInputElement>(null)

  // Only switching the jail on is checked, so an enabled jail never asks again.
  const needsConfirm = !!data && !data.enabled && enabled && !data.trusted_proxies_configured
  const confirmMissing = needsConfirm && !confirmNoProxy
  // Switched on with no trusted proxy and no confirmation on record (Trusted
  // Proxies cleared later, or confirmed before v2.73.0 kept it): it counts
  // nothing until confirmed (#415). Saving without the box stays allowed.
  const inert = !!data && data.enabled && enabled && !data.trusted_proxies_configured && !data.no_proxy_confirmed

  useEffect(() => {
    if (!data) return
    setEnabled(data.enabled)
    setMaxRetries(data.max_retries)
    setFindTime(data.find_time)
    setBanTime(data.ban_time)
    setFailCodes(data.fail_codes)
    setAction(data.action)
    setIgnorePrivate(data.ignore_private_ips ?? false)
    setCountBinary(data.count_binary_requests ?? false)
  }, [data])

  const mutation = useMutation({
    mutationFn: () =>
      updateGlobalFail2ban({
        enabled,
        max_retries: maxRetries,
        find_time: findTime,
        ban_time: banTime,
        fail_codes: failCodes,
        action,
        ignore_private_ips: ignorePrivate,
        count_binary_requests: countBinary,
        confirm_no_proxy: needsConfirm || inert ? confirmNoProxy : undefined,
      }),
    onSuccess: () => {
      setError(null)
      setConfirmNoProxy(false)
      setSaved(true)
      setTimeout(() => setSaved(false), 3000)
      queryClient.invalidateQueries({ queryKey: ['global-fail2ban'] })
    },
    onError: (e: unknown) => {
      setSaved(false)
      setError(e instanceof Error ? e.message : String(e))
    },
  })

  const save = () => {
    if (confirmMissing) {
      setSaved(false)
      setError(t('global.confirmNoProxyRequired'))
      confirmRef.current?.focus()
      return
    }
    mutation.mutate()
  }

  if (isLoading) {
    return (
      <div className="flex flex-col gap-4" aria-busy="true">
        <PageHeader title={t('navigation:sidebar.items.globalFail2ban')} description={t('global.subtitle')} />
        <Skeleton className="h-40 rounded-section" />
        <Skeleton className="h-64 rounded-section" />
      </div>
    )
  }

  if (loadError || !data) {
    return (
      <div className="flex flex-col gap-4">
        <PageHeader title={t('navigation:sidebar.items.globalFail2ban')} description={t('global.subtitle')} />
        <ErrorBanner
          title={t('common:messages.loadingError')}
          detail={loadError instanceof Error ? loadError.message : undefined}
          onRetry={() => refetch()}
        />
      </div>
    )
  }

  const customBanTime = customDuration || isCustomDuration(banTime)
  // One save, and only once something differs from what is stored. Ticking the
  // no-proxy confirmation is a change of its own: it is sent with the save.
  const dirty =
    enabled !== data.enabled ||
    maxRetries !== data.max_retries ||
    findTime !== data.find_time ||
    banTime !== data.ban_time ||
    failCodes !== data.fail_codes ||
    action !== data.action ||
    ignorePrivate !== (data.ignore_private_ips ?? false) ||
    countBinary !== (data.count_binary_requests ?? false) ||
    ((needsConfirm || inert) && confirmNoProxy)

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t('navigation:sidebar.items.globalFail2ban')} description={t('global.subtitle')} />

      <Section>
        <p className="text-sm text-fg-muted">{t('global.intro')}</p>
        <Notice tone="warning">{withBold(t('global.blastRadius'))}</Notice>
        <p className="text-caption text-fg-subtle">{t('global.excluded')}</p>
      </Section>

      {/* A role without waf:write (viewer) reads the settings; the fieldset disables every control. (#222) */}
      <fieldset disabled={!canWrite} className="m-0 flex min-w-0 flex-col gap-4 border-0 p-0">
        <Section>
          <div className="flex flex-col divide-y divide-subtle">
            <div className="flex flex-col gap-3 pb-3.5">
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <p className="text-sm font-semibold text-fg">{t('global.enable')}</p>
                  <p className="mt-0.5 text-caption text-fg-subtle">{t('global.enableHelp')}</p>
                </div>
                <Switch checked={enabled} onChange={setEnabled} aria-label={t('global.enable')} />
              </div>

              {/* Trusted Proxies is empty: right for a server reached directly, wrong behind a CDN (#400) */}
              {(needsConfirm || inert) && (
                <Notice tone="warning">
                  {inert && <p className="mb-3 font-semibold">{t('global.inert')}</p>}
                  <div className="flex items-start gap-3">
                    <Checkbox
                      ref={confirmRef}
                      id={confirmId}
                      checked={confirmNoProxy}
                      onChange={(e) => {
                        setConfirmNoProxy(e.target.checked)
                        if (e.target.checked) setError(null)
                      }}
                      aria-invalid={error !== null && confirmMissing}
                      aria-describedby={error !== null && confirmMissing ? errorId : undefined}
                      className="mt-px"
                    />
                    <div className="min-w-0">
                      <label htmlFor={confirmId} className="cursor-pointer font-semibold">
                        {t('global.confirmNoProxy')}
                      </label>
                      <p className="mt-1 text-caption">{t('global.confirmNoProxyHelp')}</p>
                    </div>
                  </div>
                </Notice>
              )}
            </div>

            {/* Leave LAN addresses alone — every jail, per-host ones included (#384) */}
            <SwitchRow title={t('global.ignorePrivate')} help={t('global.ignorePrivateHelp')} checked={ignorePrivate} onChange={setIgnorePrivate} />

            {/* Binary junk logged with no host, such as TLS sent to port 80 (#411) */}
            <SwitchRow title={t('global.countBinary')} help={t('global.countBinaryHelp')} checked={countBinary} onChange={setCountBinary} />
          </div>
        </Section>

        <Section>
          <p className="text-caption text-fg-subtle">{t('global.hostsFollow')}</p>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <Field
              label={
                <span className="inline-flex items-center">
                  {t('settings.maxRetries')}
                  <HelpTip content={t('global.maxRetriesHelp')} />
                </span>
              }
            >
              <Input type="number" min={1} value={maxRetries} onChange={(e) => setMaxRetries(Number(e.target.value))} />
            </Field>

            <Field
              label={
                <span className="inline-flex items-center">
                  {t('settings.findTime')}
                  <HelpTip content={t('settings.findTimeHelp')} />
                </span>
              }
            >
              <Input type="number" min={1} value={findTime} onChange={(e) => setFindTime(Number(e.target.value))} />
            </Field>

            <Field
              label={
                <span className="inline-flex items-center">
                  {t('settings.banTime')}
                  <HelpTip content={t('settings.banTimeHelp')} />
                </span>
              }
            >
              {(control) => (
                <div className="flex flex-col gap-2">
                  <Select
                    {...control}
                    value={customBanTime ? CUSTOM_DURATION : banTime}
                    onChange={(e) => {
                      const v = Number(e.target.value)
                      if (v === CUSTOM_DURATION) {
                        setCustomDuration(true)
                        return
                      }
                      setCustomDuration(false)
                      setBanTime(v)
                    }}
                  >
                    {BAN_DURATIONS.map((d) => (
                      <option key={d.key} value={d.seconds}>
                        {t(`bannedIp.durations.${d.key}`, { ns: 'waf' })}
                      </option>
                    ))}
                    <option value={CUSTOM_DURATION}>{t('settings.banTimeCustom')}</option>
                  </Select>
                  {customBanTime && (
                    <Input
                      type="number"
                      min={0}
                      value={banTime}
                      onChange={(e) => setBanTime(Number(e.target.value))}
                      placeholder={t('settings.banTimeSecondsPlaceholder')}
                      aria-label={t('settings.banTimeCustom')}
                    />
                  )}
                </div>
              )}
            </Field>

            <Field
              label={
                <span className="inline-flex items-center">
                  {t('settings.action')}
                  <HelpTip content={t('global.actionHelp')} />
                </span>
              }
            >
              <Select value={action} onChange={(e) => setAction(e.target.value)}>
                <option value="log">{t('settings.actionOptions.log')}</option>
                <option value="notify">{t('settings.actionOptions.notify')}</option>
                <option value="block">{t('settings.actionOptions.block')}</option>
              </Select>
            </Field>
          </div>

          <Field
            label={
              <span className="inline-flex items-center">
                {t('settings.failCodes')}
                <HelpTip content={t('global.failCodesHelp')} />
              </span>
            }
            hint={t('global.failCodesNote')}
          >
            <Input type="text" className="font-mono" value={failCodes} onChange={(e) => setFailCodes(e.target.value)} />
          </Field>
        </Section>
      </fieldset>

      {error && (
        <Notice tone="danger" role="alert" id={errorId}>
          {error}
        </Notice>
      )}

      <div className="flex flex-wrap items-center justify-end gap-3">
        {saved && (
          <span role="status" className="text-sm text-success">
            {t('global.saved')}
          </span>
        )}
        {!canWrite && <p className="me-auto text-caption text-fg-subtle">{t('common:noPermission')}</p>}
        <UnsavedGuard when={dirty && canWrite} />
        <Button
          variant="primary"
          onClick={save}
          disabled={!dirty || !canWrite}
          title={canWrite ? undefined : t('common:noPermission')}
          loading={mutation.isPending}
        >
          {t('common:buttons.save')}
        </Button>
      </div>
    </div>
  )
}
