import { useState, useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { getSystemSettings, updateSystemSettings } from '../../api/settings'
import { usePermissions } from '../../hooks/usePermissions'
import { ResultNotice } from './ResultNotice'
import { useActionResult } from './useActionResult'
import { Button, Card, ErrorBanner, Field, Notice, PageHeader, Section, Select, Skeleton, Textarea, useConfirm } from '../ui'
import { UnsavedGuard } from '../shell/UnsavedGuard'
import { errorWords } from '../../utils/errorWords'

const REAL_IP_HEADERS = ['X-Forwarded-For', 'X-Real-IP', 'CF-Connecting-IP', 'True-Client-IP']

/**
 * Trusted proxies decide whose forwarded-client-address header nginx believes.
 * Everything that judges a visitor by address — GeoIP country rules, access
 * lists, banned IPs, fail2ban, rate limiting, the WAF — reads the result, which
 * is why the screen leads with what happens if the list is wrong rather than
 * burying it in a tooltip, and asks before a save reloads nginx with it.
 */
export default function TrustedProxySettings() {
  const { t } = useTranslation(['settings', 'common', 'navigation'])
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const { can } = usePermissions()
  const canWrite = can('settings:write')
  const noPermission = canWrite ? undefined : t('common:noPermission')
  const [result, setResult, clearResult] = useActionResult()

  const { data: settings, isLoading, error: loadError, refetch } = useQuery({
    queryKey: ['systemSettings'],
    queryFn: getSystemSettings,
  })

  const [preset, setPreset] = useState('none')
  const [header, setHeader] = useState('X-Forwarded-For')
  const [cidrs, setCidrs] = useState('')

  useEffect(() => {
    if (!settings) return
    setPreset(settings.trusted_proxy_preset || 'none')
    setHeader(settings.real_ip_header || 'X-Forwarded-For')
    setCidrs(settings.trusted_proxy_cidrs || '')
  }, [settings])

  const mutation = useMutation({
    mutationFn: () =>
      updateSystemSettings({
        trusted_proxy_preset: preset,
        real_ip_header: header,
        trusted_proxy_cidrs: cidrs,
      }),
    onMutate: clearResult,
    onSuccess: () => {
      setResult({ type: 'success', text: t('trustedProxies.savedApplying') })
      queryClient.invalidateQueries({ queryKey: ['systemSettings'] })
    },
    onError: (e: unknown) => {
      const words = errorWords(e)
      setResult({ type: 'error', text: t('trustedProxies.saveFailed', { error: t(`trustedProxies.errors.${words.code}`, words) }) })
    },
  })

  const dirty =
    !!settings &&
    (preset !== (settings.trusted_proxy_preset || 'none') ||
      header !== (settings.real_ip_header || 'X-Forwarded-For') ||
      cidrs !== (settings.trusted_proxy_cidrs || ''))

  const save = async () => {
    const ok = await confirm({
      title: t('trustedProxies.confirmTitle'),
      description: (
        <>
          <p>{t('trustedProxies.confirmBody')}</p>
          {header !== 'X-Forwarded-For' && <p className="mt-2 text-danger">{t('trustedProxies.headerSwitchWarning')}</p>}
        </>
      ),
      confirmLabel: t('trustedProxies.confirmApply'),
    })
    if (ok) mutation.mutate()
  }

  const builtins: string[] = settings?.trusted_proxy_builtins || []
  const cfUpdated = settings?.cloudflare_ranges_updated
  // The count must follow the dropdown, not the saved row: read from the saved
  // settings it says "Includes 0 ranges" at the exact moment the operator is
  // deciding whether to turn the preset on.
  const savedPreset = settings?.trusted_proxy_preset || 'none'
  const savedPresetRanges: string[] = settings?.trusted_proxy_preset_ranges || []
  const presetRangeCount = preset === savedPreset ? savedPresetRanges.length : null

  let body: React.ReactNode
  if (isLoading) {
    body = (
      <Card className="flex flex-col gap-3">
        <Skeleton className="h-10" />
        <Skeleton className="h-10" />
        <Skeleton className="h-24" />
      </Card>
    )
  } else if (loadError || !settings) {
    body = (
      <ErrorBanner
        title={t('trustedProxies.loadFailed')}
        detail={loadError instanceof Error ? loadError.message : undefined}
        onRetry={() => refetch()}
      />
    )
  } else {
    body = (
      <fieldset disabled={!canWrite} className="m-0 flex min-w-0 flex-col gap-4 border-0 p-0">
        <Section title={t('trustedProxies.sourcesTitle')} description={t('trustedProxies.intro')}>
          <Field label={t('trustedProxies.preset')} hint={t('trustedProxies.presetHelp')}>
            {(control) => (
              <div className="sm:w-80">
                <Select {...control} value={preset} onChange={(e) => setPreset(e.target.value)}>
                  <option value="none">{t('trustedProxies.presetNone')}</option>
                  <option value="cloudflare">{t('trustedProxies.presetCloudflare')}</option>
                </Select>
              </div>
            )}
          </Field>
          {preset === 'cloudflare' && (
            <p className="-mt-2 text-caption text-fg-muted">
              {presetRangeCount === null
                ? t('trustedProxies.cloudflareRangesPending', { date: cfUpdated })
                : t('trustedProxies.cloudflareRanges', { count: presetRangeCount, date: cfUpdated })}
            </p>
          )}
          <p className="-mt-2 text-caption text-fg-muted">{t('trustedProxies.tunnelNote')}</p>

          <Field label={t('trustedProxies.header')} hint={t('trustedProxies.headerHelp')}>
            {(control) => (
              <div className="sm:w-80">
                <Select {...control} value={header} onChange={(e) => setHeader(e.target.value)}>
                  {REAL_IP_HEADERS.map((h) => (
                    <option key={h} value={h}>
                      {h}
                      {h === 'X-Forwarded-For' ? ` — ${t('trustedProxies.headerDefaultSuffix')}` : ''}
                    </option>
                  ))}
                </Select>
              </div>
            )}
          </Field>
          {header !== 'X-Forwarded-For' && <Notice tone="danger">{t('trustedProxies.headerSwitchWarning')}</Notice>}

          <Field label={t('trustedProxies.custom')} hint={t('trustedProxies.customHelp')}>
            <Textarea
              value={cidrs}
              onChange={(e) => setCidrs(e.target.value)}
              rows={5}
              spellCheck={false}
              placeholder={t('trustedProxies.customPlaceholder')}
              className="font-mono"
            />
          </Field>
        </Section>

        <Section title={t('trustedProxies.builtins')} description={t('trustedProxies.builtinsHelp')}>
          <ul className="flex flex-wrap gap-1.5">
            {builtins.map((b) => (
              <li key={b} className="rounded-badge bg-chip px-2 py-0.5 font-mono text-caption text-fg-muted">
                {b}
              </li>
            ))}
          </ul>
        </Section>
      </fieldset>
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <UnsavedGuard when={dirty && canWrite} />
      <PageHeader
        title={t('navigation:subTabs.settings.trustedProxies')}
        description={t('trustedProxies.summary')}
        actions={
          <Button
            variant="primary"
            onClick={save}
            disabled={!dirty || !canWrite}
            title={noPermission}
            loading={mutation.isPending}
          >
            {mutation.isPending ? t('common:status.saving') : t('common:buttons.save')}
          </Button>
        }
      />

      <ResultNotice result={result} onDismiss={clearResult} />

      <Notice tone="warning">
        <p>{t('trustedProxies.safetyWarning')}</p>
        {/* NPG has a second, unrelated setting with almost the same name — the
            TRUSTED_PROXY_CIDR env var, which governs the admin panel. Saying so
            here is cheaper than the support thread. */}
        <p className="mt-1.5 text-caption">{t('trustedProxies.envVarNote')}</p>
      </Notice>

      {body}
    </div>
  )
}
