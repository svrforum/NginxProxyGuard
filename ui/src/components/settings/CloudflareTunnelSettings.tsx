import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { HelpTip } from '../common/HelpTip'
import { fetchCloudflareTunnel, updateCloudflareTunnel, fetchTunnelStatus } from '../../api/cloudflare-tunnel'
import type { CatchallState, TunnelStatus, UpdateCloudflareTunnelRequest } from '../../types/cloudflare-tunnel'
import { usePermissions } from '../../hooks/usePermissions'
import { CheckRow } from './CheckRow'
import { ResultNotice } from './ResultNotice'
import { TunnelGuide } from './TunnelGuide'
import { extractTunnelToken } from './tunnelToken'
import { useActionResult } from './useActionResult'
import {
  Badge,
  Button,
  Card,
  ErrorBanner,
  Field,
  Input,
  Notice,
  PageHeader,
  RadioCard,
  Section,
  Skeleton,
  Switch,
  useConfirm,
  type BadgeTone,
} from '../ui'
import { UnsavedGuard } from '../shell/UnsavedGuard'
import { errorWords } from '../../utils/errorWords'

const stateTone: Record<TunnelStatus['state'], BadgeTone> = {
  disabled: 'neutral',
  starting: 'warning',
  connected: 'success',
  error: 'danger',
}

const catchallTone: Record<CatchallState, BadgeTone> = {
  applied: 'success',
  not_applied: 'neutral',
  conflict: 'warning',
  invalid_remote: 'danger',
  unreachable: 'danger',
}

/** A stored secret shown masked, with a button to type a new one. */
function MaskedSecret({ value, onReplace, label }: { value?: string; onReplace: () => void; label: string }) {
  return (
    <div className="flex items-center gap-2">
      <div className="min-w-0 flex-1 truncate rounded-control bg-well px-3.5 py-2.5 font-mono text-sm text-fg-muted">{value}</div>
      <Button onClick={onReplace}>{label}</Button>
    </div>
  )
}

export default function CloudflareTunnelSettings() {
  const { t } = useTranslation(['settings', 'common', 'navigation'])
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const { can } = usePermissions()
  const canWrite = can('settings:write')
  const noPermission = canWrite ? undefined : t('common:noPermission')
  const [result, setResult, clearResult] = useActionResult()

  // Local edits: null/'' = untouched, fall back to server state.
  const [enabledEdit, setEnabledEdit] = useState<boolean | null>(null)
  const [tokenInput, setTokenInput] = useState('')
  const [replacingToken, setReplacingToken] = useState(false)
  const [modeEdit, setModeEdit] = useState<'token' | 'managed' | null>(null)
  const [apiTokenInput, setApiTokenInput] = useState('')
  const [replacingApiToken, setReplacingApiToken] = useState(false)
  const [catchallEdit, setCatchallEdit] = useState<boolean | null>(null)

  const { data: settings, isLoading, error: loadError, refetch } = useQuery({
    queryKey: ['cloudflare-tunnel'],
    queryFn: fetchCloudflareTunnel,
  })

  // Poll the connector status only while the tunnel is enabled server-side.
  const { data: status } = useQuery({
    queryKey: ['cloudflare-tunnel-status'],
    queryFn: fetchTunnelStatus,
    refetchInterval: 15000,
    enabled: settings?.enabled === true,
  })

  const updateMutation = useMutation({
    mutationFn: updateCloudflareTunnel,
    onMutate: clearResult,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['cloudflare-tunnel'] })
      queryClient.invalidateQueries({ queryKey: ['cloudflare-tunnel-status'] })
      setEnabledEdit(null)
      setTokenInput('')
      setReplacingToken(false)
      setModeEdit(null)
      setApiTokenInput('')
      setReplacingApiToken(false)
      setCatchallEdit(null)
      setResult({ type: 'success', text: t('messages.saveSuccess') })
    },
    onError: (error: Error) => {
      const words = errorWords(error)
      setResult({ type: 'error', text: `${t('messages.saveFailed')}: ${t(`cloudflareTunnel.mode.reasons.${words.code}`, words)}` })
    },
  })

  const effEnabled = enabledEdit ?? settings?.enabled ?? false
  const typedToken = tokenInput.trim()
  const effMode = modeEdit ?? settings?.mode ?? 'token'
  const typedApiToken = apiTokenInput.trim()
  const effCatchall = catchallEdit ?? settings?.catchall_enabled ?? false
  const turningOff = enabledEdit === false && settings?.enabled === true
  const hasChanges =
    (enabledEdit !== null && enabledEdit !== settings?.enabled) ||
    typedToken !== '' ||
    (modeEdit !== null && modeEdit !== settings?.mode) ||
    typedApiToken !== '' ||
    (catchallEdit !== null && catchallEdit !== settings?.catchall_enabled)

  const handleSave = async () => {
    if (!hasChanges || updateMutation.isPending) return
    // Turning the tunnel off drops everyone who comes in through it, possibly
    // the operator looking at this page, so that save asks first.
    if (turningOff) {
      const ok = await confirm({
        title: t('cloudflareTunnel.disableConfirmTitle'),
        description: t('cloudflareTunnel.disableConfirmBody'),
        confirmLabel: t('cloudflareTunnel.disableConfirm'),
        tone: 'danger',
      })
      if (!ok) return
    }
    const payload: UpdateCloudflareTunnelRequest = {}
    if (enabledEdit !== null && enabledEdit !== settings?.enabled) {
      payload.enabled = enabledEdit
    }
    // The masked value must never round-trip — only send a token the user
    // actually typed; omitting it keeps the stored one. Extract defensively
    // here too, even though the input is already normalized on change.
    if (typedToken !== '') {
      payload.token = extractTunnelToken(typedToken)
    }
    if (modeEdit !== null && modeEdit !== settings?.mode) {
      payload.mode = modeEdit
    }
    // Same rule as the connector token: the masked value never round-trips.
    if (typedApiToken !== '') {
      payload.api_token = typedApiToken
    }
    if (catchallEdit !== null && catchallEdit !== settings?.catchall_enabled) {
      payload.catchall_enabled = catchallEdit
    }
    updateMutation.mutate(payload)
  }

  // Badge state: server-side disabled needs no probe; while enabled, trust the
  // status endpoint (right after enabling, it reports "starting" anyway).
  const badgeState: TunnelStatus['state'] = !settings?.enabled ? 'disabled' : (status?.state ?? 'starting')
  const badgeLabel =
    badgeState === 'connected'
      ? `${t('cloudflareTunnel.status.connected')} (${status?.connections ?? 0})`
      : t(`cloudflareTunnel.status.${badgeState}`)

  const showTokenInput = !settings?.has_token || replacingToken
  const showApiTokenInput = !settings?.has_api_token || replacingApiToken
  const catchallState = status?.catchall_state

  // Origin service URL for the CF dashboard's Public Hostname — reflects the
  // actual NGINX_HTTPS_PORT (e.g. https://localhost:8443), not a hardcoded 443.
  const originUrl = settings?.origin_service_url || 'https://localhost:443'
  // http:// variant (NGINX_HTTP_PORT) for hosts served over plain HTTP.
  const originUrlHttp = settings?.origin_service_url_http || 'http://localhost:80'

  let body: React.ReactNode
  if (isLoading) {
    body = (
      <Card className="flex flex-col gap-3">
        <Skeleton className="h-10" />
        <Skeleton className="h-24" />
      </Card>
    )
  } else if (loadError || !settings) {
    body = (
      <ErrorBanner
        title={t('cloudflareTunnel.loadFailed')}
        detail={loadError instanceof Error ? loadError.message : undefined}
        onRetry={() => refetch()}
      />
    )
  } else {
    body = (
      <>
        <fieldset disabled={!canWrite} className="m-0 flex min-w-0 flex-col gap-4 border-0 p-0">
          <Section
            title={
              <span className="inline-flex items-center">
                {t('cloudflareTunnel.enable')}
                <HelpTip contentKey="help.cloudflareTunnel.enable" ns="settings" />
              </span>
            }
            description={t('cloudflareTunnel.enableDescription')}
            action={
              <Switch
                checked={effEnabled}
                onChange={(v) => setEnabledEdit(v)}
                disabled={!canWrite}
                aria-label={t('cloudflareTunnel.enable')}
              />
            }
          >
            <Field
              label={
                <span className="inline-flex items-center">
                  {t('cloudflareTunnel.token')}
                  <HelpTip contentKey="help.cloudflareTunnel.token" ns="settings" />
                </span>
              }
              hint={showTokenInput ? t('cloudflareTunnel.tokenPasteHint') : t('cloudflareTunnel.tokenDescription')}
            >
              {(control) =>
                showTokenInput ? (
                  <div className="flex items-center gap-2">
                    <div className="min-w-0 flex-1">
                      <Input
                        {...control}
                        type="password"
                        value={tokenInput}
                        onChange={(e) => setTokenInput(extractTunnelToken(e.target.value))}
                        autoComplete="off"
                        placeholder={t('cloudflareTunnel.tokenPlaceholder')}
                        className={tokenInput ? 'font-mono' : undefined}
                      />
                    </div>
                    {settings.has_token && (
                      <Button
                        variant="ghost"
                        onClick={() => {
                          setReplacingToken(false)
                          setTokenInput('')
                        }}
                      >
                        {t('cloudflareTunnel.cancelReplace')}
                      </Button>
                    )}
                  </div>
                ) : (
                  <MaskedSecret
                    value={settings.token_masked}
                    onReplace={() => setReplacingToken(true)}
                    label={t('cloudflareTunnel.replaceToken')}
                  />
                )
              }
            </Field>
            {settings.enabled && typedToken !== '' && <Notice tone="warning">{t('cloudflareTunnel.tokenRestartNote')}</Notice>}
          </Section>

          {/* Operating mode (managed / catch-all, #267) */}
          <Section
            title={t('cloudflareTunnel.mode.title')}
            action={
              effMode === 'managed' &&
              catchallState && <Badge tone={catchallTone[catchallState]}>{t(`cloudflareTunnel.mode.catchallState.${catchallState}`)}</Badge>
            }
          >
            <div role="radiogroup" aria-label={t('cloudflareTunnel.mode.title')} className="grid gap-2 sm:grid-cols-2">
              {(['token', 'managed'] as const).map((m) => (
                <RadioCard
                  key={m}
                  name="tunnel-mode"
                  checked={effMode === m}
                  onChange={() => setModeEdit(m)}
                  title={t(m === 'token' ? 'cloudflareTunnel.mode.tokenOnly' : 'cloudflareTunnel.mode.managed')}
                  description={t(m === 'token' ? 'cloudflareTunnel.mode.tokenOnlyDesc' : 'cloudflareTunnel.mode.managedDesc')}
                />
              ))}
            </div>

            {effMode === 'managed' && (
              <div className="flex flex-col gap-4 border-t border-subtle pt-4">
                <Field label={t('cloudflareTunnel.mode.apiToken')} hint={t('cloudflareTunnel.mode.apiTokenDesc')}>
                  {(control) =>
                    showApiTokenInput ? (
                      <Input
                        {...control}
                        type="password"
                        value={apiTokenInput}
                        onChange={(e) => setApiTokenInput(e.target.value)}
                        autoComplete="off"
                        placeholder={t('cloudflareTunnel.mode.apiTokenPlaceholder')}
                        className={apiTokenInput ? 'font-mono' : undefined}
                      />
                    ) : (
                      <MaskedSecret
                        value={settings.api_token_masked}
                        onReplace={() => setReplacingApiToken(true)}
                        label={t('cloudflareTunnel.mode.replaceApiToken')}
                      />
                    )
                  }
                </Field>
                <CheckRow
                  testId="tunnel-catchall"
                  checked={effCatchall}
                  onChange={(v) => setCatchallEdit(v)}
                  label={t('cloudflareTunnel.mode.catchall')}
                  note={t('cloudflareTunnel.mode.catchallDesc')}
                />
              </div>
            )}

            {/* Warning lives OUTSIDE the managed-only block: after switching back
                to token mode a leftover rule's cleanup status must stay visible. */}
            {(catchallState === 'conflict' || catchallState === 'invalid_remote' || catchallState === 'unreachable') &&
              status?.catchall_detail && (
                <Notice tone="warning">
                  {t(`cloudflareTunnel.mode.reasons.${status.catchall_code || 'unknown'}`, {
                    value: status.catchall_value,
                    defaultValue: status.catchall_detail,
                  })}
                </Notice>
              )}
          </Section>
        </fieldset>

        <TunnelGuide originUrl={originUrl} originUrlHttp={originUrlHttp} />
      </>
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <UnsavedGuard when={hasChanges && canWrite} />
      <PageHeader
        title={
          <>
            {t('navigation:subTabs.settings.cloudflareTunnel')}
            {settings && (
              <Badge tone={stateTone[badgeState]} dot>
                {badgeLabel}
              </Badge>
            )}
          </>
        }
        description={t('cloudflareTunnel.description')}
        actions={
          <Button
            variant="primary"
            onClick={handleSave}
            disabled={!hasChanges || !canWrite}
            title={noPermission}
            loading={updateMutation.isPending}
          >
            {updateMutation.isPending ? t('cloudflareTunnel.saving') : t('cloudflareTunnel.save')}
          </Button>
        }
      />

      <ResultNotice result={result} onDismiss={clearResult} />

      {body}
    </div>
  )
}
