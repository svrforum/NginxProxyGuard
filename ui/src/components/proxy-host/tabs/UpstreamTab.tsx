import { useState, useEffect, useCallback, useId } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { getUpstream, updateUpstream, deleteUpstream, getUpstreamHealth } from '../../../api/security'
import type { CreateUpstreamRequest } from '../../../types/security'
import { createPortal } from 'react-dom'
import {
  Button,
  Checkbox,
  Field,
  IconButton,
  IconPlus,
  IconTrash,
  Input,
  ModalBody,
  ModalFooter,
  ModalShell,
  Notice,
  Section,
  Select,
  Spinner,
} from '../../ui'
import { OptionCheckbox } from '../OptionCheckbox'

interface ServerEntry {
  address: string
  port: number
  weight: number
  is_backup: boolean
}

interface UpstreamTabProps {
  hostId: string
}

export function UpstreamTabContent({ hostId }: UpstreamTabProps) {
  const { t } = useTranslation('proxyHost')
  const queryClient = useQueryClient()

  // Form state
  const [scheme, setScheme] = useState<'http' | 'https'>('http')
  const [loadBalance, setLoadBalance] = useState<string>('round_robin')
  const [keepalive, setKeepalive] = useState<number>(32)
  const [servers, setServers] = useState<ServerEntry[]>([])
  const [healthCheckEnabled, setHealthCheckEnabled] = useState(false)
  const [healthCheckInterval, setHealthCheckInterval] = useState(30)
  const [healthCheckTimeout, setHealthCheckTimeout] = useState(5)
  const [healthCheckPath, setHealthCheckPath] = useState('/')
  const [healthCheckExpectedStatus, setHealthCheckExpectedStatus] = useState(200)

  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null)
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false)
  const fid = useId()

  // Fetch upstream config
  const { data: upstream, isLoading } = useQuery({
    queryKey: ['upstream', hostId],
    queryFn: () => getUpstream(hostId),
    retry: false,
  })

  // Fetch health status if upstream exists
  const { data: healthStatus } = useQuery({
    queryKey: ['upstream-health', upstream?.id],
    queryFn: () => getUpstreamHealth(upstream!.id),
    enabled: !!upstream?.id && upstream.health_check_enabled,
    retry: false,
  })

  // Sync form state from upstream data
  useEffect(() => {
    if (upstream) {
      setScheme(upstream.scheme === 'https' ? 'https' : 'http')
      setLoadBalance(upstream.load_balance || 'round_robin')
      setKeepalive(upstream.keepalive ?? 32)
      setServers(
        upstream.servers?.map((s) => ({
          address: s.address,
          port: s.port,
          weight: s.weight,
          is_backup: s.is_backup,
        })) || []
      )
      setHealthCheckEnabled(upstream.health_check_enabled)
      setHealthCheckInterval(upstream.health_check_interval || 30)
      setHealthCheckTimeout(upstream.health_check_timeout || 5)
      setHealthCheckPath(upstream.health_check_path || '/')
      setHealthCheckExpectedStatus(upstream.health_check_expected_status || 200)
    }
  }, [upstream])

  // Save mutation
  const saveMutation = useMutation({
    mutationFn: (data: CreateUpstreamRequest) => updateUpstream(hostId, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['upstream', hostId] })
      setFeedback({ type: 'success', message: t('upstream.saveSuccess') })
      setTimeout(() => setFeedback(null), 3000)
    },
    onError: (err: Error) => {
      setFeedback({ type: 'error', message: `${t('upstream.saveError')}: ${err.message}` })
    },
  })

  // Delete mutation
  const deleteMutation = useMutation({
    mutationFn: () => deleteUpstream(hostId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['upstream', hostId] })
      setShowDeleteConfirm(false)
      setServers([])
      setFeedback({ type: 'success', message: t('upstream.saveSuccess') })
      setTimeout(() => setFeedback(null), 3000)
    },
    onError: (err: Error) => {
      setFeedback({ type: 'error', message: err.message })
    },
  })

  const handleSave = useCallback(() => {
    const data: CreateUpstreamRequest = {
      scheme,
      servers: servers.map((s) => ({
        address: s.address,
        port: s.port,
        weight: s.weight,
        is_backup: s.is_backup,
      })),
      load_balance: loadBalance,
      keepalive,
      health_check_enabled: healthCheckEnabled,
      health_check_interval: healthCheckInterval,
      health_check_timeout: healthCheckTimeout,
      health_check_path: healthCheckPath,
      health_check_expected_status: healthCheckExpectedStatus,
    }
    saveMutation.mutate(data)
  }, [scheme, servers, loadBalance, keepalive, healthCheckEnabled, healthCheckInterval, healthCheckTimeout, healthCheckPath, healthCheckExpectedStatus, saveMutation])

  const addServer = useCallback(() => {
    setServers((prev) => [...prev, { address: '', port: 80, weight: 1, is_backup: false }])
  }, [])

  const removeServer = useCallback((index: number) => {
    setServers((prev) => prev.filter((_, i) => i !== index))
  }, [])

  const updateServer = useCallback((index: number, field: keyof ServerEntry, value: string | number | boolean) => {
    setServers((prev) => prev.map((s, i) => (i === index ? { ...s, [field]: value } : s)))
  }, [])

  if (isLoading) {
    return (
      <Section>
        <div className="flex items-center justify-center py-8 text-accent">
          <Spinner size={24} />
        </div>
      </Section>
    )
  }

  const smallNumber = 'w-20 text-center'

  return (
    <>
      {/* Feedback */}
      {feedback && (
        <Notice tone={feedback.type === 'success' ? 'success' : 'danger'} role={feedback.type === 'success' ? 'status' : 'alert'}>
          {feedback.message}
        </Notice>
      )}

      <Section>
        <p className="text-sm text-fg-muted">{t('upstream.description')}</p>
        {/* Upstream Scheme (http / https) */}
        <Field label={t('upstream.scheme')} hint={t('upstream.schemeHint')}>
          <Select value={scheme} onChange={(e) => setScheme(e.target.value === 'https' ? 'https' : 'http')}>
            <option value="http">HTTP</option>
            <option value="https">HTTPS</option>
          </Select>
        </Field>

        {/* Load Balance Method */}
        <Field label={t('upstream.loadBalance')}>
          <Select value={loadBalance} onChange={(e) => setLoadBalance(e.target.value)}>
            <option value="round_robin">{t('upstream.methods.roundRobin')}</option>
            <option value="least_conn">{t('upstream.methods.leastConn')}</option>
            <option value="ip_hash">{t('upstream.methods.ipHash')}</option>
            <option value="random">{t('upstream.methods.random')}</option>
          </Select>
        </Field>

        {/* Keepalive */}
        <Field label={t('upstream.keepalive')}>
          <Input
            type="number"
            min={0}
            value={keepalive}
            onChange={(e) => setKeepalive(parseInt(e.target.value) || 0)}
          />
        </Field>
      </Section>

      {/* Backend Servers */}
      <Section
        title={t('upstream.backendServers')}
        action={
          <Button size="sm" variant="ghost" leadingIcon={<IconPlus />} onClick={addServer}>
            {t('upstream.addServer')}
          </Button>
        }
      >
        {servers.length === 0 ? (
          <p className="rounded-control bg-well px-4 py-6 text-center text-sm text-fg-subtle">{t('upstream.noServers')}</p>
        ) : (
          <ul className="flex flex-col gap-2">
            {servers.map((server, index) => (
              <li key={index} className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-control bg-well p-3">
                {/* Address */}
                <Input
                  type="text"
                  value={server.address}
                  aria-label={t('upstream.backendServers')}
                  onChange={(e) => updateServer(index, 'address', e.target.value)}
                  placeholder={t('upstream.addressPlaceholder')}
                  className="basis-full sm:flex-1 sm:basis-40"
                />
                {/* Port */}
                <label className="inline-flex items-center gap-1.5 text-caption text-fg-muted">
                  {t('upstream.port')}
                  <Input
                    type="number"
                    min={1}
                    max={65535}
                    value={server.port}
                    onChange={(e) => updateServer(index, 'port', parseInt(e.target.value) || 80)}
                    className={smallNumber}
                  />
                </label>
                {/* Weight */}
                <label className="inline-flex items-center gap-1.5 text-caption text-fg-muted">
                  {t('upstream.weight')}
                  <Input
                    type="number"
                    min={1}
                    max={100}
                    value={server.weight}
                    onChange={(e) => updateServer(index, 'weight', parseInt(e.target.value) || 1)}
                    className="w-16 text-center"
                  />
                </label>
                {/* Backup toggle */}
                <Checkbox
                  label={<span className="text-caption text-fg-muted">{t('upstream.backup')}</span>}
                  checked={server.is_backup}
                  onChange={(e) => updateServer(index, 'is_backup', e.target.checked)}
                />
                {/* Remove */}
                <IconButton
                  variant="ghost"
                  size="sm"
                  icon={<IconTrash />}
                  onClick={() => removeServer(index)}
                  aria-label={t('common:buttons.remove')}
                  title={t('common:buttons.remove')}
                  className="ms-auto"
                />
              </li>
            ))}
          </ul>
        )}
      </Section>

      {/* Health Check */}
      <Section>
        <OptionCheckbox
          id={`${fid}-health`}
          checked={healthCheckEnabled}
          onChange={setHealthCheckEnabled}
          title={t('upstream.enableHealthCheck')}
          description={<span className="text-warning">({t('upstream.healthCheckNote')})</span>}
        />

        {healthCheckEnabled && (
          <div className="flex flex-col gap-4 border-t border-subtle pt-4 sm:ms-8">
            <div className="grid grid-cols-2 gap-4">
              <Field label={t('upstream.checkInterval')}>
                <Input
                  type="number"
                  min={5}
                  value={healthCheckInterval}
                  onChange={(e) => setHealthCheckInterval(parseInt(e.target.value) || 30)}
                />
              </Field>
              <Field label={t('upstream.checkTimeout')}>
                <Input
                  type="number"
                  min={1}
                  value={healthCheckTimeout}
                  onChange={(e) => setHealthCheckTimeout(parseInt(e.target.value) || 5)}
                />
              </Field>
            </div>
            <Field label={t('upstream.checkPath')}>
              <Input
                type="text"
                value={healthCheckPath}
                onChange={(e) => setHealthCheckPath(e.target.value)}
                placeholder="/"
              />
            </Field>
            <Field label={t('upstream.expectedStatus')}>
              <Input
                type="number"
                min={100}
                max={599}
                value={healthCheckExpectedStatus}
                onChange={(e) => setHealthCheckExpectedStatus(parseInt(e.target.value) || 200)}
              />
            </Field>
          </div>
        )}

        {/* Health Status Display */}
        {healthStatus && (
          <div className="rounded-control bg-well px-3.5 py-3">
            <p className={`flex items-center gap-2 text-sm font-semibold ${healthStatus.is_healthy ? 'text-success' : 'text-danger'}`}>
              <span aria-hidden="true" className="size-2 rounded-full bg-current" />
              {healthStatus.is_healthy ? t('upstream.healthy') : t('upstream.unhealthy')}
              <span className="font-normal text-fg-muted">
                {' - '}
                {healthStatus.healthy_count}/{healthStatus.servers?.length || 0} {t('upstream.serversUp')}
              </span>
            </p>
            {healthStatus.servers?.map((srv, i) => (
              <div key={i} className="mt-1.5 flex flex-wrap items-center gap-2 text-caption text-fg-muted">
                <span aria-hidden="true" className={`size-2 rounded-full ${srv.is_healthy ? 'bg-success' : 'bg-danger'}`} />
                <span className="font-mono">{srv.address}:{srv.port}</span>
                <span className="sr-only">{srv.is_healthy ? t('upstream.healthy') : t('upstream.unhealthy')}</span>
                {srv.is_backup && <span className="rounded-badge bg-chip px-1.5 text-micro text-fg-muted">{t('upstream.backup')}</span>}
                {srv.response_time_ms !== undefined && (
                  <span className="text-fg-subtle tabular-nums">{srv.response_time_ms}ms</span>
                )}
              </div>
            ))}
          </div>
        )}
      </Section>

      {/* Actions: the upstream saves on its own, not with the form's Save,
          so its button sits in its own card rather than beside the footer. */}
      <Section>
        <div className="flex flex-wrap items-center justify-between gap-2">
          {upstream?.id ? (
            <Button variant="danger" onClick={() => setShowDeleteConfirm(true)}>
              {t('upstream.deleteUpstream')}
            </Button>
          ) : (
            <span />
          )}
          <Button onClick={handleSave} loading={saveMutation.isPending}>
            {saveMutation.isPending ? t('upstream.saving') : t('upstream.saveUpstream')}
          </Button>
        </div>
      </Section>

      {/* Delete Confirm Dialog — portaled: the form's animated panel would clip it. */}
      {createPortal(
        <ModalShell
          isOpen={showDeleteConfirm}
          onClose={() => setShowDeleteConfirm(false)}
          labelledById={`${fid}-delete-msg`}
          panelClassName="max-w-sm"
        >
          <ModalBody variant="surface" className="pt-6">
            <p id={`${fid}-delete-msg`} className="text-[0.9375rem] text-fg">
              {t('upstream.deleteConfirm')}
            </p>
          </ModalBody>
          <ModalFooter className="border-t-0 pt-0 pb-5">
            <Button onClick={() => setShowDeleteConfirm(false)}>{t('common:buttons.cancel')}</Button>
            <Button variant="dangerSolid" onClick={() => deleteMutation.mutate()} loading={deleteMutation.isPending}>
              {t('upstream.deleteUpstream')}
            </Button>
          </ModalFooter>
        </ModalShell>,
        document.body,
      )}
    </>
  )
}
