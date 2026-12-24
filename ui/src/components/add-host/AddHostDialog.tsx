import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { ApiError, isNginxReloadRefusal } from '../../api/client'
import { listDNSProviders } from '../../api/dns-providers'
import { getGlobalWAF } from '../../api/global-waf'
import { cloneProxyHost, createProxyHost, fetchProxyHost, precheckProxyHost } from '../../api/proxy-hosts'
import { usePermissions } from '../../hooks/usePermissions'
import { useSettled } from '../../hooks/useSettled'
import type { CreateProxyHostRequest, ProxyHost } from '../../types/proxy-host'
import { backendOf, domainsOf, isDomain } from '../../utils/hostInput'
import { formatHostPort } from '../common/hostPort'
import { UnsavedGuard } from '../shell/UnsavedGuard'
import { Button, Checkbox, Field, Input, ModalBody, ModalFooter, ModalHeader, ModalShell, Notice, SegmentedControl, Switch, focusField } from '../ui'
import { BackendField } from './BackendField'
import { HostReady } from './HostReady'
import { backendCheckQuery, backendToTry, findContainer, looksLikeContainer, type ContainerTarget } from './backendTarget'
import { planText } from './planText'

// The providers whose records NPG can keep up to date.
const DDNS_TYPES = ['cloudflare', 'duckdns', 'dynu', 'infomaniak']

type FieldName = 'domains' | 'backend' | 'name' | 'port'
type Errors = Partial<Record<FieldName, ReactNode>>

interface AddHostDialogProps {
  /** Copies the settings of this host. */
  source?: ProxyHost
  onClose: () => void
  onOpenSettings: (host: ProxyHost) => void
}

/**
 * Adds a site: a domain and an address are enough. What else a host can do is
 * set afterwards, on its settings. The dialog then turns into the answer: what
 * works, and what is still on its way.
 */
export function AddHostDialog({ source, onClose, onOpenSettings }: AddHostDialogProps) {
  const { t, i18n } = useTranslation(['proxyHost', 'common'])
  const queryClient = useQueryClient()
  const { can } = usePermissions()
  const titleId = useId()
  const fid = useId()

  const sourceBackend = source ? `${source.proxy_type !== 'stream' && source.forward_scheme === 'https' ? 'https://' : ''}${formatHostPort(source.forward_container_name || source.forward_host, source.forward_port)}` : ''
  const [kind, setKind] = useState<'web' | 'port'>(source?.proxy_type === 'stream' ? 'port' : 'web')
  const [domains, setDomains] = useState('')
  const [backend, setBackend] = useState(sourceBackend)
  const [container, setContainer] = useState<ContainerTarget | null>(
    source?.forward_container_name ? { name: source.forward_container_name, network: source.forward_container_network ?? '', ip: source.forward_host } : null,
  )
  const [https, setHttps] = useState(true)
  const [ddns, setDdns] = useState(false)
  const [name, setName] = useState('')
  const [protocol, setProtocol] = useState<'tcp' | 'udp'>(source?.stream_protocol ?? 'tcp')
  const [listenPort, setListenPort] = useState('')
  const [errors, setErrors] = useState<Errors>({})
  const [created, setCreated] = useState<{ host: ProxyHost; refusal?: string; start: boolean } | null>(null)
  const submitting = useRef(false)
  const [busy, setBusy] = useState(false)
  const release = () => {
    submitting.current = false
    setBusy(false)
  }

  const names = domainsOf(domains)
  const [settledNames, settleNames] = useSettled(names.join(' '))
  const [settledBackend, settleBackend] = useSettled(backend)
  const checkedNames = settledNames ? settledNames.split(' ') : []

  const { data: check } = useQuery({
    queryKey: ['host-precheck', settledNames],
    queryFn: () => precheckProxyHost({ domain_names: checkedNames }),
    enabled: kind === 'web' && checkedNames.length > 0 && checkedNames.every(isDomain),
    staleTime: 20_000,
    retry: false,
  })
  const { data: dnsProviders } = useQuery({ queryKey: ['dnsProviders'], queryFn: () => listDNSProviders(1, 100), enabled: can('dnsprovider:read') })
  const ddnsProviders = (dnsProviders?.data ?? []).filter((p) => DDNS_TYPES.includes(p.provider_type))
  const ddnsProvider = ddnsProviders.find((p) => p.is_default) ?? ddnsProviders[0]
  const { data: globalWAF } = useQuery({ queryKey: ['globalWAF'], queryFn: getGlobalWAF, enabled: !source && can('waf:read') })

  const target = backendOf(settledBackend)
  const tryAddress = kind === 'web' && typeof target === 'object' && (!target.containerOnly || container) ? backendToTry(target, container) : ''

  // A container typed by its name is followed like one picked from the list. A
  // change of the text drops an answer that is still on its way.
  useEffect(() => {
    if (backend !== settledBackend) return
    const typed = backendOf(settledBackend)
    if (typeof typed !== 'object' || container?.name === typed.host || !looksLikeContainer(typed)) return
    let current = true
    void findContainer(queryClient, typed.host).then((found) => {
      if (current && found) setContainer(found)
    })
    return () => {
      current = false
    }
  }, [backend, settledBackend, container?.name, queryClient])

  const clear = (field: FieldName) => setErrors((prev) => (prev[field] ? { ...prev, [field]: undefined } : prev))
  const takenText = (list: typeof check): ReactNode => {
    const taken = list?.names.find((n) => n.taken_by)
    if (!taken?.taken_by) return undefined
    const { kind: owner, id } = taken.taken_by
    return (
      <>
        {t(owner === 'redirect' ? 'add.error.redirect' : 'add.error.taken', { name: taken.name })}{' '}
        <Link to={owner === 'redirect' ? '/redirects' : `/proxy-hosts/${id}`} className="font-semibold underline underline-offset-2">
          {t('add.openOwner')}
        </Link>
      </>
    )
  }

  const changeBackend = (value: string) => {
    setBackend(value)
    clear('backend')
    const typed = backendOf(value)
    if (container && (typeof typed !== 'object' || (typed.host !== container.name && typed.host !== container.ip))) setContainer(null)
  }
  const leaveNames = () => {
    settleNames()
    if (names.length > 0) setDomains(names.join(', '))
    const bad = names.find((n) => !isDomain(n))
    if (bad) setErrors((prev) => ({ ...prev, domains: t('add.error.domain', { name: bad }) }))
  }

  const create = useMutation({
    mutationFn: async (start: boolean) => {
      const b = backendOf(backend)
      if (typeof b !== 'object') throw new Error(t(`add.error.${b}`))
      const own = container && (container.name === b.host || container.ip === b.host) ? container : null
      const bound = own ?? (looksLikeContainer(b) ? await findContainer(queryClient, b.host) : null)
      const forward = {
        forward_host: bound ? bound.ip : b.host,
        ...(bound && { forward_container_name: bound.name, forward_container_network: bound.network || undefined }),
      }
      if (kind === 'port') {
        const stream = { stream_protocol: protocol, stream_listen_port: Number(listenPort), forward_port: b.port ?? 0, ...forward }
        if (source) return cloneProxyHost(source.id, { domain_names: [name.trim()], forward_scheme: protocol, ...stream })
        return createProxyHost({ proxy_type: 'stream', domain_names: [name.trim()], forward_scheme: protocol, enabled: start, ...stream })
      }
      // An address without a scheme: what answered the check decides. It gets a
      // moment to finish when somebody is quicker than the backend.
      let scheme = b.scheme
      if (!scheme) {
        const answer = await Promise.race([
          queryClient.fetchQuery(backendCheckQuery(backendToTry(b, bound))).catch(() => null),
          new Promise<null>((resolve) => setTimeout(() => resolve(null), 5000)),
        ])
        scheme = answer?.answers ? answer.scheme : 'http'
      }
      const site = { domain_names: names, forward_scheme: scheme, forward_port: b.port ?? (scheme === 'https' ? 443 : 80), auto_https: https, ...forward }
      if (source) return cloneProxyHost(source.id, site)
      const data: CreateProxyHostRequest = {
        proxy_type: 'http',
        ssl_http2: true,
        allow_websocket_upgrade: true,
        cache_static_only: true,
        cache_ttl: '7d',
        block_exploits: true,
        waf_use_global: true,
        ...(ddns && ddnsProvider && { ddns_enabled: true, ddns_provider_id: ddnsProvider.id }),
        ...site,
        enabled: start,
      }
      return createProxyHost(data)
    },
    onSuccess: (host, start) => finish(host, start),
    onError: async (error, start) => {
      // Saved, but the running nginx did not take it: the host is there.
      if (isNginxReloadRefusal(error) && error.id) {
        finish(await fetchProxyHost(error.id), start, [error.message, error.details].filter(Boolean).join('\n\n'))
      } else if (error instanceof ApiError && error.status === 409 && kind === 'web') {
        const again = await queryClient.fetchQuery({ queryKey: ['host-precheck', names.join(' ')], queryFn: () => precheckProxyHost({ domain_names: names }), staleTime: 0 }).catch(() => undefined)
        const text = takenText(again)
        if (text) fail({ domains: text })
      }
    },
    onSettled: () => release(),
  })

  const finish = (host: ProxyHost, start: boolean, refusal?: string) => {
    for (const key of ['proxy-hosts', 'proxy-host-groups', 'certificates', 'host-precheck', 'dashboard']) void queryClient.invalidateQueries({ queryKey: [key] })
    setCreated({ host, refusal, start })
  }
  // "Set up first" goes on to the settings, once UnsavedGuard below has let go.
  const goOn = useRef(() => {})
  useEffect(() => {
    goOn.current = () => {
      if (created && !created.start) onOpenSettings(created.host)
    }
  })
  useEffect(() => goOn.current(), [created])

  const fail = (found: Errors) => {
    setErrors(found)
    const first = (['domains', 'name', 'port', 'backend'] as const).find((f) => found[f])
    if (first) setTimeout(() => {
      const field = document.getElementById(`${fid}-${first}`)
      if (field) focusField(field)
    })
  }

  const submit = async (start: boolean) => {
    // Looking up a container takes a moment: a second click must not add the
    // site twice.
    if (submitting.current) return
    submitting.current = true
    setBusy(true)
    const found: Errors = {}
    if (kind === 'web') {
      const bad = names.find((n) => !isDomain(n))
      if (names.length === 0) found.domains = t('add.error.domainRequired')
      else if (bad) found.domains = t('add.error.domain', { name: bad })
      else found.domains = settledNames === names.join(' ') ? takenText(check) : undefined
    } else {
      if (!name.trim()) found.name = t('add.error.name')
      const port = Number(listenPort)
      if (!Number.isInteger(port) || port < 1 || port > 65535) found.port = t('add.error.port')
    }
    const b = backendOf(backend)
    if (typeof b === 'string') found.backend = t(`add.error.${b}`)
    else if (kind === 'port' && !b.port) found.backend = t('add.error.backendPort')
    else if (b.containerOnly && container?.name !== b.host && !(await findContainer(queryClient, b.host))) found.backend = t('add.error.container', { name: b.host })
    if (Object.values(found).some(Boolean)) {
      release()
      fail(found)
    } else create.mutate(start)
  }
  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    void submit(true)
  }

  const ready = created?.start ? created : null
  const plan = names.join(' ') === settledNames ? check?.https : undefined
  const missing = check?.names.find((n) => n.resolves === false)
  const blocking = !source && globalWAF?.enabled && globalWAF.mode !== 'detection'
  const dirty = !created && (!!domains || !!name || !!listenPort || backend !== sourceBackend)
  const plain = { autoCapitalize: 'none', autoCorrect: 'off', autoComplete: 'off', spellCheck: false } as const

  return (
    <ModalShell isOpen onClose={onClose} closeOnBackdrop={false} labelledById={titleId} bodyScroll panelClassName="max-w-lg">
      <UnsavedGuard when={dirty} />
      <ModalHeader
        titleId={titleId}
        title={ready ? t('add.done', { name: ready.host.domain_names[0] }) : source ? t('add.cloneTitle') : t('add.title')}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      />
      {ready ? (
        <HostReady
          host={ready.host}
          refusal={ready.refusal}
          onClose={onClose}
          onOpenSettings={() => onOpenSettings(ready.host)}
          onAnother={source ? undefined : () => {
            create.reset()
            setCreated(null)
            setDomains('')
            setBackend('')
            setContainer(null)
            setName('')
            setListenPort('')
            setTimeout(() => {
              const first = document.getElementById(`${fid}-${kind === 'web' ? 'domains' : 'name'}`)
              if (first) focusField(first)
            })
          }}
        />
      ) : (
        <form onSubmit={onSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
          <ModalBody>
            {source ? (
              <p className="px-1 text-sm text-fg-muted">{t('add.cloneFrom', { name: source.domain_names[0] })}</p>
            ) : (
              <SegmentedControl
                block
                aria-label={t('add.kind')}
                value={kind}
                onChange={(next) => {
                  setKind(next)
                  setErrors({})
                }}
                options={[
                  { value: 'web', label: t('add.web') },
                  { value: 'port', label: t('add.port') },
                ]}
              />
            )}
            <div className="surface flex flex-col gap-5 rounded-section bg-surface p-5">
              {kind === 'web' ? (
                <Field label={t('add.domain.label')} hint={t('add.domain.hint')} error={errors.domains}>
                  <Input
                    {...plain}
                    id={`${fid}-domains`}
                    data-autofocus
                    autoFocus
                    inputMode="url"
                    value={domains}
                    onChange={(e) => {
                      setDomains(e.target.value)
                      clear('domains')
                    }}
                    onBlur={leaveNames}
                    placeholder="photos.example.com"
                  />
                </Field>
              ) : (
                <>
                  <Field label={t('add.stream.name')} error={errors.name}>
                    <Input
                      {...plain}
                      id={`${fid}-name`}
                      value={name}
                      onChange={(e) => {
                        setName(e.target.value)
                        clear('name')
                      }}
                      placeholder="game-server"
                    />
                  </Field>
                  <div className="grid grid-cols-2 gap-3">
                    <Field label={t('add.stream.protocol')} group>
                      <SegmentedControl block value={protocol} onChange={setProtocol} options={[{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }]} />
                    </Field>
                    <Field label={t('add.stream.port')} error={errors.port}>
                      <Input
                        id={`${fid}-port`}
                        inputMode="numeric"
                        value={listenPort}
                        onChange={(e) => {
                          setListenPort(e.target.value)
                          clear('port')
                        }}
                        placeholder="25565"
                      />
                    </Field>
                  </div>
                </>
              )}

              <BackendField
                id={`${fid}-backend`}
                value={backend}
                onChange={changeBackend}
                onBlur={settleBackend}
                container={container}
                onContainer={(picked, port) => {
                  setContainer(picked)
                  setBackend(`${picked.name}:${port}`)
                  clear('backend')
                }}
                tryAddress={tryAddress}
                error={errors.backend}
              />

              {kind === 'web' ? (
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center justify-between gap-3">
                    <span id={`${fid}-https`} className="text-label text-fg-muted">HTTPS</span>
                    <Switch checked={https} onChange={setHttps} aria-labelledby={`${fid}-https`} aria-describedby={`${fid}-plan`} />
                  </div>
                  <div id={`${fid}-plan`} aria-live="polite" className="flex flex-col gap-1 text-caption text-fg-subtle">
                    <p>{!https ? t('add.httpsOff') : plan ? [planText(t, plan, i18n.language), plan.method === 'none' && t('add.overHttp')].filter(Boolean).join(' ') : t('add.httpsIdle')}</p>
                    {missing && !ddns && (!https || plan?.method === 'web') && <p className="text-warning">{t('add.notResolving', { name: missing.name })}</p>}
                  </div>
                </div>
              ) : (
                <p className="text-caption text-fg-subtle">{t('add.stream.note')}</p>
              )}

              {kind === 'web' && !source && ddnsProvider && (
                <Checkbox
                  checked={ddns}
                  onChange={(e) => setDdns(e.target.checked)}
                  label={
                    <span className="flex flex-col gap-0.5">
                      <span className="text-sm">{t('add.ddns', { provider: ddnsProvider.name })}</span>
                      <span className="text-caption text-fg-subtle">{t('add.ddnsHint')}</span>
                    </span>
                  }
                />
              )}
            </div>
            {blocking && kind === 'web' && <p className="px-1 text-caption text-fg-subtle">{t('add.blocking')}</p>}
            {create.isError && !(isNginxReloadRefusal(create.error) && create.error.id) && !errors.domains && (
              <Notice tone="danger" role="alert">
                {create.error.message}
                {create.error instanceof ApiError && create.error.details && (
                  <span className="mt-1 block font-mono text-caption break-words">{create.error.details}</span>
                )}
              </Notice>
            )}
          </ModalBody>
          <ModalFooter>
            {!source && (
              <Button variant="ghost" className="me-auto" title={t('add.setUpFirstHint')} disabled={busy} onClick={() => void submit(false)}>
                {t('add.setUpFirst')}
              </Button>
            )}
            <Button onClick={onClose}>{t('common:buttons.cancel')}</Button>
            <Button type="submit" variant="primary" loading={busy}>{source ? t('actions.clone') : t('add.submit')}</Button>
          </ModalFooter>
        </form>
      )}
    </ModalShell>
  )
}
