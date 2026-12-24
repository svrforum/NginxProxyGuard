import { useEffect, useRef } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { testProxyHost } from '../../api/proxy-hosts'
import { useHostHttps } from '../../hooks/useHostHttps'
import type { ProxyHost } from '../../types/proxy-host'
import { Button, ModalBody, ModalFooter, buttonClasses } from '../ui'
import { HttpsStatus } from '../proxy-host/HttpsStatus'
import { StatusLine } from '../proxy-host/StatusLine'

interface HostReadyProps {
  host: ProxyHost
  /** What nginx said when it refused to load the saved host. */
  refusal?: string
  onClose: () => void
  onOpenSettings: () => void
  onAnother?: () => void
}

/** What a new host can do already, and what is still on its way. */
export function HostReady({ host: created, refusal, onClose, onOpenSettings, onAnother }: HostReadyProps) {
  const { t } = useTranslation(['proxyHost', 'common'])
  const host = useHostHttps(created)
  const stream = host.proxy_type === 'stream'
  const secure = host.https?.state === 'active'
  const udp = stream && host.stream_protocol === 'udp'
  const card = useRef<HTMLDivElement>(null)
  // The form that had the focus is gone.
  useEffect(() => card.current?.focus({ preventScroll: true }), [])
  const { data: test } = useQuery({
    queryKey: ['new-host-backend', host.id],
    queryFn: () => testProxyHost(host.id),
    enabled: !udp,
    retry: false,
    refetchInterval: (query) => (query.state.data?.status === 'ok' ? false : 10_000),
  })
  const name = host.domain_names.find((d) => !d.startsWith('*'))

  return (
    <>
      <ModalBody>
        <div ref={card} tabIndex={-1} className="surface flex flex-col gap-5 rounded-section bg-surface p-5 outline-none" data-testid="host-ready">
          {refusal && <StatusLine tone="warning" title={t('add.ready.refused')} raw={refusal} />}
          {udp && <StatusLine tone="info" title={t('add.ready.udp', { port: host.stream_listen_port })} detail={t('add.ready.udpDetail')} />}
          {test && (
            test.status === 'ok'
              ? <StatusLine tone="success" title={t('add.ready.backend')} />
              : <StatusLine tone="warning" title={t('add.ready.backendSilent')} detail={t('add.ready.backendSilentDetail')} />
          )}
          {!stream && (host.https ? <HttpsStatus host={host} /> : <StatusLine tone="info" title={t('add.ready.http')} detail={t('add.ready.httpDetail')} />)}
        </div>
        {!stream && (
          <div className="flex flex-col gap-1.5 px-1 text-caption text-fg-subtle">
            {host.https && !secure && <p>{t('add.ready.noPassword')}</p>}
            <p>{t('add.ready.atHome')}</p>
          </div>
        )}
      </ModalBody>
      <ModalFooter>
        {onAnother && <Button variant="ghost" className="me-auto" onClick={onAnother}>{t('add.another')}</Button>}
        <Button onClick={onOpenSettings}>{t('add.settings')}</Button>
        {!stream && name ? (
          <a href={`${secure ? 'https' : 'http'}://${name}`} target="_blank" rel="noopener noreferrer" className={buttonClasses({ variant: 'primary' })}>
            {t('add.open')}
          </a>
        ) : (
          <Button variant="primary" onClick={onClose}>{t('common:buttons.close')}</Button>
        )}
      </ModalFooter>
    </>
  )
}
