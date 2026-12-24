import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { listDNSProviders } from '../../api/dns-providers'
import { enableHostHTTPS } from '../../api/proxy-hosts'
import { hostHttpsKey } from '../../hooks/useHostHttps'
import { usePermissions } from '../../hooks/usePermissions'
import type { ProxyHost } from '../../types/proxy-host'
import { DATE, HOUR_MINUTE, formatDateTime } from '../../utils/dateTime'
import { canIssueCertificate } from '../../utils/dnsProviders'
import { Button, Menu, MenuItem } from '../ui'
import { StatusLine } from './StatusLine'

const KNOWN = [
  'rate_limited', 'caa', 'dns_provider', 'dns_missing', 'private_address', 'front_https', 'unreachable', 'blocked',
  'wrong_server', 'not_allowed', 'authority_unreachable', 'no_certificate',
]

/**
 * How a host's HTTPS stands, in words, with the way on when it failed. The host
 * comes from useHostHttps, which keeps it up to date.
 */
export function HttpsStatus({ host }: { host: ProxyHost }) {
  const { t, i18n } = useTranslation(['proxyHost', 'common'])
  const queryClient = useQueryClient()
  const { can } = usePermissions()
  const mayOrder = can('proxy:write') && can('certificate:write')
  const failed = host.https?.state === 'failed'
  const { data: providers } = useQuery({
    queryKey: ['dnsProviders'],
    queryFn: () => listDNSProviders(1, 100),
    enabled: failed && mayOrder && can('dnsprovider:read'),
  })
  const usable = (providers?.data ?? []).filter(canIssueCertificate)

  const enable = useMutation({
    mutationFn: (dnsProviderId?: string) => enableHostHTTPS(host.id, dnsProviderId),
    onSuccess: (updated) => {
      queryClient.setQueryData(hostHttpsKey(host.id), updated)
      void queryClient.invalidateQueries({ queryKey: ['certificates'] })
    },
  })

  const https = host.https
  if (!https) return null
  if (https.state === 'active') {
    const until = https.expires_at && !https.self_signed ? formatDateTime(https.expires_at, DATE, i18n.language) : undefined
    return (
      <StatusLine tone={https.test ? 'warning' : 'success'} title={t('https.active')} detail={
        https.test ? t('https.test') : https.self_signed ? t('https.selfSigned') : until ? t('https.until', { date: until }) : undefined
      } />
    )
  }
  if (https.state === 'waiting') {
    return <StatusLine tone="busy" title={t('https.waiting')} detail={https.code === 'dns_missing' ? t('https.waitingDns') : t('https.waitingDetail')} />
  }

  const cause = https.code && KNOWN.includes(https.code) ? t(`https.cause.${https.code}`) : t('https.cause.other')
  const next = https.next_retry && new Date(https.next_retry) > new Date() ? t('https.nextTry', { time: formatDateTime(https.next_retry, HOUR_MINUTE, i18n.language) }) : ''
  return (
    <StatusLine
      tone="danger"
      title={t('https.failed')}
      detail={[cause, next].filter(Boolean).join(' ')}
      raw={https.message}
      error={enable.isError ? (enable.error as Error).message : undefined}
      actions={
        mayOrder && (
          <>
            <Button size="sm" loading={enable.isPending} onClick={() => enable.mutate(undefined)}>{t('https.retry')}</Button>
            {usable.length === 1 && (
              <Button size="sm" disabled={enable.isPending} onClick={() => enable.mutate(usable[0].id)}>
                {t('https.throughDns', { provider: usable[0].name })}
              </Button>
            )}
            {usable.length > 1 && (
              <Menu trigger={<Button size="sm" disabled={enable.isPending}>{t('https.throughDnsAny')}</Button>}>
                {usable.map((p) => <MenuItem key={p.id} onSelect={() => enable.mutate(p.id)}>{p.name}</MenuItem>)}
              </Menu>
            )}
          </>
        )
      }
    />
  )
}
