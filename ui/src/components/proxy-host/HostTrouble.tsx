import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { getHostMonitor } from '../../api/host-monitor'
import type { ProxyHost } from '../../types/proxy-host'
import { DATE, HOUR_MINUTE, formatDateTime } from '../../utils/dateTime'
import { Notice } from '../ui'
import { ConfigErrorNotice } from './ConfigErrorNotice'
import { HttpsStatus } from './HttpsStatus'
import type { TabType } from './types'

interface HostTroubleProps {
  host: ProxyHost
  /** The same host with its HTTPS as it stands now (useHostHttps). */
  live: ProxyHost
  onGoToTab: (tab: TabType) => void
}

/** What is wrong with a host right now, above every tab. Nothing when all is well. */
export function HostTrouble({ host, live, onGoToTab }: HostTroubleProps) {
  const { t, i18n } = useTranslation('proxyHost')
  const { data: monitor } = useQuery({ queryKey: ['host-monitor', host.id], queryFn: () => getHostMonitor(host.id) })
  return (
    <>
      {host.config_status === 'error' && host.config_error && (
        <ConfigErrorNotice configError={host.config_error} onGoToTab={onGoToTab} />
      )}
      {monitor?.down && monitor.since && (
        <Notice tone="danger" role="status">
          {t('form.advanced.monitor.down', { time: formatDateTime(monitor.since, { ...DATE, ...HOUR_MINUTE }, i18n.language) })}
        </Notice>
      )}
      {live.https && live.https.state !== 'active' && (
        <div className="surface rounded-section bg-surface p-4" data-testid="https-status">
          <HttpsStatus host={live} />
        </div>
      )}
    </>
  )
}
