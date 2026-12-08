import { useId } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { listNotificationDeliveries } from '../../../api/notification'
import type { NotificationChannel, NotificationDelivery } from '../../../types/notification'
import { Badge, Button, ModalBody, ModalFooter, ModalHeader, ModalShell, Skeleton, type BadgeTone } from '../../ui'
import { ErrorBanner } from '../../proxy-host-list/ErrorBanner'
import { fmt } from './shared'

const statusTone: Record<NotificationDelivery['status'], BadgeTone> = {
  queued: 'neutral',
  sent: 'success',
  failed: 'danger',
  dropped: 'danger',
}

/** "Why did I not get an alert": the latest deliveries of one channel. */
export function DeliveryHistoryDialog({ channel, onClose }: { channel: NotificationChannel; onClose: () => void }) {
  const { t } = useTranslation(['settings', 'common'])
  const titleId = useId()
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['notification-deliveries', channel.id],
    queryFn: () => listNotificationDeliveries(channel.id),
  })
  const rows = data?.data ?? []

  return (
    <ModalShell isOpen onClose={onClose} panelClassName="max-w-2xl" labelledById={titleId} bodyScroll>
      {/* The history is as long as the channel is old, so the title stays
          pinned and only the list scrolls. */}
      <ModalHeader
        titleId={titleId}
        title={t('notifications.historyTitle', { name: channel.name })}
        subtitle={rows.length > 0 ? t('notifications.historyLatest', { count: 50 }) : undefined}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      />
      <ModalBody variant="surface">
        {isLoading ? (
          <div className="flex flex-col gap-2">
            <Skeleton className="h-12" />
            <Skeleton className="h-12" />
          </div>
        ) : error ? (
          <ErrorBanner
            title={t('notifications.historyFailed')}
            detail={error instanceof Error ? error.message : undefined}
            onRetry={() => refetch()}
          />
        ) : rows.length === 0 ? (
          <p className="text-body text-fg-muted">{t('notifications.noHistory')}</p>
        ) : (
          <ul className="flex flex-col divide-y divide-subtle">
            {rows.map((d) => (
              <li key={d.id} className="flex flex-col gap-1 py-2.5">
                <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-sm">
                  <Badge tone={statusTone[d.status] ?? 'neutral'}>
                    {t(`notifications.deliveryStatus.${d.status}`, { defaultValue: d.status })}
                  </Badge>
                  <span title={d.event_key} className="min-w-0 truncate font-medium text-fg">
                    {t(`notifications.events.${d.event_key}.label`, { defaultValue: d.event_key })}
                  </span>
                  <span className="text-fg-muted tabular-nums">{fmt(d.created_at)}</span>
                  {d.attempts > 1 && <span className="text-fg-muted">{t('notifications.attempts', { count: d.attempts })}</span>}
                </div>
                {d.last_error && <p className="font-mono text-caption [overflow-wrap:anywhere] text-danger">{d.last_error}</p>}
              </li>
            ))}
          </ul>
        )}
      </ModalBody>
      <ModalFooter>
        <Button onClick={onClose}>{t('common:buttons.close')}</Button>
      </ModalFooter>
    </ModalShell>
  )
}
