import { useEffect, useId, useRef, useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { listNotificationDeliveries } from '../../../api/notification'
import type { NotificationChannel, NotificationDelivery } from '../../../types/notification'
import {
  Badge,
  Button,
  ErrorBanner,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalShell,
  Pagination,
  Skeleton,
  cx,
  type BadgeTone,
} from '../../ui'
import { fmt } from './shared'

const statusTone: Record<NotificationDelivery['status'], BadgeTone> = {
  queued: 'neutral',
  sent: 'success',
  failed: 'danger',
  dropped: 'danger',
}

const PER_PAGE = 50

/** "Why did I not get an alert": the deliveries of one channel, newest first, a page at a time. */
export function DeliveryHistoryDialog({ channel, onClose }: { channel: NotificationChannel; onClose: () => void }) {
  const { t } = useTranslation(['settings', 'common'])
  const titleId = useId()
  const bodyRef = useRef<HTMLDivElement>(null)
  const [page, setPage] = useState(1)
  const { data, isLoading, error, refetch, isPlaceholderData } = useQuery({
    queryKey: ['notification-deliveries', channel.id, page],
    queryFn: () => listNotificationDeliveries(channel.id, page, PER_PAGE),
    placeholderData: keepPreviousData,
  })
  const rows = data?.data ?? []
  const total = data?.total ?? 0
  // The scheduler prunes old rows, so the page open can end up past the last one.
  const lastPage = data?.total_pages ?? 1
  useEffect(() => {
    if (!isPlaceholderData && total > 0 && page > lastPage) setPage(lastPage)
  }, [isPlaceholderData, total, page, lastPage])
  const goTo = (next: number) => {
    setPage(next)
    bodyRef.current?.scrollTo({ top: 0 })
  }

  return (
    <ModalShell isOpen onClose={onClose} panelClassName="max-w-2xl" labelledById={titleId} bodyScroll>
      {/* The history is as long as the channel is old, so the title stays
          pinned and only the list scrolls. */}
      <ModalHeader
        titleId={titleId}
        title={t('notifications.historyTitle', { name: channel.name })}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      />
      <ModalBody variant="surface" ref={bodyRef}>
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
          <ul className={cx('flex flex-col divide-y divide-subtle', isPlaceholderData && 'opacity-60')} aria-busy={isPlaceholderData}>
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
        {total > 0 && (
          <Pagination
            className="min-w-0 flex-1"
            page={page}
            totalPages={lastPage}
            onPageChange={goTo}
            labels={{
              nav: t('common:pagination.page'),
              previous: t('common:buttons.previous'),
              next: t('common:buttons.next'),
            }}
            summary={t('common:pagination.showing', {
              from: (page - 1) * PER_PAGE + 1,
              to: Math.min(page * PER_PAGE, total),
              total,
            })}
          />
        )}
        <Button onClick={onClose}>{t('common:buttons.close')}</Button>
      </ModalFooter>
    </ModalShell>
  )
}
