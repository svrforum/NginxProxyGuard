import { useId, useState } from 'react'
import { useQuery, keepPreviousData } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { getCertificateHistory } from '../api/certificates'
import { ModalShell } from './common/ModalShell'
import type { CertificateHistory, CertificateLog } from '../types/certificate'
import { DATE_TIME, formatDateTime } from '../utils/dateTime'
import { ProviderBadge } from './certificate/CertificateBadges'
import CertificatePagination from './certificate/CertificatePagination'
import { ClampedText } from './certificate/ClampedText'
import { LogLines } from './certificate/LogLines'
import { ErrorBanner } from './proxy-host-list/ErrorBanner'
import { Badge, Button, Card, EmptyState, IconEye, IconRefresh, List, ListRow, ModalBody, ModalFooter, ModalHeader, PageHeader, Skeleton, cx, type BadgeTone } from './ui'

interface CertificateHistoryLogModalProps {
  isOpen: boolean
  history: CertificateHistory | null
  onClose: () => void
}

function HistoryLogModal({ isOpen, history, onClose }: CertificateHistoryLogModalProps) {
  const { t, i18n } = useTranslation(['common', 'certificates'])
  const titleId = useId()

  if (!history) return null

  let logs: CertificateLog[] = []
  try {
    if (history.logs) {
      logs = JSON.parse(history.logs)
    }
  } catch {
    // Invalid JSON, ignore
  }

  return (
    <ModalShell isOpen={isOpen} onClose={onClose} panelClassName="max-w-2xl" labelledById={titleId} bodyScroll>
      <ModalHeader
        title={t('certificates:history.logTitle', 'Operation Log')}
        subtitle={history.domain_names.join(', ')}
        titleId={titleId}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      >
        <ActionBadge history={history} />
      </ModalHeader>

      <ModalBody variant="surface" className="pt-2.5">
        <LogLines
          logs={logs}
          className="max-h-[min(30rem,60vh)] min-h-40"
          empty={<p className="py-10 text-center font-sans text-sm text-fg-subtle">{t('certificates:history.noLogs', 'No detailed logs available')}</p>}
        />
      </ModalBody>

      <ModalFooter className="justify-between">
        <p className="text-caption tabular-nums text-fg-subtle">{formatDateTime(history.created_at, DATE_TIME, i18n.language)}</p>
        <Button variant="primary" onClick={onClose}>
          {t('common:buttons.close')}
        </Button>
      </ModalFooter>
    </ModalShell>
  )
}

const actionTones: Record<CertificateHistory['action'], BadgeTone> = {
  issued: 'success',
  renewed: 'success',
  expired: 'warning',
  error: 'danger',
}

function ActionBadge({ history }: { history: CertificateHistory }) {
  const { t } = useTranslation('certificates')
  if (history.status === 'error') {
    return (
      <Badge tone="danger" dot>
        {t('history.error', 'Error')}
      </Badge>
    )
  }
  const known = history.action in actionTones
  return (
    <Badge tone={known ? actionTones[history.action] : 'neutral'} dot={known}>
      {known ? t(`history.${history.action}`) : history.action}
    </Badge>
  )
}

function HistorySkeleton() {
  return (
    <List as="ul" aria-hidden="true">
      {Array.from({ length: 4 }, (_, i) => (
        <ListRow key={i} as="li" interactive={false} className="flex-col items-start gap-2 py-3.5">
          <Skeleton className="h-4 w-2/5" />
          <div className="flex gap-1.5">
            <Skeleton className="h-[22px] w-14" />
            <Skeleton className="h-[22px] w-20" />
          </div>
        </ListRow>
      ))}
    </List>
  )
}

export default function CertificateHistoryList() {
  const { t, i18n } = useTranslation(['common', 'certificates'])
  const [page, setPage] = useState(1)
  const [selectedHistory, setSelectedHistory] = useState<CertificateHistory | null>(null)
  const perPage = 20

  const { data, isLoading, isPlaceholderData, error, refetch } = useQuery({
    queryKey: ['certificate-history', page, perPage],
    queryFn: () => getCertificateHistory(page, perPage),
    placeholderData: keepPreviousData,
  })

  const formatDate = (dateStr?: string) => {
    if (!dateStr) return '-'
    return formatDateTime(dateStr, DATE_TIME, i18n.language)
  }

  const items = data?.data ?? []
  const viewLogs = t('certificates:history.viewLogs', 'View Logs')

  let body
  if (isLoading && !data) {
    body = <HistorySkeleton />
  } else if (error && !data) {
    body = <ErrorBanner title={t('certificates:messages.loadError')} detail={(error as Error).message} onRetry={() => refetch()} />
  } else if (items.length === 0) {
    body = (
      <Card padding="none">
        <EmptyState icon={<IconRefresh />} title={t('certificates:history.empty', 'No certificate history found')} />
      </Card>
    )
  } else {
    body = (
      <List
        as="ul"
        aria-label={t('certificates:history.title', 'Certificate History')}
        aria-busy={isPlaceholderData || undefined}
        className={cx('transition-opacity duration-150 ease-out', isPlaceholderData && 'opacity-60')}
      >
        {items.map((h: CertificateHistory) => (
          <ListRow
            key={h.id}
            as="li"
            interactive={false}
            data-testid="certificate-history-row"
            className="grid grid-cols-[minmax(0,1fr)_auto] items-start gap-x-3 py-3.5"
          >
            <div className="flex min-w-0 flex-col gap-2">
              <div className="min-w-0">
                <span className="block text-[0.9375rem] leading-[1.35] font-semibold break-all text-fg">{h.domain_names[0]}</span>
                {h.domain_names.length > 1 && (
                  <span className="block text-caption text-fg-subtle" title={h.domain_names.slice(1).join(', ')}>
                    {t('certificates:list.more', { count: h.domain_names.length - 1 })}
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <ActionBadge history={h} />
                <ProviderBadge provider={h.provider} />
                <span className="text-sm tabular-nums text-fg-subtle">{formatDate(h.created_at)}</span>
              </div>
              {/* The message is the reason a run failed: shown in full, wrapping. */}
              {h.message && (
                <ClampedText text={h.message} className={cx('text-sm', h.status === 'error' ? 'text-danger' : 'text-fg-muted')} />
              )}
            </div>

            <Button
              variant="ghost"
              size="sm"
              leadingIcon={<IconEye />}
              onClick={() => setSelectedHistory(h)}
              aria-label={viewLogs}
              title={viewLogs}
              className="@max-3xl:w-8 @max-3xl:px-0"
            >
              <span className="hidden @3xl:inline">{viewLogs}</span>
            </Button>
          </ListRow>
        ))}
      </List>
    )
  }

  return (
    <div className="@container flex flex-col gap-4">
      <PageHeader title={t('certificates:history.title', 'Certificate History')} count={data ? data.total : undefined} />

      {body}

      {data && (
        <CertificatePagination currentPage={page} totalPages={data.total_pages} total={data.total} perPage={perPage} onPageChange={setPage} />
      )}

      {/* Log Detail Modal */}
      <HistoryLogModal isOpen={!!selectedHistory} history={selectedHistory} onClose={() => setSelectedHistory(null)} />
    </div>
  )
}
