import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { deleteNotificationChannel, listNotificationChannels, testNotificationChannel } from '../../api/notification'
import { type NotificationChannel, type NotificationChannelType } from '../../types/notification'
import { usePermissions } from '../../hooks/usePermissions'
import { ErrorBanner } from '../proxy-host-list/ErrorBanner'
import { ResultNotice } from './ResultNotice'
import { useActionResult } from './useActionResult'
import { NotificationChannelForm } from './notification/NotificationChannelForm'
import { DeliveryHistoryDialog } from './notification/DeliveryHistoryDialog'
import { browserOffsetMinutes, browserZone, fmt, humanError } from './notification/shared'
import {
  Badge,
  Button,
  Card,
  EmptyState,
  IconButton,
  IconPlus,
  IconTrash,
  List,
  ListRow,
  Notice,
  PageHeader,
  Skeleton,
  useConfirm,
} from '../ui'

/**
 * Notification channels (#221).
 *
 * Two things here are load-bearing rather than decoration. A channel that has
 * been failing shows why on its own row, because the failure mode of a
 * notification system is silence and an operator cannot debug silence. And the
 * template help lists what is available *and* states what is deliberately not,
 * so nobody goes looking for a way to put request headers in a Discord message.
 */
export function NotificationChannelManager() {
  const { t } = useTranslation(['settings', 'common', 'navigation'])
  const tr = (k: string, o?: Record<string, unknown>) => String(t(k, o ?? {}))
  const qc = useQueryClient()
  const confirm = useConfirm()
  const { can } = usePermissions()
  const canWrite = can('settings:write')
  const noPermission = canWrite ? undefined : tr('common:noPermission')
  const [result, setResult, clearResult] = useActionResult()

  // undefined = closed, null = adding, a channel = editing it.
  const [formFor, setFormFor] = useState<NotificationChannel | null | undefined>(undefined)
  const [logFor, setLogFor] = useState<NotificationChannel | null>(null)
  const [testResult, setTestResult] = useState<{ id: string; ok: boolean; message: string } | null>(null)

  const { data, isLoading, error: loadError, refetch } = useQuery({
    queryKey: ['notification-channels'],
    queryFn: listNotificationChannels,
  })
  const channels = data?.data ?? []
  const events = data?.events ?? []
  // The hour is compared against the API container's clock, so the label must
  // name the server's zone. When it differs from the browser's, say so — this
  // silently sent a Seoul operator's 9am summary at 18:00 local.
  const serverZone = data?.timezone?.name ?? browserZone
  const zoneMismatch = data?.timezone !== undefined && data.timezone.offset_minutes !== browserOffsetMinutes

  const remove = useMutation({
    mutationFn: (c: NotificationChannel) => deleteNotificationChannel(c.id),
    onSuccess: (_, c) => {
      qc.invalidateQueries({ queryKey: ['notification-channels'] })
      setResult({ type: 'success', text: tr('notifications.messages.deleted', { name: c.name }) })
    },
    onError: (e: Error) => setResult({ type: 'error', text: tr('notifications.messages.deleteFailed', { error: e.message }) }),
  })

  const test = useMutation({
    mutationFn: (v: { id: string; event?: string }) => testNotificationChannel(v.id, v.event),
    onSuccess: (_r, v) => {
      setTestResult({ id: v.id, ok: true, message: tr('notifications.testSent') })
      qc.invalidateQueries({ queryKey: ['notification-channels'] })
      qc.invalidateQueries({ queryKey: ['notification-deliveries'] })
    },
    onError: (e: Error, v) => {
      setTestResult({ id: v.id, ok: false, message: humanError(e, tr) })
      qc.invalidateQueries({ queryKey: ['notification-channels'] })
      qc.invalidateQueries({ queryKey: ['notification-deliveries'] })
    },
  })

  const askDelete = async (c: NotificationChannel) => {
    const ok = await confirm({
      title: tr('notifications.deleteConfirmTitle', { name: c.name }),
      description: tr('notifications.deleteConfirmBody'),
      confirmLabel: tr('common:buttons.delete'),
      tone: 'danger',
    })
    if (ok) remove.mutate(c)
  }

  const typeLabel = (ty: NotificationChannelType) =>
    ty === 'discord' ? 'Discord' : ty === 'telegram' ? 'Telegram' : tr('notifications.types.webhook')

  const addButton = (
    <Button variant="primary" leadingIcon={<IconPlus />} onClick={() => setFormFor(null)} disabled={!canWrite} title={noPermission}>
      {tr('notifications.add')}
    </Button>
  )

  // The header keeps the one primary button; the empty state repeats it quietly.
  const emptyAddButton = (
    <Button leadingIcon={<IconPlus />} onClick={() => setFormFor(null)}>
      {tr('notifications.add')}
    </Button>
  )

  let body: React.ReactNode
  if (isLoading) {
    body = (
      <Card className="flex flex-col gap-3">
        <Skeleton className="h-14" />
        <Skeleton className="h-14" />
      </Card>
    )
  } else if (loadError) {
    body = (
      <ErrorBanner
        title={tr('notifications.loadFailed')}
        detail={loadError instanceof Error ? loadError.message : undefined}
        onRetry={() => refetch()}
      />
    )
  } else if (channels.length === 0) {
    body = (
      <Card padding="none">
        <EmptyState title={tr('notifications.empty')} action={canWrite ? emptyAddButton : undefined} />
      </Card>
    )
  } else {
    body = (
      <List>
        <ul className="flex flex-col" data-testid="notification-channel-list">
          {channels.map((c) => {
            const immediate = (c.events ?? []).length
            const digestOnly = (c.digest_events ?? []).length
            return (
              <ListRow key={c.id} as="li" data-testid="notification-channel-row" className="flex-wrap gap-y-2">
                <div className="flex min-w-0 flex-1 basis-72 flex-col gap-1">
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <span title={c.name} className="min-w-0 truncate text-[0.9375rem] font-semibold text-fg">
                      {c.name}
                    </span>
                    <Badge>{typeLabel(c.type)}</Badge>
                    {!c.enabled && <Badge tone="warning">{tr('notifications.disabled')}</Badge>}
                    {c.digest_enabled && (
                      <Badge tone="accent">
                        {tr('notifications.digestBadge', { hour: String(c.digest_hour).padStart(2, '0') })}
                      </Badge>
                    )}
                  </div>
                  {/* Both counts, because "이벤트 3개" hid the summary-only
                      subscriptions entirely — a channel with 2 immediate and 4
                      summary-only events read as if it had 2. And the last
                      delivery, so a working channel and a silent one do not
                      look identical without opening the history. */}
                  <p className="flex flex-wrap gap-x-2 text-sm text-fg-muted">
                    <span>
                      {immediate === 0 && digestOnly === 0
                        ? tr('notifications.noEvents')
                        : [
                            immediate > 0 ? tr('notifications.eventCount', { count: immediate }) : null,
                            digestOnly > 0 ? tr('notifications.digestEventCount', { count: digestOnly }) : null,
                          ]
                            .filter(Boolean)
                            .join(' · ')}
                    </span>
                    <span className="text-fg-subtle">{tr('notifications.lastDelivery', { when: fmt(c.last_success_at) })}</span>
                  </p>

                  {/* The failure mode of a notification system is silence, so a
                      failing channel explains itself here rather than in a log. */}
                  {c.consecutive_failures > 0 && (
                    <Notice data-testid="notification-channel-error" tone="danger" className="mt-1">
                      <p>{tr('notifications.failing', { count: c.consecutive_failures })}</p>
                      {c.last_error && <p className="mt-0.5 font-mono text-caption [overflow-wrap:anywhere]">{c.last_error}</p>}
                    </Notice>
                  )}
                  {testResult?.id === c.id && (
                    <Notice
                      data-testid="notification-test-result"
                      tone={testResult.ok ? 'success' : 'danger'}
                      role={testResult.ok ? 'status' : 'alert'}
                      className="mt-1"
                    >
                      {testResult.message}
                    </Notice>
                  )}
                </div>

                <div className="flex shrink-0 flex-wrap items-center gap-1 self-start">
                  <Button
                    size="sm"
                    data-testid={`test-${c.name}`}
                    onClick={() => {
                      setTestResult(null)
                      test.mutate({ id: c.id })
                    }}
                    disabled={!canWrite}
                    loading={test.isPending && test.variables?.id === c.id}
                    title={noPermission}
                  >
                    {tr('notifications.test')}
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => setLogFor(c)}>
                    {tr('notifications.history')}
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => setFormFor(c)}>
                    {canWrite ? tr('common:buttons.edit') : tr('common:buttons.view')}
                  </Button>
                  <IconButton
                    variant="ghost"
                    size="sm"
                    icon={<IconTrash />}
                    aria-label={`${tr('common:buttons.delete')}: ${c.name}`}
                    title={noPermission ?? tr('common:buttons.delete')}
                    disabled={!canWrite || remove.isPending}
                    onClick={() => askDelete(c)}
                  />
                </div>
              </ListRow>
            )
          })}
        </ul>
      </List>
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={tr('navigation:subTabs.settings.notifications')}
        count={data ? channels.length : undefined}
        description={tr('notifications.subtitle')}
        actions={addButton}
      />

      <Notice>{tr('notifications.quietByDesign')}</Notice>

      <ResultNotice result={result} onDismiss={clearResult} />

      {body}

      {/* The form lives in its own file: it owns a draft of one channel,
          while this component owns the list of them. */}
      {formFor !== undefined && (
        <NotificationChannelForm
          key={formFor?.id ?? 'new'}
          channel={formFor}
          events={events}
          serverZone={serverZone}
          zoneMismatch={zoneMismatch}
          canWrite={canWrite}
          onSaved={(name, created) => {
            setFormFor(undefined)
            setResult({ type: 'success', text: tr(created ? 'notifications.messages.created' : 'notifications.messages.saved', { name }) })
          }}
          onClose={() => setFormFor(undefined)}
        />
      )}
      {logFor && <DeliveryHistoryDialog channel={logFor} onClose={() => setLogFor(null)} />}
    </div>
  )
}

export default NotificationChannelManager
