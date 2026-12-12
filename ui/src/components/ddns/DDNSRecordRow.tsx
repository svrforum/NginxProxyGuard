import { useTranslation } from 'react-i18next'
import type { DDNSRecord } from '../../types/ddns'
import { CloudflareProxyBadge } from '../common/listui'
import { ClampedText } from '../certificate/ClampedText'
import { formatDateTime } from '../../utils/dateTime'
import { Badge, Button, IconButton, IconEdit, IconMore, IconRefresh, IconTrash, ListRow, Menu, MenuItem, Notice, type BadgeTone } from '../ui'

// One DDNS record: hostname, then its sync state and flags in words, then
// provider, last IP and when it last synced. The last error is shown under
// the row in full (clamped with "more") rather than cut to one line.

const statusTones: Record<string, BadgeTone> = { ok: 'success', error: 'danger' }

function StatusBadge({ status }: { status: string }) {
  const { t } = useTranslation('ddns')
  const label = status === 'ok' ? t('statusOk') : status === 'error' ? t('statusError') : t('statusNever')
  return (
    <Badge tone={statusTones[status] ?? 'neutral'} dot>
      {label}
    </Badge>
  )
}

interface DDNSRecordRowProps {
  record: DDNSRecord
  providerName: string
  cfProxied: boolean
  onSync: () => void
  onEdit: () => void
  onDelete: () => void
  syncing: boolean
  syncDisabled: boolean
  deleting: boolean
  canWrite: boolean
}

function formatDate(iso?: string): string {
  if (!iso) return '-'
  const d = new Date(iso)
  if (isNaN(d.getTime())) return '-'
  return formatDateTime(d)
}

export function DDNSRecordRow({
  record,
  providerName,
  cfProxied,
  onSync,
  onEdit,
  onDelete,
  syncing,
  syncDisabled,
  deleting,
  canWrite,
}: DDNSRecordRowProps) {
  const { t } = useTranslation(['ddns', 'common', 'certificates'])
  const isManaged = !!record.proxy_host_id
  const noPermission = t('common:noPermission')
  const action = '@max-3xl:w-8 @max-3xl:px-0'
  const sync = t('syncNow')
  const edit = t('edit')

  return (
    <ListRow
      as="li"
      interactive={false}
      data-testid="ddns-record-row"
      className="grid grid-cols-1 items-start gap-x-3 gap-y-2 py-3.5 @xl:grid-cols-[minmax(0,1fr)_auto]"
    >
      <div className="flex min-w-0 flex-col gap-2">
        <span className="text-[0.9375rem] leading-[1.35] font-semibold break-all text-fg">{record.hostname}</span>
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusBadge status={record.last_status} />
          {isManaged && <Badge title={t('managedHint')}>{t('managedBadge')}</Badge>}
          {!record.enabled && <Badge>{t('disabledBadge')}</Badge>}
          {cfProxied && <CloudflareProxyBadge title={t('proxiedDesc')} />}
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-fg-subtle">
          <span>{providerName}</span>
          <span>
            {t('lastIp')} <span className="font-mono text-fg-muted">{record.last_ip || '-'}</span>
          </span>
          <span className="tabular-nums">
            {t('lastSynced')} {formatDate(record.last_synced_at)}
          </span>
        </div>
      </div>

      {/* Under the details on a narrow screen (after any error), beside them from @xl. */}
      <div className="order-last -ms-2 flex items-center gap-0.5 @xl:order-none @xl:ms-0">
        <Button
          variant="ghost"
          size="sm"
          leadingIcon={<IconRefresh />}
          loading={syncing}
          onClick={onSync}
          disabled={!canWrite || syncDisabled}
          aria-label={sync}
          title={canWrite ? sync : noPermission}
          className={action}
        >
          <span className="hidden @3xl:inline">{sync}</span>
        </Button>
        <Button
          variant="ghost"
          size="sm"
          leadingIcon={<IconEdit />}
          onClick={onEdit}
          disabled={!canWrite}
          aria-label={edit}
          title={!canWrite ? noPermission : isManaged ? t('managedFieldsLocked') : edit}
          className={action}
        >
          <span className="hidden @3xl:inline">{edit}</span>
        </Button>
        <Menu
          trigger={
            <IconButton
              variant="ghost"
              size="sm"
              icon={<IconMore />}
              aria-label={t('certificates:list.moreActions')}
              title={canWrite ? t('certificates:list.moreActions') : noPermission}
              disabled={!canWrite}
            />
          }
        >
          {/* A record that a proxy host manages is removed from the host's form. */}
          <MenuItem
            icon={<IconTrash />}
            danger
            disabled={deleting || isManaged}
            title={isManaged ? t('managedHint') : undefined}
            onSelect={onDelete}
          >
            {t('delete')}
          </MenuItem>
        </Menu>
      </div>

      {record.last_status === 'error' && record.last_error && (
        <Notice tone="danger" className="col-span-full">
          <ClampedText text={record.last_error} />
        </Notice>
      )}
    </ListRow>
  )
}
