import { useQuery, useMutation, useQueryClient, keepPreviousData } from '@tanstack/react-query'
import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { listDDNSRecords, deleteDDNSRecord, syncDDNSRecord } from '../../api/ddns'
import { listDNSProviders } from '../../api/dns-providers'
import type { DDNSRecord } from '../../types/ddns'
import DDNSRecordForm from './DDNSRecordForm'
import DDNSImportFromHostsModal from './DDNSImportFromHostsModal'
import { DDNSIntervalCard } from './DDNSIntervalCard'
import { DDNSRecordRow } from './DDNSRecordRow'
import CertificatePagination from '../certificate/CertificatePagination'
import { ErrorBanner } from '../proxy-host-list/ErrorBanner'
import { ModalShell } from '../common/ModalShell'
import { usePermissions } from '../../hooks/usePermissions'
import {
  Button,
  Card,
  Checkbox,
  EmptyState,
  IconGlobe,
  IconPlus,
  List,
  ListRow,
  ModalBody,
  ModalFooter,
  ModalHeader,
  Notice,
  PageHeader,
  Skeleton,
  cx,
} from '../ui'

export default function DDNSRecordList() {
  const { t } = useTranslation(['ddns', 'common'])
  const queryClient = useQueryClient()
  const { can } = usePermissions()
  const canWrite = can('ddns:write')
  const deleteTitleId = useId()
  const [showForm, setShowForm] = useState(false)
  const [showImport, setShowImport] = useState(false)
  const [editingRecord, setEditingRecord] = useState<DDNSRecord | null>(null)
  const [deletingRecord, setDeletingRecord] = useState<DDNSRecord | null>(null)
  const [removeProvider, setRemoveProvider] = useState(true)
  const [page, setPage] = useState(1)

  const { data, isLoading, isPlaceholderData, error, refetch } = useQuery({
    queryKey: ['ddns-records', page],
    queryFn: () => listDDNSRecords(page),
    placeholderData: keepPreviousData,
  })

  const { data: providersData } = useQuery({
    queryKey: ['dns-providers'],
    queryFn: () => listDNSProviders(),
  })

  const providerName = (id: string): string => {
    const p = providersData?.data?.find((x) => x.id === id)
    return p ? p.name : id
  }

  // proxied only means anything on Cloudflare — the other updaters never read it,
  // so the orange cloud must be gated on the provider type. (#220)
  const isCloudflare = (id: string): boolean =>
    providersData?.data?.find((x) => x.id === id)?.provider_type === 'cloudflare'

  const deleteMutation = useMutation({
    mutationFn: ({ id, removeProvider }: { id: string; removeProvider: boolean }) => deleteDDNSRecord(id, removeProvider),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ddns-records'] })
      setDeletingRecord(null)
    },
  })

  const syncMutation = useMutation({
    mutationFn: syncDDNSRecord,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ddns-records'] })
    },
    onError: () => {
      // Status is reflected on the record itself (last_status/last_error); refresh.
      queryClient.invalidateQueries({ queryKey: ['ddns-records'] })
    },
  })

  const handleEdit = (record: DDNSRecord) => {
    setEditingRecord(record)
    setShowForm(true)
  }

  const handleFormClose = () => {
    setShowForm(false)
    setEditingRecord(null)
  }

  const records = data?.data ?? []
  const noPermission = t('common:noPermission')
  const addButton = (variant: 'primary' | 'secondary') => (
    <Button
      variant={variant}
      leadingIcon={<IconPlus />}
      onClick={() => setShowForm(true)}
      disabled={!canWrite}
      title={canWrite ? undefined : noPermission}
    >
      {t('addRecord')}
    </Button>
  )

  let body
  if (isLoading && !data) {
    body = (
      <List as="ul" aria-hidden="true">
        {Array.from({ length: 3 }, (_, i) => (
          <ListRow key={i} as="li" interactive={false} className="flex-col items-start gap-2 py-3.5">
            <Skeleton className="h-4 w-1/3" />
            <div className="flex gap-1.5">
              <Skeleton className="h-[22px] w-14" />
              <Skeleton className="h-[22px] w-20" />
            </div>
            <Skeleton className="h-3 w-2/5" />
          </ListRow>
        ))}
      </List>
    )
  } else if (error && !data) {
    body = <ErrorBanner title={t('loadError')} detail={(error as Error).message} onRetry={() => refetch()} />
  } else if (records.length === 0) {
    body = (
      <Card padding="none">
        <EmptyState icon={<IconGlobe />} title={t('emptyState')} action={addButton('secondary')} />
      </Card>
    )
  } else {
    body = (
      <List
        as="ul"
        aria-label={t('title')}
        aria-busy={isPlaceholderData || undefined}
        className={cx('transition-opacity duration-150 ease-out', isPlaceholderData && 'opacity-60')}
      >
        {records.map((record) => (
          <DDNSRecordRow
            key={record.id}
            record={record}
            providerName={providerName(record.dns_provider_id)}
            cfProxied={record.proxied && isCloudflare(record.dns_provider_id)}
            onSync={() => syncMutation.mutate(record.id)}
            onEdit={() => handleEdit(record)}
            onDelete={() => {
              deleteMutation.reset()
              setRemoveProvider(true)
              setDeletingRecord(record)
            }}
            syncing={syncMutation.isPending && syncMutation.variables === record.id}
            syncDisabled={syncMutation.isPending}
            deleting={deleteMutation.isPending}
            canWrite={canWrite}
          />
        ))}
      </List>
    )
  }

  return (
    <div className="@container flex flex-col gap-4">
      <PageHeader
        title={t('title')}
        count={data ? data.total : undefined}
        actions={
          <>
            <Button
              onClick={() => setShowImport(true)}
              disabled={!canWrite}
              title={canWrite ? undefined : noPermission}
            >
              {t('importFromHosts')}
            </Button>
            {addButton('primary')}
          </>
        }
      />

      <DDNSIntervalCard />

      {body}

      {/* Pagination (#162: list was capped at the first page of 20) */}
      {data && (
        <CertificatePagination
          currentPage={page}
          totalPages={data.total_pages || 1}
          total={data.total}
          perPage={data.per_page || 20}
          onPageChange={setPage}
        />
      )}

      {showForm && (
        <DDNSRecordForm
          record={editingRecord}
          onClose={handleFormClose}
          onSuccess={() => {
            handleFormClose()
            queryClient.invalidateQueries({ queryKey: ['ddns-records'] })
          }}
        />
      )}

      {showImport && (
        <DDNSImportFromHostsModal
          onClose={() => setShowImport(false)}
          onSuccess={() => {
            setShowImport(false)
            queryClient.invalidateQueries({ queryKey: ['ddns-records'] })
            // import bulk-enables ddns on the selected proxy hosts -> refresh
            // proxy-host caches so their ddns_enabled flags aren't stale. (#157)
            queryClient.invalidateQueries({ queryKey: ['proxy-hosts'] })
          }}
        />
      )}

      {/* Not useConfirm(): the dialog carries the "also remove at the provider" choice. */}
      <ModalShell
        isOpen={!!deletingRecord}
        onClose={() => !deleteMutation.isPending && setDeletingRecord(null)}
        panelClassName="max-w-md"
        labelledById={deleteTitleId}
      >
        {deletingRecord && (
          <>
            <ModalHeader title={t('deleteModal.title')} subtitle={t('deleteModal.message', { hostname: deletingRecord.hostname })} titleId={deleteTitleId} />
            <ModalBody variant="surface">
              {/* A failed delete used to leave the dialog open with no word why. */}
              {deleteMutation.error && (
                <Notice role="alert" tone="danger">
                  <p className="font-semibold">{t('common:messages.deleteFailed')}</p>
                  <p className="mt-0.5 break-words">{deleteMutation.error.message}</p>
                </Notice>
              )}
              <Checkbox
                checked={removeProvider}
                onChange={(e) => setRemoveProvider(e.target.checked)}
                className="items-start"
                label={
                  <>
                    <span className="block text-sm text-fg">{t('deleteModal.removeProvider')}</span>
                    <span className="block text-caption text-fg-subtle">{t('deleteModal.removeProviderHint')}</span>
                  </>
                }
              />
            </ModalBody>
            <ModalFooter>
              <Button onClick={() => setDeletingRecord(null)} disabled={deleteMutation.isPending}>
                {t('deleteModal.cancel')}
              </Button>
              <Button
                variant="dangerSolid"
                loading={deleteMutation.isPending}
                onClick={() => deleteMutation.mutate({ id: deletingRecord.id, removeProvider })}
                data-testid="ddns-delete-confirm"
              >
                {t('deleteModal.confirm')}
              </Button>
            </ModalFooter>
          </>
        )}
      </ModalShell>
    </div>
  )
}
