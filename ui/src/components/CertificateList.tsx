import { useQuery, useMutation, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { useState, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { listCertificates, deleteCertificate, renewCertificate, downloadCertificate, bulkDeleteErrorCertificates, clearCertificateError } from '../api/certificates';
import { ApiError } from '../api/client';
import type { Certificate } from '../types/certificate';
import CertificateForm from './CertificateForm';
import CertificateUpdateForm from './CertificateUpdateForm';
import { CertificateDetail } from './CertificateDetail';
import { CertificateLogModal } from './CertificateLogModal';
import CertificateFilters from './certificate/CertificateFilters';
import CertificatePagination from './certificate/CertificatePagination';
import { CertificateRow } from './certificate/CertificateRow';
import { usePermissions } from '../hooks/usePermissions';
import { useConfirm } from './ui/useConfirm';
import { Button, Card, EmptyState, ErrorBanner, IconCert, IconPlus, IconSearch, IconTrash, List, ListRow, Notice, PageHeader, Skeleton, cx } from './ui';
import { DATE, formatDateTime } from '../utils/dateTime';

type SortOption = 'created-desc' | 'created-asc' | 'expires-asc' | 'expires-desc' | 'domain-asc' | 'domain-desc';

function parseSortOption(option: SortOption): { sortBy: string; sortOrder: string } {
  const [sortBy, sortOrder] = option.split('-');
  return { sortBy, sortOrder };
}

/** Placeholder rows in the real row's shape, so the page does not jump when the list arrives. */
function CertificateListSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <List as="ul" aria-hidden="true">
      {Array.from({ length: rows }, (_, i) => (
        <ListRow key={i} as="li" interactive={false} className="flex-col items-start gap-2 py-3.5">
          <Skeleton className="h-4 w-2/5" />
          <div className="flex gap-1.5">
            <Skeleton className="h-[22px] w-14" />
            <Skeleton className="h-[22px] w-12" />
            <Skeleton className="h-[22px] w-20" />
          </div>
          <Skeleton className="h-3 w-1/4" />
        </ListRow>
      ))}
    </List>
  );
}

export default function CertificateList() {
  const { t, i18n } = useTranslation(['certificates', 'common']);
  const queryClient = useQueryClient();
  const confirm = useConfirm();
  const { can } = usePermissions();
  const canWrite = can('certificate:write');
  const canDelete = can('certificate:delete');
  const [showForm, setShowForm] = useState(false);
  const [selectedCertId, setSelectedCertId] = useState<string | null>(null);
  const [renewingCertId, setRenewingCertId] = useState<string | null>(null);
  const [showRenewLogModal, setShowRenewLogModal] = useState(false);
  const [downloadingCertId, setDownloadingCertId] = useState<string | null>(null);
  const [updatingCertId, setUpdatingCertId] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  // Search state
  const [searchInput, setSearchInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [currentPage, setCurrentPage] = useState(1);

  // Debounce search input
  useEffect(() => {
    const timer = setTimeout(() => {
      if (searchInput !== searchQuery) {
        setSearchQuery(searchInput);
        setCurrentPage(1);
      }
    }, 300);
    return () => clearTimeout(timer);
  }, [searchInput, searchQuery]);

  const [perPage, setPerPage] = useState<number>(() => {
    const saved = localStorage.getItem('certPerPage');
    return saved ? parseInt(saved, 10) : 20;
  });

  const [sortOption, setSortOption] = useState<SortOption>(() => {
    const saved = localStorage.getItem('certSortOption');
    return (saved as SortOption) || 'created-desc';
  });

  const [statusFilter, setStatusFilter] = useState('');
  const [providerFilter, setProviderFilter] = useState('');

  const { sortBy, sortOrder } = parseSortOption(sortOption);

  // The previous page stays on screen (dimmed) while a search, filter or page
  // change loads, so the list does not blank out on every keystroke.
  const { data, isLoading, isPlaceholderData, error, refetch } = useQuery({
    queryKey: ['certificates', currentPage, perPage, searchQuery, sortBy, sortOrder, statusFilter, providerFilter],
    queryFn: () => listCertificates(currentPage, perPage, searchQuery, sortBy, sortOrder, statusFilter, providerFilter),
    refetchInterval: 120000,
    placeholderData: keepPreviousData,
  });

  const certs = data?.data ?? [];
  const total = data?.total ?? 0;
  const totalPages = data?.total_pages ?? 1;
  const hasFilters = !!(searchQuery || statusFilter || providerFilter);

  // Bulk delete removes every certificate in the error state, not only this
  // page, so its label counts them across the whole list.
  const { data: errorData } = useQuery({
    queryKey: ['certificates', 'error-count'],
    queryFn: () => listCertificates(1, 1, '', '', '', 'error'),
  });
  const errorCount = errorData?.total ?? 0;

  const deleteMutation = useMutation({
    mutationFn: deleteCertificate,
    onMutate: () => setNotice(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['certificates'] });
    },
    // The delete guard answers 409 when a proxy or redirect host still points
    // at the certificate. Without this the rejection was dropped on the floor:
    // the dialog closed, the row stayed, and nothing said why (#302). The
    // server's sentence is English and names counts, so the screen supplies its
    // own wording and points at the linked-hosts column, which now lists the
    // redirect hosts too.
    onError: (err: unknown) => {
      const inUse = err instanceof ApiError && err.status === 409;
      setNotice({
        type: 'error',
        message: inUse ? t('messages.deleteInUse') : t('messages.deleteFailed'),
      });
    },
  });

  const renewMutation = useMutation({
    mutationFn: renewCertificate,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['certificates'] });
    },
  });

  // A dismiss that fails used to leave the warning in place with no word why.
  const clearErrorMutation = useMutation({
    mutationFn: clearCertificateError,
    onMutate: () => setNotice(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['certificates'] });
    },
    onError: (err: Error) => setNotice({ type: 'error', message: err.message }),
  });

  const bulkDeleteMutation = useMutation({
    mutationFn: bulkDeleteErrorCertificates,
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['certificates'] });
      setNotice({ type: 'success', message: t('messages.bulkDeleteSuccess', { count: result.deleted }) });
    },
    onError: () => {
      setNotice({ type: 'error', message: t('messages.bulkDeleteFailed') });
    },
  });

  const handleDelete = async (cert: Certificate) => {
    const ok = await confirm({
      title: t('messages.deleteConfirmNamed', { name: cert.domain_names[0] ?? '' }),
      description: t('messages.deleteWarning'),
      confirmLabel: t('list.delete'),
      tone: 'danger',
    });
    if (ok) deleteMutation.mutate(cert.id);
  };

  const handleBulkDeleteErrors = async () => {
    const ok = await confirm({
      title: t('messages.bulkDeleteConfirmCount', { count: errorCount }),
      description: t('messages.deleteWarning'),
      confirmLabel: t('list.delete'),
      tone: 'danger',
    });
    if (ok) bulkDeleteMutation.mutate();
  };

  const handleRenew = async (cert: Certificate) => {
    const title = t('messages.renewConfirm', { name: cert.domain_names[0] ?? '' });
    if (await confirm({ title, confirmLabel: t('list.renew') })) await order(cert);
  };

  // Renews a certificate, or orders one again that could not be obtained.
  const order = async (cert: Certificate) => {
    setNotice(null);

    if (cert.provider === 'letsencrypt') {
      try {
        await renewMutation.mutateAsync(cert.id);
      } catch {
        // The log modal below shows what went wrong.
      }
      setRenewingCertId(cert.id);
      setShowRenewLogModal(true);
    } else {
      // A self-signed renewal has no log to show, so its failure is said here.
      renewMutation.mutate(cert.id, {
        onError: () => setNotice({ type: 'error', message: t('messages.renewFailed') }),
      });
    }
  };

  const handleRenewLogModalClose = () => {
    setShowRenewLogModal(false);
    setRenewingCertId(null);
    queryClient.invalidateQueries({ queryKey: ['certificates'] });
  };

  const handleDownload = async (certId: string) => {
    setDownloadingCertId(certId);
    try {
      // The archive holds the private key, which the server gives to writers only.
      await downloadCertificate(certId, canWrite ? 'all' : 'fullchain');
    } catch (err) {
      setNotice({ type: 'error', message: err instanceof Error ? err.message : t('messages.downloadError') });
    } finally {
      setDownloadingCertId(null);
    }
  };

  const handlePerPageChange = (value: number) => { setPerPage(value); localStorage.setItem('certPerPage', String(value)); setCurrentPage(1); };

  const handleSortChange = (value: SortOption) => { setSortOption(value); localStorage.setItem('certSortOption', value); setCurrentPage(1); };

  const handleClearSearch = () => { setSearchInput(''); setSearchQuery(''); setCurrentPage(1); };

  const formatDate = (d?: string) => d ? formatDateTime(d, DATE, i18n.language) : '-';

  const noPermission = t('common:noPermission');
  const addButton = (variant: 'primary' | 'secondary') => (
    <Button
      variant={variant}
      leadingIcon={<IconPlus />}
      onClick={() => setShowForm(true)}
      disabled={!canWrite}
      title={canWrite ? undefined : noPermission}
    >
      {t('list.actionNew')}
    </Button>
  );

  // Header and filters stay mounted while the list loads or fails, so the
  // search box is never taken away mid-typing.
  let body;
  if (isLoading && !data) {
    body = <CertificateListSkeleton />;
  } else if (error && !data) {
    body = <ErrorBanner title={t('messages.loadError')} detail={(error as Error).message} onRetry={() => refetch()} />;
  } else if (certs.length === 0) {
    body = (
      <Card padding="none">
        <EmptyState
          icon={hasFilters ? <IconSearch /> : <IconCert />}
          title={hasFilters ? t('list.noResults') : t('list.empty')}
          action={
            hasFilters ? (
              <Button
                onClick={() => {
                  setStatusFilter('');
                  setProviderFilter('');
                  handleClearSearch();
                }}
              >
                {t('common:buttons.reset')}
              </Button>
            ) : (
              addButton('secondary')
            )
          }
        />
      </Card>
    );
  } else {
    body = (
      <List
        as="ul"
        aria-label={t('list.title')}
        aria-busy={isPlaceholderData || undefined}
        className={cx('transition-opacity duration-150 ease-out', isPlaceholderData && 'opacity-60')}
      >
        {certs.map((cert) => (
          <CertificateRow
            key={cert.id}
            cert={cert}
            formatDate={formatDate}
            onView={() => setSelectedCertId(cert.id)}
            onUpdate={() => setUpdatingCertId(cert.id)}
            onRenew={() => handleRenew(cert)}
            onRetry={() => order(cert)}
            onDownload={() => handleDownload(cert.id)}
            onDelete={() => handleDelete(cert)}
            onDismissError={() => clearErrorMutation.mutate(cert.id)}
            downloading={downloadingCertId === cert.id}
            renewPending={renewMutation.isPending}
            deletePending={deleteMutation.isPending}
            dismissPending={clearErrorMutation.isPending && clearErrorMutation.variables === cert.id}
          />
        ))}
      </List>
    );
  }

  return (
    <div className="@container flex flex-col gap-4">
      <PageHeader
        title={t('title')}
        count={data ? total : undefined}
        actions={addButton('primary')}
      />

      <CertificateFilters
        searchInput={searchInput}
        setSearchInput={setSearchInput}
        onClearSearch={handleClearSearch}
        statusFilter={statusFilter}
        setStatusFilter={setStatusFilter}
        providerFilter={providerFilter}
        setProviderFilter={setProviderFilter}
        sortOption={sortOption}
        onSortChange={handleSortChange}
        onPageReset={() => setCurrentPage(1)}
        action={
          errorCount > 0 && (
            <Button
              variant="danger"
              leadingIcon={<IconTrash />}
              onClick={handleBulkDeleteErrors}
              loading={bulkDeleteMutation.isPending}
              disabled={!canDelete}
              title={canDelete ? undefined : noPermission}
            >
              {t('list.bulkDeleteErrorsCount', { count: errorCount })}
            </Button>
          )
        }
      />

      {/* Result of the last delete, renewal, dismiss or download */}
      {notice &&
        (notice.type === 'error' ? (
          <ErrorBanner title={notice.message} onDismiss={() => setNotice(null)} />
        ) : (
          <Notice role="status" tone="success">
            {notice.message}
          </Notice>
        ))}

      {body}

      {!isLoading && !error && (
        <CertificatePagination
          currentPage={currentPage}
          totalPages={totalPages}
          total={total}
          perPage={perPage}
          onPageChange={setCurrentPage}
          onPerPageChange={handlePerPageChange}
        />
      )}

      {showForm && (
        <CertificateForm
          onClose={() => setShowForm(false)}
          onSuccess={() => {
            setShowForm(false);
            queryClient.invalidateQueries({ queryKey: ['certificates'] });
          }}
        />
      )}

      {/* Certificate Detail Modal */}
      {selectedCertId && (
        <CertificateDetail
          certificateId={selectedCertId}
          onClose={() => setSelectedCertId(null)}
        />
      )}

      {/* Certificate Update Modal */}
      {updatingCertId && (
        <CertificateUpdateForm
          certificateId={updatingCertId}
          onClose={() => setUpdatingCertId(null)}
          onSuccess={() => {
            setUpdatingCertId(null);
            queryClient.invalidateQueries({ queryKey: ['certificates'] });
          }}
        />
      )}

      {/* Renewal Log Modal */}
      {showRenewLogModal && renewingCertId && (
        <CertificateLogModal
          certificateId={renewingCertId}
          onClose={handleRenewLogModalClose}
          kind="renewal"
        />
      )}
    </div>
  );
}
