import { useQuery, useMutation, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { useState } from 'react';
import { listDNSProviders, deleteDNSProvider } from '../api/dns-providers';
import { useTranslation } from 'react-i18next';
import type { DNSProvider } from '../types/certificate';
import DNSProviderForm from './DNSProviderForm';
import CertificatePagination from './certificate/CertificatePagination';
import { ErrorBanner } from './proxy-host-list/ErrorBanner';
import { usePermissions } from '../hooks/usePermissions';
import { useConfirm } from './ui/useConfirm';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  IconButton,
  IconEdit,
  IconGlobe,
  IconMore,
  IconPlus,
  IconTrash,
  List,
  ListRow,
  Menu,
  MenuItem,
  PageHeader,
  Skeleton,
  cx,
} from './ui';

interface ProviderRowProps {
  provider: DNSProvider;
  onEdit: (provider: DNSProvider) => void;
  onDelete: (provider: DNSProvider) => void;
  deleting: boolean;
  canWrite: boolean;
}

// Name on line one, then the type, whether it is the default and whether its
// credentials are set — each in words.
function ProviderRow({ provider, onEdit, onDelete, deleting, canWrite }: ProviderRowProps) {
  const { t } = useTranslation(['certificates', 'common']);
  const noPermission = t('common:noPermission');
  const edit = t('dnsProviders.edit');

  return (
    <ListRow
      as="li"
      interactive={false}
      data-testid="dns-provider-row"
      className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 py-3.5"
    >
      <div className="flex min-w-0 flex-col gap-1.5">
        <span className="text-[0.9375rem] leading-[1.35] font-semibold break-all text-fg">{provider.name}</span>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge>{t(`dnsProviders.types.${provider.provider_type}`)}</Badge>
          {provider.is_default && <Badge tone="accent">{t('dnsProviders.default')}</Badge>}
          {provider.has_credentials ? (
            <Badge tone="success" dot>
              {t('dnsProviders.configured')}
            </Badge>
          ) : (
            <Badge tone="warning" dot>
              {t('dnsProviders.notConfigured')}
            </Badge>
          )}
        </div>
      </div>

      <div className="flex items-center gap-0.5">
        <Button
          variant="ghost"
          size="sm"
          leadingIcon={<IconEdit />}
          onClick={() => onEdit(provider)}
          disabled={!canWrite}
          aria-label={edit}
          title={canWrite ? edit : noPermission}
          className="@max-3xl:w-8 @max-3xl:px-0"
        >
          <span className="hidden @3xl:inline">{edit}</span>
        </Button>
        <Menu
          trigger={
            <IconButton
              variant="ghost"
              size="sm"
              icon={<IconMore />}
              aria-label={t('list.moreActions')}
              title={canWrite ? t('list.moreActions') : noPermission}
              disabled={!canWrite}
            />
          }
        >
          <MenuItem icon={<IconTrash />} danger disabled={deleting} onSelect={() => onDelete(provider)}>
            {t('dnsProviders.delete')}
          </MenuItem>
        </Menu>
      </div>
    </ListRow>
  );
}

export default function DNSProviderList() {
  const { t } = useTranslation(['certificates', 'common']);
  const queryClient = useQueryClient();
  const confirm = useConfirm();
  const { can } = usePermissions();
  const canWrite = can('dnsprovider:write');
  const [showForm, setShowForm] = useState(false);
  const [editingProvider, setEditingProvider] = useState<DNSProvider | null>(null);
  const [page, setPage] = useState(1);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const { data, isLoading, isPlaceholderData, error, refetch } = useQuery({
    queryKey: ['dns-providers', page],
    queryFn: () => listDNSProviders(page),
    placeholderData: keepPreviousData,
  });

  const deleteMutation = useMutation({
    mutationFn: deleteDNSProvider,
    onMutate: () => setDeleteError(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['dns-providers'] });
    },
    // A rejected delete (a certificate or DDNS record still uses it) used to
    // close the prompt and leave the row with no word why.
    onError: (err: Error) => setDeleteError(err.message),
  });

  const handleDelete = async (provider: DNSProvider) => {
    const ok = await confirm({
      title: t('dnsProviders.deleteConfirmNamed', { name: provider.name }),
      description: t('dnsProviders.deleteWarning'),
      confirmLabel: t('dnsProviders.delete'),
      tone: 'danger',
    });
    if (ok) deleteMutation.mutate(provider.id);
  };

  const handleEdit = (provider: DNSProvider) => {
    setEditingProvider(provider);
    setShowForm(true);
  };

  const handleFormClose = () => {
    setShowForm(false);
    setEditingProvider(null);
  };

  const providers = data?.data ?? [];
  const noPermission = t('common:noPermission');
  const addButton = (variant: 'primary' | 'secondary') => (
    <Button
      variant={variant}
      leadingIcon={<IconPlus />}
      onClick={() => setShowForm(true)}
      disabled={!canWrite}
      title={canWrite ? undefined : noPermission}
    >
      {t('dnsProviders.add')}
    </Button>
  );

  let body;
  if (isLoading && !data) {
    body = (
      <List as="ul" aria-hidden="true">
        {Array.from({ length: 3 }, (_, i) => (
          <ListRow key={i} as="li" interactive={false} className="flex-col items-start gap-2 py-3.5">
            <Skeleton className="h-4 w-1/3" />
            <div className="flex gap-1.5">
              <Skeleton className="h-[22px] w-20" />
              <Skeleton className="h-[22px] w-14" />
            </div>
          </ListRow>
        ))}
      </List>
    );
  } else if (error && !data) {
    body = <ErrorBanner title={t('dnsProviders.loadError')} detail={(error as Error).message} onRetry={() => refetch()} />;
  } else if (providers.length === 0) {
    body = (
      <Card padding="none">
        <EmptyState icon={<IconGlobe />} title={t('dnsProviders.empty')} action={addButton('secondary')} />
      </Card>
    );
  } else {
    body = (
      <List
        as="ul"
        aria-label={t('dnsProviders.title')}
        aria-busy={isPlaceholderData || undefined}
        className={cx('transition-opacity duration-150 ease-out', isPlaceholderData && 'opacity-60')}
      >
        {providers.map((provider) => (
          <ProviderRow
            key={provider.id}
            provider={provider}
            onEdit={handleEdit}
            onDelete={handleDelete}
            deleting={deleteMutation.isPending}
            canWrite={canWrite}
          />
        ))}
      </List>
    );
  }

  return (
    <div className="@container flex flex-col gap-4">
      <PageHeader title={t('dnsProviders.title')} count={data ? data.total : undefined} actions={addButton('primary')} />

      {deleteError && (
        <ErrorBanner title={t('dnsProviders.deleteFailed')} detail={deleteError} onDismiss={() => setDeleteError(null)} />
      )}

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
        <DNSProviderForm
          provider={editingProvider}
          onClose={handleFormClose}
          onSuccess={() => {
            handleFormClose();
            queryClient.invalidateQueries({ queryKey: ['dns-providers'] });
          }}
        />
      )}
    </div>
  );
}
