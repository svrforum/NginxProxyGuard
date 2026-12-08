import { useCallback, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { getRedirectHosts, deleteRedirectHost } from '../api/access';
import type { RedirectHost } from '../types/access';
import { usePermissions } from '../hooks/usePermissions';
import { ErrorBanner } from './proxy-host-list/ErrorBanner';
import { RedirectHostForm } from './redirect-host/RedirectHostForm';
import { RedirectHostListSkeleton, RedirectHostRow } from './redirect-host/RedirectHostRow';
import { Button, Card, EmptyState, IconPlus, IconRedirect, List, PageHeader, useConfirm } from './ui';

export default function RedirectHostManager() {
  const { t } = useTranslation(['redirectHost', 'common']);
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  // The server decides; the UI only stops offering what it will refuse.
  const { can } = usePermissions();
  const canWrite = can('redirect:write');
  const canDelete = can('redirect:delete');
  const [showForm, setShowForm] = useState(false);
  const [editingHost, setEditingHost] = useState<RedirectHost | null>(null);
  // A failed delete used to leave the row in place with no word about why.
  const [actionError, setActionError] = useState<string | null>(null);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['redirect-hosts'],
    queryFn: () => getRedirectHosts(),
  });

  const deleteMutation = useMutation({
    mutationFn: deleteRedirectHost,
    onMutate: () => setActionError(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['redirect-hosts'] });
    },
    onError: (err) => setActionError((err as Error).message),
  });

  const deleteHost = deleteMutation.mutate;
  const handleDelete = useCallback(
    async (host: RedirectHost) => {
      const name = host.domain_names?.[0];
      const ok = await confirm({
        title: name ? t('messages.deleteConfirmNamed', { name }) : t('messages.deleteConfirm'),
        description: t('messages.deleteWarning'),
        confirmLabel: t('list.delete'),
        tone: 'danger',
      });
      if (ok) deleteHost(host.id);
    },
    [confirm, deleteHost, t],
  );

  const handleEdit = useCallback((host: RedirectHost) => {
    setEditingHost(host);
    setShowForm(true);
  }, []);

  const handleFormClose = () => {
    setShowForm(false);
    setEditingHost(null);
  };

  const hosts = data?.data ?? [];
  const addButton = (
    <Button
      variant="primary"
      leadingIcon={<IconPlus />}
      onClick={() => setShowForm(true)}
      disabled={!canWrite}
      title={canWrite ? undefined : t('common:noPermission')}
    >
      {t('list.addNew')}
    </Button>
  );

  // The header stays put while the list loads or fails; only the body changes.
  let body;
  if (isLoading) {
    body = <RedirectHostListSkeleton />;
  } else if (error) {
    body = (
      <ErrorBanner title={t('messages.loadError')} detail={(error as Error).message} onRetry={() => refetch()} />
    );
  } else if (hosts.length === 0) {
    body = (
      <Card padding="none">
        <EmptyState
          icon={<IconRedirect />}
          title={t('list.empty')}
          description={t('list.emptyDescription')}
          action={
            <Button
              leadingIcon={<IconPlus />}
              onClick={() => setShowForm(true)}
              disabled={!canWrite}
              title={canWrite ? undefined : t('common:noPermission')}
            >
              {t('list.addNew')}
            </Button>
          }
        />
      </Card>
    );
  } else {
    body = (
      <List as="ul" aria-label={t('list.title')}>
        {hosts.map((host) => (
          <RedirectHostRow
            key={host.id}
            host={host}
            canWrite={canWrite}
            canDelete={canDelete}
            deleting={deleteMutation.isPending}
            onEdit={handleEdit}
            onDelete={handleDelete}
          />
        ))}
      </List>
    );
  }

  return (
    <div className="@container flex flex-col gap-4">
      <PageHeader title={t('list.title')} count={data ? data.total : undefined} actions={addButton} />

      {actionError && (
        <ErrorBanner
          title={t('common:messages.deleteFailed')}
          detail={actionError}
          onDismiss={() => setActionError(null)}
        />
      )}

      {body}

      {showForm && (
        <RedirectHostForm
          redirectHost={editingHost}
          onClose={handleFormClose}
          onSuccess={() => {
            handleFormClose();
            queryClient.invalidateQueries({ queryKey: ['redirect-hosts'] });
          }}
        />
      )}
    </div>
  );
}
