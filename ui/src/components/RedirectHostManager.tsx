import { useCallback, useEffect, useState } from 'react';
import { keepPreviousData, useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router-dom';
import { getRedirectHosts, deleteRedirectHost, updateRedirectHost } from '../api/access';
import type { RedirectHost } from '../types/access';
import { usePermissions } from '../hooks/usePermissions';
import { ErrorBanner } from './proxy-host-list/ErrorBanner';
import { RedirectHostForm } from './redirect-host/RedirectHostForm';
import { RedirectHostPager } from './redirect-host/RedirectHostPager';
import { RedirectHostListSkeleton, RedirectHostRow } from './redirect-host/RedirectHostRow';
import { Button, Card, EmptyState, IconPlus, IconRedirect, List, PageHeader, cx, useConfirm } from './ui';

const DEFAULT_PER_PAGE = 20;
// The API's ceiling (handler.MaxPerPage); a larger number in the URL means it.
const MAX_PER_PAGE = 100;

function positiveInt(raw: string | null, fallback: number): number {
  const n = Number(raw);
  return Number.isInteger(n) && n >= 1 ? n : fallback;
}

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
  const [actionError, setActionError] = useState<{ title: string; detail: string } | null>(null);

  // The page lives in the URL (?page=2&per_page=50), so a reload, a bookmark
  // and back/forward keep it. Defaults stay out of the URL.
  const [searchParams, setSearchParams] = useSearchParams();
  const page = positiveInt(searchParams.get('page'), 1);
  const perPage = Math.min(positiveInt(searchParams.get('per_page'), DEFAULT_PER_PAGE), MAX_PER_PAGE);
  const setPaging = useCallback(
    (nextPage: number, nextPerPage: number, replace = false) => {
      const p = new URLSearchParams(searchParams);
      if (nextPage > 1) p.set('page', String(nextPage));
      else p.delete('page');
      if (nextPerPage !== DEFAULT_PER_PAGE) p.set('per_page', String(nextPerPage));
      else p.delete('per_page');
      setSearchParams(p, { replace });
    },
    [searchParams, setSearchParams],
  );

  // The previous page stays on screen (dimmed) while the next one loads.
  const { data, isLoading, isPlaceholderData, error, refetch } = useQuery({
    queryKey: ['redirect-hosts', page, perPage],
    queryFn: () => getRedirectHosts(page, perPage),
    placeholderData: keepPreviousData,
  });

  // Past the last page — its last row was deleted, or the URL was old — go to
  // the last page that has rows, in place of this history entry.
  const lastPage = data ? Math.max(1, Math.ceil(data.total / perPage)) : 1;
  const pastEnd = !!data && !isPlaceholderData && page > lastPage;
  useEffect(() => {
    if (pastEnd) setPaging(lastPage, perPage, true);
  }, [pastEnd, lastPage, perPage, setPaging]);

  const deleteMutation = useMutation({
    mutationFn: deleteRedirectHost,
    onMutate: () => setActionError(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['redirect-hosts'] });
    },
    onError: (err) => setActionError({ title: t('common:messages.deleteFailed'), detail: (err as Error).message }),
  });

  // The switch moves at once and is busy until the server answers; a refusal
  // puts it back and says why.
  const listKey = ['redirect-hosts', page, perPage];
  type ListPage = Awaited<ReturnType<typeof getRedirectHosts>>;
  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => updateRedirectHost(id, { enabled }),
    onMutate: async ({ id, enabled }) => {
      setActionError(null);
      await queryClient.cancelQueries({ queryKey: listKey });
      const previous = queryClient.getQueryData<ListPage>(listKey);
      queryClient.setQueryData<ListPage>(listKey, (old) =>
        old && { ...old, data: old.data.map((h) => (h.id === id ? { ...h, enabled } : h)) },
      );
      return { previous };
    },
    onError: (err, _vars, context) => {
      if (context?.previous) queryClient.setQueryData(listKey, context.previous);
      setActionError({ title: t('common:messages.updateFailed'), detail: (err as Error).message });
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['redirect-hosts'] }),
  });
  const toggleHost = toggleMutation.mutate;
  const handleToggle = useCallback(
    (host: RedirectHost) => toggleHost({ id: host.id, enabled: !host.enabled }),
    [toggleHost],
  );
  const togglingId = toggleMutation.isPending ? toggleMutation.variables?.id : undefined;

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
  if (isLoading || pastEnd) {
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
      <List
        as="ul"
        aria-label={t('list.title')}
        aria-busy={isPlaceholderData || undefined}
        className={cx('transition-opacity duration-150 ease-out', isPlaceholderData && 'opacity-60')}
      >
        {hosts.map((host) => (
          <RedirectHostRow
            key={host.id}
            host={host}
            canWrite={canWrite}
            canDelete={canDelete}
            deleting={deleteMutation.isPending}
            toggling={togglingId === host.id}
            onEdit={handleEdit}
            onDelete={handleDelete}
            onToggle={handleToggle}
          />
        ))}
      </List>
    );
  }

  return (
    <div className="@container flex flex-col gap-4">
      <PageHeader title={t('list.title')} count={data ? data.total : undefined} actions={addButton} />

      {actionError && (
        <ErrorBanner title={actionError.title} detail={actionError.detail} onDismiss={() => setActionError(null)} />
      )}

      {body}

      {data && !error && !pastEnd && (
        <RedirectHostPager
          page={page}
          perPage={perPage}
          total={data.total}
          onPageChange={(next) => setPaging(next, perPage)}
          onPerPageChange={(next) => setPaging(1, next)}
        />
      )}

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
