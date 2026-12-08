import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import type { AuthProvider } from '../types/auth-provider';
import { getAllAuthProviders, deleteAuthProvider } from '../api/auth-provider';
import type { ProxyHost } from '../types/proxy-host';
import { fetchAllProxyHosts } from './waf-settings/allProxyHosts';
import { usePermissions } from '../hooks/usePermissions';
import { AuthProviderForm } from './auth-provider/AuthProviderForm';
import { AuthProviderRow, AuthProviderSkeleton } from './auth-provider/AuthProviderRow';
import { Button, Card, EmptyState, ErrorBanner, IconLock, IconPlus, List, Notice, PageHeader, useConfirm } from './ui';

export default function AuthProviderManager() {
  const { t } = useTranslation(['authProvider', 'common']);
  const queryClient = useQueryClient();
  const confirm = useConfirm();
  const { can, isLoading: permsLoading } = usePermissions();
  const canWrite = can('authprovider:write');
  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<AuthProvider | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['auth-providers'],
    queryFn: getAllAuthProviders,
    refetchInterval: 30000, // keep the container-reconcile health badge fresh (#181)
  });

  // Every proxy host (the API pages at most 100), grouped client-side by
  // auth_provider_id for the applied-host counts, the delete warning and the
  // attach list. A role without proxy:read does not ask.
  const { data: hostsData } = useQuery({
    queryKey: ['proxy-hosts', 'for-auth-providers'],
    queryFn: fetchAllProxyHosts,
    enabled: !permsLoading && can('proxy:read'),
  });
  const allHosts: ProxyHost[] = hostsData ?? [];

  const deleteMutation = useMutation({
    mutationFn: deleteAuthProvider,
    onMutate: () => setActionError(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['auth-providers'] });
      // Dependent hosts were detached (FK SET NULL) and their configs regenerated —
      // refresh the proxy-host views so they reflect the lost protection. (#181)
      queryClient.invalidateQueries({ queryKey: ['proxy-hosts'] });
    },
    onError: (err: unknown) => setActionError(err instanceof Error ? err.message : t('common:messages.deleteFailed')),
  });

  const handleDelete = async (provider: AuthProvider) => {
    // Say up front how many hosts lose ForwardAuth protection.
    const affected = allHosts.filter((h) => h.auth_provider_id === provider.id).length;
    const ok = await confirm({
      title: provider.name ? t('messages.deleteConfirmNamed', { name: provider.name }) : t('messages.deleteConfirm'),
      description: affected > 0 ? t('messages.deleteHostsWarning', { count: affected }) : t('messages.deleteWarning'),
      confirmLabel: t('actions.delete'),
      tone: 'danger',
    });
    if (ok) deleteMutation.mutate(provider.id);
  };

  const openNew = () => {
    setEditing(null);
    setShowForm(true);
  };

  const handleEdit = (provider: AuthProvider) => {
    setEditing(provider);
    setShowForm(true);
  };

  const handleClose = () => {
    setShowForm(false);
    setEditing(null);
  };

  const handleSuccess = () => {
    handleClose();
    queryClient.invalidateQueries({ queryKey: ['auth-providers'] });
  };

  const providers = data ?? [];
  const noPermission = canWrite ? undefined : t('common:noPermission');

  // The header and the how-to stay put while the providers load or fail; only the body changes.
  let body;
  if (isLoading) {
    body = <AuthProviderSkeleton />;
  } else if (error) {
    body = <ErrorBanner title={t('messages.loadError')} detail={(error as Error).message} onRetry={() => refetch()} />;
  } else if (providers.length === 0) {
    body = (
      <Card padding="none">
        <EmptyState
          icon={<IconLock />}
          title={t('list.empty')}
          action={
            <Button leadingIcon={<IconPlus />} onClick={openNew} disabled={!canWrite} title={noPermission}>
              {t('actions.add')}
            </Button>
          }
        />
      </Card>
    );
  } else {
    body = (
      <List as="ul" aria-label={t('list.title')}>
        {providers.map((provider) => (
          <AuthProviderRow
            key={provider.id}
            provider={provider}
            hosts={allHosts}
            isOpen={expandedId === provider.id}
            onToggle={() => setExpandedId(expandedId === provider.id ? null : provider.id)}
            onEdit={() => handleEdit(provider)}
            onDelete={() => handleDelete(provider)}
            deleting={deleteMutation.isPending}
            canWrite={canWrite}
          />
        ))}
      </List>
    );
  }

  return (
    <div className="@container flex flex-col gap-4">
      <PageHeader
        title={t('title')}
        count={data ? providers.length : undefined}
        actions={
          <Button variant="primary" leadingIcon={<IconPlus />} onClick={openNew} disabled={!canWrite} title={noPermission}>
            {t('actions.add')}
          </Button>
        }
      />

      <Notice tone="info">
        <p className="font-semibold">{t('usage.title')}</p>
        <ol className="mt-1 list-inside list-decimal space-y-0.5">
          <li>{t('usage.step1')}</li>
          <li>{t('usage.step2')}</li>
        </ol>
        <p className="mt-1.5 text-caption">{t('usage.note')}</p>
      </Notice>

      {actionError && (
        <ErrorBanner title={t('common:messages.deleteFailed')} detail={actionError} onDismiss={() => setActionError(null)} />
      )}

      {body}

      {showForm && <AuthProviderForm provider={editing} onClose={handleClose} onSuccess={handleSuccess} />}
    </div>
  );
}
