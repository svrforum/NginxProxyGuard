import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import {
  getAPITokens,
  createAPIToken,
  updateAPIToken,
  revokeAPIToken,
  deleteAPIToken,
  getPermissions,
  APIToken,
  CreateAPITokenRequest,
  UpdateAPITokenRequest,
} from '../api/api-tokens';
import { TokenList } from './api-token/TokenList';
import { TokenCreateForm } from './api-token/TokenCreateForm';
import { CreatedTokenPanel, TokenUsageNote } from './api-token/TokenCreatedPanel';
import { initialFormData, type TokenFormData } from './api-token/types';
import { ErrorBanner } from './proxy-host-list/ErrorBanner';
import { usePermissions } from '../hooks/usePermissions';
import { ResultNotice } from './settings/ResultNotice';
import { useActionResult } from './settings/useActionResult';
import { Button, IconExternalLink, IconPlus, Notice, Spinner, useConfirm } from './ui';

export default function APITokenManager() {
  const { t } = useTranslation(['settings', 'common']);
  const queryClient = useQueryClient();
  const confirm = useConfirm();
  const { can } = usePermissions();
  // The account dialog shows this tab to everyone; the token API needs apitoken:*.
  const canRead = can('apitoken:read');
  const canWrite = can('apitoken:write');
  const [result, setResult, clearResult] = useActionResult();
  const [createError, setCreateError] = useState<string | null>(null);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [formData, setFormData] = useState<TokenFormData>(initialFormData);
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [selectedGroup, setSelectedGroup] = useState<string | null>(null);
  const [editingToken, setEditingToken] = useState<string | null>(null);
  const [editData, setEditData] = useState<Partial<TokenFormData>>({});
  const [editSelectedGroup, setEditSelectedGroup] = useState<string | null>(null);

  const { data: tokens = [], isLoading, error: loadError, refetch } = useQuery({
    queryKey: ['api-tokens'],
    queryFn: () => getAPITokens(),
    enabled: canRead,
  });

  const { data: permissionsData } = useQuery({
    queryKey: ['api-permissions'],
    queryFn: getPermissions,
    enabled: canRead,
  });

  const createMutation = useMutation({
    mutationFn: createAPIToken,
    onMutate: () => setCreateError(null),
    onError: (error: Error) => setCreateError(t('apiTokens.messages.createFailed', { error: error.message })),
    onSuccess: (data) => {
      setCreatedToken(data.token);
      queryClient.invalidateQueries({ queryKey: ['api-tokens'] });
      setFormData(initialFormData);
      setSelectedGroup(null);
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: UpdateAPITokenRequest }) => updateAPIToken(id, data),
    onMutate: () => {
      setUpdateError(null);
      clearResult();
    },
    onSuccess: (token) => {
      queryClient.invalidateQueries({ queryKey: ['api-tokens'] });
      setEditingToken(null);
      setEditData({});
      setResult({ type: 'success', text: t('apiTokens.messages.updated', { name: token.name }) });
    },
    onError: (error: Error) => setUpdateError(t('apiTokens.messages.updateFailed', { error: error.message })),
  });

  const revokeMutation = useMutation({
    mutationFn: (token: APIToken) => revokeAPIToken(token.id),
    onMutate: clearResult,
    onSuccess: (_, token) => {
      queryClient.invalidateQueries({ queryKey: ['api-tokens'] });
      setResult({ type: 'success', text: t('apiTokens.messages.revoked', { name: token.name }) });
    },
    onError: (error: Error) => setResult({ type: 'error', text: t('apiTokens.messages.revokeFailed', { error: error.message }) }),
  });

  const deleteMutation = useMutation({
    mutationFn: (token: APIToken) => deleteAPIToken(token.id),
    onMutate: clearResult,
    onSuccess: (_, token) => {
      queryClient.invalidateQueries({ queryKey: ['api-tokens'] });
      setResult({ type: 'success', text: t('apiTokens.messages.deleted', { name: token.name }) });
    },
    onError: (error: Error) => setResult({ type: 'error', text: t('apiTokens.messages.deleteFailed', { error: error.message }) }),
  });

  const handleRevoke = async (token: APIToken) => {
    const ok = await confirm({
      title: t('apiTokens.confirm.revokeTitle', { name: token.name }),
      description: t('apiTokens.confirm.revokeBody'),
      confirmLabel: t('apiTokens.buttons.revoke'),
      tone: 'danger',
    });
    if (ok) revokeMutation.mutate(token);
  };

  const handleDelete = async (token: APIToken) => {
    const ok = await confirm({
      title: t('apiTokens.confirm.deleteTitle', { name: token.name }),
      description: t('apiTokens.confirm.deleteBody'),
      confirmLabel: t('apiTokens.buttons.delete'),
      tone: 'danger',
    });
    if (ok) deleteMutation.mutate(token);
  };

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault();
    const req: CreateAPITokenRequest = {
      name: formData.name,
      permissions: formData.permissions,
    };
    if (formData.allowed_ips.trim()) {
      req.allowed_ips = formData.allowed_ips.split(',').map((ip) => ip.trim());
    }
    if (formData.rate_limit) {
      req.rate_limit = parseInt(formData.rate_limit, 10);
    }
    if (formData.expires_in && formData.expires_in !== 'never') {
      req.expires_in = formData.expires_in;
    }
    createMutation.mutate(req);
  };

  const startEditing = (token: APIToken) => {
    setUpdateError(null);
    setEditingToken(token.id);
    setEditData({
      name: token.name,
      permissions: token.permissions,
      allowed_ips: token.allowed_ips?.join(', ') ?? '',
      rate_limit: token.rate_limit?.toString() ?? '',
    });
    setEditSelectedGroup(null);
  };

  const cancelEditing = () => {
    setEditingToken(null);
    setEditData({});
    setEditSelectedGroup(null);
  };

  const handleUpdate = (id: string) => {
    const updateData: UpdateAPITokenRequest = {};
    if (editData.name) updateData.name = editData.name;
    if (editData.permissions && editData.permissions.length > 0) {
      updateData.permissions = editData.permissions;
    }
    if (editData.allowed_ips !== undefined) {
      const trimmed = editData.allowed_ips.trim();
      updateData.allowed_ips = trimmed
        ? trimmed.split(',').map((ip) => ip.trim()).filter(ip => ip)
        : [];
    }
    if (editData.rate_limit) {
      updateData.rate_limit = parseInt(editData.rate_limit, 10);
    }
    updateMutation.mutate({ id, data: updateData });
  };

  if (!canRead) {
    return <Notice>{t('common:noPermission')}</Notice>;
  }

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center">
        <Spinner size={28} label={t('apiTokens.title')} />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="min-w-0 flex-1 basis-64 text-body text-fg-muted">
          {t('apiTokens.subtitle')}{' '}
          <a
            href="/api/docs"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 font-medium text-accent hover:underline"
          >
            {t('apiTokens.apiDocs')}
            <IconExternalLink size={14} />
          </a>
        </p>
        {!showCreateForm && (
          <Button
            variant="primary"
            leadingIcon={<IconPlus />}
            onClick={() => {
              setCreateError(null);
              setShowCreateForm(true);
            }}
            disabled={!canWrite}
            title={canWrite ? undefined : t('common:noPermission')}
          >
            {t('apiTokens.createToken')}
          </Button>
        )}
      </div>

      <ResultNotice result={result} onDismiss={clearResult} />

      {/* Shown once, right after creation */}
      {createdToken && (
        <CreatedTokenPanel
          token={createdToken}
          onClose={() => {
            setCreatedToken(null);
            setShowCreateForm(false);
          }}
        />
      )}

      {/* Create Form */}
      {showCreateForm && !createdToken && (
        <TokenCreateForm
          formData={formData}
          setFormData={setFormData}
          permissionsData={permissionsData}
          selectedGroup={selectedGroup}
          setSelectedGroup={setSelectedGroup}
          isPending={createMutation.isPending}
          error={createError}
          onSubmit={handleCreate}
          onCancel={() => {
            setShowCreateForm(false);
            setFormData(initialFormData);
            setSelectedGroup(null);
          }}
        />
      )}

      {/* Token List */}
      {loadError ? (
        <ErrorBanner
          title={t('apiTokens.messages.loadFailed')}
          detail={loadError instanceof Error ? loadError.message : undefined}
          onRetry={() => refetch()}
        />
      ) : (
        <TokenList
          tokens={tokens}
          permissionsData={permissionsData}
          editingToken={editingToken}
          editData={editData}
          setEditData={setEditData}
          editSelectedGroup={editSelectedGroup}
          setEditSelectedGroup={setEditSelectedGroup}
          updatePending={updateMutation.isPending}
          updateError={updateError}
          onStartEdit={startEditing}
          onCancelEdit={cancelEditing}
          onUpdate={handleUpdate}
          onRevoke={handleRevoke}
          onDelete={handleDelete}
          canWrite={canWrite}
        />
      )}

      {/* Usage Note */}
      <TokenUsageNote />
    </div>
  );
}
