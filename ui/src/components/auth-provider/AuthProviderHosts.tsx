import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { updateProxyHost } from '../../api/proxy-hosts';
import { usePermissions } from '../../hooks/usePermissions';
import type { ProxyHost } from '../../types/proxy-host';
import { Button, IconButton, IconX, Notice, Select } from '../ui';

interface AuthProviderHostsProps {
  providerId: string;
  /** All proxy hosts (the panel filters applied vs attachable client-side). */
  hosts: ProxyHost[];
}

/**
 * Expanded panel under an auth provider row: lists the hosts using this provider
 * (with a detach action) and a dropdown to attach a compatible unapplied host.
 * Attach/detach is a partial PUT to /proxy-hosts/:id, so it needs proxy:write;
 * the server runs the mutual-exclusion validation (returns 409 for
 * challenge/custom-location/stream), surfaced inline.
 */
export function AuthProviderHosts({ providerId, hosts }: AuthProviderHostsProps) {
  const { t } = useTranslation(['authProvider', 'common']);
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const canChange = can('proxy:write');
  const noPermission = canChange ? undefined : t('common:noPermission');
  const [selectedHostId, setSelectedHostId] = useState('');
  const [error, setError] = useState('');

  const applied = hosts.filter((h) => h.auth_provider_id === providerId);
  // "미적용" = no provider, and HTTP (auth_request is invalid for stream proxies).
  const attachable = hosts.filter((h) => !h.auth_provider_id && h.proxy_type !== 'stream');

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['proxy-hosts', 'for-auth-providers'] });
    queryClient.invalidateQueries({ queryKey: ['auth-providers'] });
  };

  const attachMutation = useMutation({
    mutationFn: (hostId: string) => updateProxyHost(hostId, { auth_provider_id: providerId }),
    onSuccess: () => {
      setSelectedHostId('');
      setError('');
      refresh();
    },
    onError: (e: unknown) => setError(e instanceof Error ? e.message : t('hosts.attachError')),
  });

  const detachMutation = useMutation({
    mutationFn: (hostId: string) => updateProxyHost(hostId, { auth_provider_id: '' }),
    onSuccess: () => {
      setError('');
      refresh();
    },
    onError: (e: unknown) => setError(e instanceof Error ? e.message : t('hosts.detachError')),
  });

  const busy = attachMutation.isPending || detachMutation.isPending;

  return (
    <div className="mx-2.5 mt-0.5 mb-2.5 flex flex-col gap-4 rounded-control bg-well p-4">
      {error && (
        <Notice role="alert" tone="danger">
          {error}
        </Notice>
      )}

      <div className="flex flex-col gap-2">
        <h3 className="text-label text-fg-muted">
          {t('hosts.applied')} · <span className="tabular-nums">{applied.length}</span>
        </h3>
        {applied.length === 0 ? (
          <p className="text-sm text-fg-subtle">{t('hosts.noneApplied')}</p>
        ) : (
          // Every host is listed now (#100+ on a large install): the chips scroll in their own box.
          <ul className="-m-0.5 flex max-h-60 flex-wrap gap-2 overflow-y-auto p-0.5">
            {applied.map((h) => {
              const domains = h.domain_names.join(', ');
              return (
                <li
                  key={h.id}
                  className="inline-flex max-w-full min-w-0 items-center gap-1 rounded-control bg-surface py-1 ps-3 pe-1"
                >
                  <span title={domains} className="truncate font-mono text-sm text-fg">
                    {domains}
                  </span>
                  <IconButton
                    variant="ghost"
                    size="sm"
                    icon={<IconX />}
                    aria-label={`${t('hosts.detach')}: ${domains}`}
                    title={noPermission ?? t('hosts.detach')}
                    onClick={() => detachMutation.mutate(h.id)}
                    disabled={busy || !canChange}
                  />
                </li>
              );
            })}
          </ul>
        )}
      </div>

      <div className="flex flex-col gap-2">
        <h3 className="text-label text-fg-muted">{t('hosts.attachTitle')}</h3>
        {attachable.length === 0 ? (
          <p className="text-sm text-fg-subtle">{t('hosts.noAttachable')}</p>
        ) : (
          <div className="flex items-center gap-2">
            <Select
              value={selectedHostId}
              onChange={(e) => setSelectedHostId(e.target.value)}
              aria-label={t('hosts.attachTitle')}
              disabled={!canChange}
              title={noPermission}
              className="min-w-0 flex-1"
            >
              <option value="">{t('hosts.selectHost')}</option>
              {attachable.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.domain_names.join(', ')}
                </option>
              ))}
            </Select>
            <Button
              onClick={() => selectedHostId && attachMutation.mutate(selectedHostId)}
              disabled={!selectedHostId || busy || !canChange}
              loading={attachMutation.isPending}
              title={noPermission}
            >
              {t('hosts.attach')}
            </Button>
          </div>
        )}
        <p className="text-caption text-fg-subtle">{t('hosts.attachHint')}</p>
      </div>
    </div>
  );
}

export default AuthProviderHosts;
