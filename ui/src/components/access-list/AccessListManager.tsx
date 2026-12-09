import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { confirmAccessListDNS, deleteAccessList, getAllAccessLists } from '../../api/access';
import { ApiError, isNginxReloadRefusal } from '../../api/client';
import type { AccessList } from '../../types/access';
import type { ProxyHost } from '../../types/proxy-host';
import { ALL_PROXY_HOSTS_KEY, fetchAllProxyHosts } from '../waf-settings/allProxyHosts';
import { usePermissions } from '../../hooks/usePermissions';
import { usePageVisibility } from '../../hooks/usePageVisibility';
import { DnsConfirmDialog } from '../common/dns/DnsConfirmDialog';
import { dnsNeedsPolling } from '../common/dns/dnsName';
import {
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  IconAccess,
  IconButton,
  IconPlus,
  IconSearch,
  IconX,
  List,
  Notice,
  PageHeader,
  SearchInput,
  useConfirm,
} from '../ui';
import { AccessListCard, AccessListSkeleton, HostNames } from './AccessListCard';
import { AccessListForm } from './AccessListForm';
import { itemKind } from './accessListItems';
import type { AccessListSaved } from './useAccessListForm';

interface ResultNotice {
  tone: 'warning' | 'danger';
  text: string;
  details?: string;
}

const POLL_MS = 10000;

/** A host's name in the "used by" lines: its first domain. */
const hostName = (host: ProxyHost) => host.domain_names?.[0] || host.id;

/** A list matches when its name or one of its entries (address or note) contains the text. */
function matchesSearch(list: AccessList, needle: string): boolean {
  if (list.name.toLowerCase().includes(needle)) return true;
  return (list.items ?? []).some(
    (item) => item.address.toLowerCase().includes(needle) || !!item.description?.toLowerCase().includes(needle),
  );
}

export default function AccessListManager() {
  const { t } = useTranslation(['accessControl', 'common']);
  const confirm = useConfirm();
  // Hiding is a convenience; the API refuses writes without access:write.
  const { can, isLoading: permissionsLoading } = usePermissions();
  const canWrite = can('access:write');
  // Which hosts use each list. Only for a role that may read hosts; without
  // that the cards and the delete question say nothing about hosts, as before.
  const canReadHosts = !permissionsLoading && can('proxy:read');
  const queryClient = useQueryClient();
  const isVisible = usePageVisibility();
  const [showForm, setShowForm] = useState(false);
  const [editingList, setEditingList] = useState<AccessList | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<{ listId: string; hostname: string } | null>(null);
  const [notice, setNotice] = useState<ResultNotice | null>(null);
  // The page holds every list, so the search filters what it has; a refetch
  // (the DNS poll, a save) keeps the text and filters the new answer.
  const [search, setSearch] = useState('');

  // The host form reads the same lists under its own key (useProxyHostFormState).
  const invalidateLists = () => {
    queryClient.invalidateQueries({ queryKey: ['access-lists'] });
    queryClient.invalidateQueries({ queryKey: ['accessLists'] });
  };

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['access-lists'],
    queryFn: getAllAccessLists,
    // Poll only while a domain waits for its first answer, an addition waits
    // for nginx, or a removal has not reached nginx — and only on a visible tab.
    refetchInterval: (query) => {
      if (!isVisible) return false;
      const lists = query.state.data ?? [];
      return dnsNeedsPolling(lists.flatMap((list) => (list.items ?? []).map((item) => item.dns))) ? POLL_MS : false;
    },
  });

  const { data: allHosts } = useQuery({
    queryKey: ALL_PROXY_HOSTS_KEY,
    queryFn: fetchAllProxyHosts,
    enabled: canReadHosts,
  });
  // List id → names of the hosts using it, sorted. Undefined while unknown.
  const hostsByList = useMemo(() => {
    if (!canReadHosts || !allHosts) return undefined;
    const byList = new Map<string, string[]>();
    for (const host of allHosts) {
      if (!host.access_list_id) continue;
      const names = byList.get(host.access_list_id) ?? [];
      names.push(hostName(host));
      byList.set(host.access_list_id, names);
    }
    for (const names of byList.values()) names.sort((a, b) => a.localeCompare(b));
    return byList;
  }, [allHosts, canReadHosts]);
  const usedBy = (id: string) => (hostsByList ? (hostsByList.get(id) ?? []) : undefined);

  // A 409 nginx_reload_rejected means the change is saved but the running nginx
  // refused it: say so in amber with nginx's own line, and show the saved state.
  const refusalNotice = (key: string, err: ApiError): ResultNotice => ({ tone: 'warning', text: t(key), details: err.details });

  const deleteMutation = useMutation({
    mutationFn: deleteAccessList,
    onSuccess: () => invalidateLists(),
    onError: (err) => {
      invalidateLists();
      setNotice(
        isNginxReloadRefusal(err)
          ? refusalNotice('messages.reloadRejectedDelete', err)
          : { tone: 'danger', text: t('messages.deleteError'), details: err instanceof Error ? err.message : undefined },
      );
    },
  });

  const handleDelete = async (list: AccessList) => {
    const hosts = usedBy(list.id);
    const ok = await confirm({
      title: list.name ? t('messages.deleteConfirmNamed', { name: list.name }) : t('messages.deleteConfirm'),
      // Names the hosts that open up, when the role may read hosts.
      description: hosts ? (
        <>
          <p>{t('messages.deleteWarning')}</p>
          {hosts.length > 0 ? (
            <div className="mt-3 flex flex-col gap-1.5">
              <p className="font-semibold text-fg">{t('messages.deleteUsedBy', { count: hosts.length })}</p>
              <HostNames names={hosts} className="max-h-40" chip="bg-chip" />
            </div>
          ) : (
            <p className="mt-2">{t('messages.deleteUnused')}</p>
          )}
        </>
      ) : (
        t('messages.deleteWarning')
      ),
      confirmLabel: t('actions.delete'),
      tone: 'danger',
    });
    if (ok) {
      setNotice(null);
      deleteMutation.mutate(list.id);
    }
  };

  const handleEdit = (list: AccessList) => {
    setEditingList(list);
    setShowForm(true);
  };

  const handleFormClose = () => {
    setShowForm(false);
    setEditingList(null);
  };

  const handleSaved = ({ refusal }: AccessListSaved) => {
    handleFormClose();
    invalidateLists();
    setNotice(refusal ? refusalNotice('messages.reloadRejectedSave', refusal) : null);
  };

  const lists = data ?? [];
  const needle = search.trim().toLowerCase();
  const shownLists = useMemo(() => {
    const all = data ?? [];
    return needle ? all.filter((list) => matchesSearch(list, needle)) : all;
  }, [data, needle]);
  const target = confirming;
  const confirmStatus = target
    ? lists
        .find((list) => list.id === target.listId)
        ?.items?.find((item) => itemKind(item) === 'hostname' && item.address === target.hostname)?.dns ?? null
    : null;

  const openNew = () => setShowForm(true);

  // The header stays put while the lists load or fail; only the body changes.
  // Only a first load that failed replaces the lists. A background refetch that
  // fails (the poll, a tab shown again) keeps the lists it had and says so
  // above them, so an open editor or "Allow again" dialog stays as it is.
  let body;
  if (isLoading) {
    body = <AccessListSkeleton />;
  } else if (error && !data) {
    body = <ErrorBanner title={t('messages.loadError')} detail={(error as Error).message} onRetry={() => refetch()} />;
  } else if (lists.length > 0 && shownLists.length === 0) {
    body = (
      <Card padding="none">
        <EmptyState
          icon={<IconSearch />}
          title={t('list.noResults')}
          description={t('list.noResultsDescription', { query: search.trim() })}
          action={<Button onClick={() => setSearch('')}>{t('list.clearSearch')}</Button>}
        />
      </Card>
    );
  } else if (lists.length === 0) {
    body = (
      <Card padding="none">
        <EmptyState
          icon={<IconAccess />}
          title={t('list.empty')}
          action={
            canWrite && (
              <Button leadingIcon={<IconPlus />} onClick={openNew}>
                {t('actions.add')}
              </Button>
            )
          }
        />
      </Card>
    );
  } else {
    body = (
      <List as="ul" aria-label={t('list.title')}>
        {shownLists.map((list) => (
          <AccessListCard
            key={list.id}
            list={list}
            isOpen={expandedId === list.id}
            onToggle={() => setExpandedId(expandedId === list.id ? null : list.id)}
            onEdit={() => handleEdit(list)}
            onDelete={() => handleDelete(list)}
            usedBy={usedBy(list.id)}
            deleting={deleteMutation.isPending}
            canWrite={canWrite}
            onConfirmDns={(hostname) => setConfirming({ listId: list.id, hostname })}
          />
        ))}
      </List>
    );
  }

  return (
    <div className="@container flex flex-col gap-4">
      <PageHeader
        title={t('list.title')}
        count={data ? shownLists.length : undefined}
        actions={
          <>
            <SearchInput
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onClear={() => setSearch('')}
              clearLabel={t('list.clearSearch')}
              aria-label={t('list.search')}
              placeholder={t('list.search')}
              className="w-full @xl:w-60"
            />
            {canWrite && (
              <Button variant="primary" leadingIcon={<IconPlus />} onClick={openNew}>
                {t('actions.add')}
              </Button>
            )}
          </>
        }
      />

      {error && data && (
        <Notice
          role="alert"
          tone="danger"
          data-testid="access-lists-refresh-error"
          action={
            <Button size="sm" onClick={() => refetch()}>
              {t('common:buttons.retry')}
            </Button>
          }
        >
          {t('messages.loadError')}
        </Notice>
      )}

      {notice && (
        <Notice
          role="status"
          tone={notice.tone}
          action={
            <IconButton
              variant="ghost"
              size="sm"
              icon={<IconX />}
              aria-label={t('common:buttons.close')}
              title={t('common:buttons.close')}
              onClick={() => setNotice(null)}
            />
          }
        >
          <p>{notice.text}</p>
          {notice.details && <p className="mt-1 font-mono text-caption break-all">{notice.details}</p>}
        </Notice>
      )}

      {body}

      {showForm && <AccessListForm accessList={editingList} onClose={handleFormClose} onSaved={handleSaved} />}

      {target && confirmStatus && (
        <DnsConfirmDialog
          key={`${target.listId}/${target.hostname}`}
          status={confirmStatus}
          onSubmit={(req) => confirmAccessListDNS(target.listId, req)}
          onRefetch={() => void refetch()}
          onFinished={(refusal) => {
            setConfirming(null);
            invalidateLists();
            setNotice(refusal ? refusalNotice('messages.reloadRejectedConfirm', refusal) : null);
          }}
          onClose={() => setConfirming(null)}
        />
      )}
    </div>
  );
}
