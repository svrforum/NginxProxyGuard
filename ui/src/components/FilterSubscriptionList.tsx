import { useState, useMemo } from 'react';
import { useQuery, useMutation, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import {
  fetchFilterSubscriptions,
  fetchFilterSubscription,
  createFilterSubscription,
  updateFilterSubscription,
  deleteFilterSubscription,
  refreshFilterSubscription,
  addEntryExclusion,
  removeEntryExclusion,
} from '../api/filter-subscriptions';
import type {
  FilterSubscription,
  CreateFilterSubscriptionRequest,
} from '../types/filter-subscription';
import { TypeBadge, StatusBadge, EntriesPanel } from './filter-subscription/SubscriptionTable';
import { PRESET_LISTS, getRelativeTime } from './filter-subscription/presets';
import { AddSubscriptionModal, SettingsModal } from './filter-subscription/SubscriptionForm';
import { HowItWorks, PresetList } from './filter-subscription/SubscriptionActions';
import { ErrorBanner } from './proxy-host-list/ErrorBanner';
import { DATE_TIME, formatDateTime } from '../utils/dateTime';
import {
  Button,
  Card,
  EmptyState,
  IconButton,
  IconEdit,
  IconMore,
  IconPlus,
  IconShield,
  IconTrash,
  Menu,
  MenuItem,
  PageHeader,
  Pagination,
  SearchInput,
  Skeleton,
  Switch,
  useConfirm,
} from './ui';
import { usePermissions } from '../hooks/usePermissions';

const PER_PAGE = 50;

export default function FilterSubscriptionList() {
  const { t, i18n } = useTranslation(['filterSubscription', 'proxyHost', 'common']);
  const queryClient = useQueryClient();
  const confirm = useConfirm();
  // A role without waf:write reads the subscriptions and their entries; every
  // control that would be refused is disabled with the reason. (#222)
  const canWrite = usePermissions().can('waf:write');
  const noPermission = canWrite ? undefined : t('common:noPermission');
  const [page, setPage] = useState(1);
  const [showAddModal, setShowAddModal] = useState(false);
  const [settingsTarget, setSettingsTarget] = useState<FilterSubscription | null>(null);
  const [expandedSub, setExpandedSub] = useState<string | null>(null);
  const [entrySearch, setEntrySearch] = useState('');
  const [showHowItWorks, setShowHowItWorks] = useState(false);
  // Failures of the row actions used to vanish without a word.
  const [actionError, setActionError] = useState<string | null>(null);
  const failed = (err: unknown) => setActionError(err instanceof Error ? err.message : String(err));

  // Add URL form state
  const [addUrl, setAddUrl] = useState('');
  const [addName, setAddName] = useState('');
  const [addRefreshType, setAddRefreshType] = useState('interval');
  const [addRefreshValue, setAddRefreshValue] = useState('24h');

  // Every subscription, a page at a time (the screen used to show the first 50 only).
  const { data: subsData, isLoading: subsLoading, error: subsError, refetch } = useQuery({
    queryKey: ['filterSubscriptions', page],
    queryFn: () => fetchFilterSubscriptions(page, PER_PAGE),
    placeholderData: keepPreviousData,
  });

  const { data: expandedSubDetail, isLoading: detailLoading } = useQuery({
    queryKey: ['filterSubscriptionDetail', expandedSub],
    queryFn: () => fetchFilterSubscription(expandedSub!),
    enabled: !!expandedSub,
  });

  const createMutation = useMutation({
    mutationFn: createFilterSubscription,
    onMutate: () => setActionError(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['filterSubscriptions'] });
      setShowAddModal(false);
      setAddUrl('');
      setAddName('');
    },
    // From the dialog the error shows inside it; from a preset, here.
    onError: (err) => {
      if (!showAddModal) failed(err);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: deleteFilterSubscription,
    onMutate: () => setActionError(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['filterSubscriptions'] });
    },
    onError: failed,
  });

  const refreshMutation = useMutation({
    mutationFn: refreshFilterSubscription,
    onMutate: () => setActionError(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['filterSubscriptions'] });
      queryClient.invalidateQueries({ queryKey: ['filterSubscriptionDetail'] });
    },
    onError: failed,
  });

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      updateFilterSubscription(id, { enabled }),
    onMutate: () => setActionError(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['filterSubscriptions'] });
    },
    onError: failed,
  });

  const entryExclusionMutation = useMutation({
    mutationFn: ({ subscriptionId, value, excluded }: { subscriptionId: string; value: string; excluded: boolean }) =>
      excluded ? removeEntryExclusion(subscriptionId, value) : addEntryExclusion(subscriptionId, value),
    onMutate: () => setActionError(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['filterSubscriptionDetail'] });
    },
    onError: failed,
  });

  const entryExclusionSet = useMemo(() => {
    if (!expandedSubDetail?.entry_exclusions) return new Set<string>();
    return new Set(expandedSubDetail.entry_exclusions.map(e => e.value));
  }, [expandedSubDetail]);

  const subs = useMemo(() => subsData?.data || [], [subsData]);
  const total = subsData?.total ?? 0;
  const totalPages = Math.max(1, subsData?.total_pages ?? Math.ceil(total / PER_PAGE));
  const subscribedUrls = useMemo(() => new Set(subs.map(s => s.url)), [subs]);

  // Available presets (not yet subscribed)
  const availablePresets = PRESET_LISTS.filter(p => !subscribedUrls.has(p.url));

  const handleCreate = () => {
    if (!addUrl.trim()) return;
    const data: CreateFilterSubscriptionRequest = { url: addUrl.trim(), refresh_type: addRefreshType, refresh_value: addRefreshValue };
    if (addName.trim()) data.name = addName.trim();
    createMutation.mutate(data);
  };

  const handlePresetAdd = (preset: (typeof PRESET_LISTS)[number]) => {
    createMutation.mutate({
      url: preset.url,
      name: preset.name,
      type: preset.type,
      refresh_type: 'interval',
      refresh_value: '24h',
    });
  };

  const handleDelete = async (sub: FilterSubscription) => {
    const ok = await confirm({
      title: t('actions.deleteConfirmTitle', { name: sub.name }),
      description: t('actions.deleteConfirmDescription'),
      confirmLabel: t('common:buttons.delete'),
      tone: 'danger',
    });
    if (ok) deleteMutation.mutate(sub.id);
  };

  const toggleSubExpand = (id: string) => {
    setExpandedSub(expandedSub === id ? null : id);
    setEntrySearch('');
  };

  const openAddModal = () => {
    createMutation.reset();
    setShowAddModal(true);
  };

  const refreshLabel = (sub: FilterSubscription) => {
    if (sub.refresh_type === 'interval') return t(`form.intervals.${sub.refresh_value}`, { defaultValue: sub.refresh_value });
    return `${t(`form.refreshTypes.${sub.refresh_type}`, { defaultValue: sub.refresh_type })} ${sub.refresh_value}`;
  };

  let list;
  if (subsLoading) {
    list = (
      <Card padding="none" className="flex flex-col gap-3 p-5" aria-hidden="true">
        {Array.from({ length: 3 }, (_, i) => (
          <Skeleton key={i} className="h-12 w-full" />
        ))}
      </Card>
    );
  } else if (subsError) {
    list = <ErrorBanner title={t('common:messages.loadingError')} detail={(subsError as Error).message} onRetry={() => refetch()} />;
  } else if (subs.length === 0) {
    list = (
      <Card padding="none">
        <EmptyState
          icon={<IconShield />}
          title={t('list.empty')}
          action={
            <Button leadingIcon={<IconPlus />} onClick={openAddModal} disabled={!canWrite} title={noPermission}>
              {t('list.addUrl')}
            </Button>
          }
        />
      </Card>
    );
  } else {
    list = (
      <Card padding="none" className="p-2">
        <ul className="flex flex-col divide-y divide-subtle">
          {subs.map(sub => {
            const isExpanded = expandedSub === sub.id;
            const limited = (sub.source_entry_count ?? 0) > sub.entry_count;
            const refreshing = refreshMutation.isPending && refreshMutation.variables === sub.id;
            return (
              <li key={sub.id} className="flex flex-col gap-3 px-3 py-3.5">
                <div className="flex flex-wrap items-start gap-x-3.5 gap-y-2">
                  <Switch
                    checked={sub.enabled}
                    onChange={(enabled) => toggleMutation.mutate({ id: sub.id, enabled })}
                    disabled={toggleMutation.isPending || !canWrite}
                    title={noPermission}
                    aria-label={`${sub.enabled ? t('actions.disable') : t('actions.enable')}: ${sub.name}`}
                    className="mt-0.5"
                  />
                  <div className="min-w-0 flex-1 basis-56">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="min-w-0 truncate text-sm font-semibold text-fg" title={sub.url}>
                        {sub.name}
                      </span>
                      <TypeBadge type={sub.type} />
                      <StatusBadge sub={sub} />
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-caption text-fg-subtle">
                      {limited ? (
                        <span className="text-warning" title={t('list.limitedHint')}>
                          {t('list.limited', { applied: sub.entry_count.toLocaleString(), listed: (sub.source_entry_count ?? 0).toLocaleString() })}
                        </span>
                      ) : (
                        <span className="tabular-nums">{t('catalog.entries', { count: sub.entry_count })}</span>
                      )}
                      <span>{refreshLabel(sub)}</span>
                      {sub.last_fetched_at && (
                        <span title={formatDateTime(sub.last_fetched_at, DATE_TIME, i18n.language)}>
                          {t('list.lastFetch')}: {getRelativeTime(sub.last_fetched_at)}
                        </span>
                      )}
                    </div>
                    {sub.last_error && (
                      <p className="mt-1 truncate text-caption text-danger" title={sub.last_error}>
                        {sub.last_error}
                      </p>
                    )}
                  </div>
                  <div className="ms-auto flex shrink-0 items-center gap-1">
                    {sub.entry_count > 0 && (
                      <Button size="sm" variant="ghost" aria-expanded={isExpanded} onClick={() => toggleSubExpand(sub.id)}>
                        {isExpanded ? t('list.hideEntries') : t('list.showEntries')}
                      </Button>
                    )}
                    <Button
                      size="sm"
                      onClick={() => refreshMutation.mutate(sub.id)}
                      loading={refreshing}
                      disabled={!canWrite || (refreshMutation.isPending && !refreshing)}
                      title={noPermission}
                    >
                      {refreshing ? t('actions.refreshing') : t('actions.refresh')}
                    </Button>
                    <IconButton
                      variant="ghost"
                      size="sm"
                      icon={<IconEdit />}
                      aria-label={`${t('actions.settings')}: ${sub.name}`}
                      title={noPermission ?? t('actions.settings')}
                      disabled={!canWrite}
                      onClick={() => setSettingsTarget(sub)}
                    />
                    <Menu
                      trigger={
                        <IconButton
                          variant="ghost"
                          size="sm"
                          icon={<IconMore />}
                          aria-label={t('proxyHost:actions.more')}
                          title={noPermission ?? t('proxyHost:actions.more')}
                          disabled={!canWrite}
                        />
                      }
                    >
                      <MenuItem icon={<IconTrash />} danger onSelect={() => handleDelete(sub)}>
                        {t('actions.delete')}
                      </MenuItem>
                    </Menu>
                  </div>
                </div>
                {isExpanded && (
                  <div className="flex flex-col gap-2 sm:ps-[58px]">
                    <SearchInput
                      size="sm"
                      value={entrySearch}
                      onChange={e => setEntrySearch(e.target.value)}
                      onClear={() => setEntrySearch('')}
                      clearLabel={t('common:buttons.clear')}
                      aria-label={t('list.searchPlaceholder')}
                      placeholder={t('list.searchPlaceholder')}
                      className="w-full sm:w-72"
                    />
                    <EntriesPanel
                      entries={expandedSubDetail?.entries || []}
                      isLoading={detailLoading}
                      searchQuery={entrySearch}
                      entryExclusions={entryExclusionSet}
                      // Read-only, the entries are listed without the exclude column.
                      onToggleExclusion={canWrite ? (value) => {
                        const isExcluded = entryExclusionSet.has(value);
                        entryExclusionMutation.mutate({ subscriptionId: expandedSub!, value, excluded: isExcluded });
                      } : undefined}
                      isTogglingExclusion={entryExclusionMutation.isPending}
                    />
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      </Card>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('navigation:sidebar.items.filterSubscriptions')}
        count={total || undefined}
        description={t('subtitle')}
        actions={
          <Button variant="primary" leadingIcon={<IconPlus />} onClick={openAddModal} disabled={!canWrite} title={noPermission}>
            {t('list.addUrl')}
          </Button>
        }
      />

      <HowItWorks open={showHowItWorks} onToggle={() => setShowHowItWorks(!showHowItWorks)} />

      {actionError && <ErrorBanner title={t('common:messages.saveFailed')} detail={actionError} onDismiss={() => setActionError(null)} />}

      {list}

      {!subsLoading && !subsError && totalPages > 1 && (
        <Pagination
          page={page}
          totalPages={totalPages}
          onPageChange={setPage}
          labels={{
            nav: t('common:pagination.page'),
            previous: t('common:buttons.previous'),
            next: t('common:buttons.next'),
          }}
          summary={t('common:pagination.showing', {
            from: (page - 1) * PER_PAGE + 1,
            to: Math.min(page * PER_PAGE, total),
            total,
          })}
        />
      )}

      <PresetList
        availablePresets={availablePresets}
        pendingUrl={createMutation.isPending && !showAddModal ? createMutation.variables?.url : undefined}
        onAdd={handlePresetAdd}
        canWrite={canWrite}
      />

      {/* Add URL Modal */}
      {showAddModal && (
        <AddSubscriptionModal
          addUrl={addUrl}
          setAddUrl={setAddUrl}
          addName={addName}
          setAddName={setAddName}
          addRefreshType={addRefreshType}
          setAddRefreshType={setAddRefreshType}
          addRefreshValue={addRefreshValue}
          setAddRefreshValue={setAddRefreshValue}
          isPending={createMutation.isPending}
          error={createMutation.error}
          onSubmit={handleCreate}
          // Closing throws the typed subscription away, so the next open starts empty.
          onClose={() => {
            setShowAddModal(false);
            setAddUrl('');
            setAddName('');
            setAddRefreshType('interval');
            setAddRefreshValue('24h');
          }}
        />
      )}

      {/* Settings Modal */}
      {settingsTarget && <SettingsModal subscription={settingsTarget} onClose={() => setSettingsTarget(null)} />}
    </div>
  );
}
