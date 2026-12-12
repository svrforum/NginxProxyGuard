import { useEffect, useId, useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import {
  updateFilterSubscription,
  fetchExclusions,
  addExclusion,
  removeExclusion,
} from '../../api/filter-subscriptions';
import { fetchProxyHosts } from '../../api/proxy-hosts';
import type {
  FilterSubscription,
  UpdateFilterSubscriptionRequest,
  FilterSubscriptionHostExclusion,
} from '../../types/filter-subscription';
import {
  Badge,
  Button,
  Checkbox,
  Field,
  Input,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalShell,
  Notice,
  SearchInput,
  Select,
  Switch,
} from '../ui';
import { useDiscardGuard } from '../../hooks/useDiscardGuard';

export function RefreshSelector({
  refreshType, refreshValue, onTypeChange, onValueChange,
}: {
  refreshType: string; refreshValue: string;
  onTypeChange: (v: string) => void; onValueChange: (v: string) => void;
}) {
  const { t } = useTranslation('filterSubscription');
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
      <Field label={t('form.refreshType')}>
        <Select
          value={refreshType}
          onChange={e => {
            onTypeChange(e.target.value);
            if (e.target.value === 'interval') onValueChange('24h');
            else if (e.target.value === 'daily') onValueChange('03:00');
            else onValueChange('');
          }}
        >
          <option value="interval">{t('form.refreshTypes.interval')}</option>
          <option value="daily">{t('form.refreshTypes.daily')}</option>
          <option value="cron">{t('form.refreshTypes.cron')}</option>
        </Select>
      </Field>
      <Field label={t('form.refreshValue')}>
        {refreshType === 'interval' ? (
          <Select value={refreshValue} onChange={e => onValueChange(e.target.value)}>
            <option value="6h">{t('form.intervals.6h')}</option>
            <option value="12h">{t('form.intervals.12h')}</option>
            <option value="24h">{t('form.intervals.24h')}</option>
            <option value="48h">{t('form.intervals.48h')}</option>
          </Select>
        ) : refreshType === 'daily' ? (
          <Input type="time" value={refreshValue} onChange={e => onValueChange(e.target.value)} />
        ) : (
          <Input type="text" className="font-mono" value={refreshValue} onChange={e => onValueChange(e.target.value)} placeholder="0 3 * * *" />
        )}
      </Field>
    </div>
  );
}

interface AddSubscriptionModalProps {
  addUrl: string;
  setAddUrl: (v: string) => void;
  addName: string;
  setAddName: (v: string) => void;
  addRefreshType: string;
  setAddRefreshType: (v: string) => void;
  addRefreshValue: string;
  setAddRefreshValue: (v: string) => void;
  isPending: boolean;
  /** Why the server refused the list (fetch failed, duplicate, limit). */
  error?: Error | null;
  onSubmit: () => void;
  onClose: () => void;
}

export function AddSubscriptionModal({
  addUrl,
  setAddUrl,
  addName,
  setAddName,
  addRefreshType,
  setAddRefreshType,
  addRefreshValue,
  setAddRefreshValue,
  isPending,
  error,
  onSubmit,
  onClose,
}: AddSubscriptionModalProps) {
  const { t } = useTranslation(['filterSubscription', 'common']);
  const titleId = useId();
  // Esc and × ask before throwing typed input away; Cancel stays a plain close.
  const requestClose = useDiscardGuard(
    JSON.stringify([addUrl, addName, addRefreshType, addRefreshValue]),
    onClose,
    { title: t('form.discardConfirm'), confirmLabel: t('form.discard') },
    isPending,
  );

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} labelledById={titleId} panelClassName="max-w-md">
      <ModalHeader titleId={titleId} title={t('list.addUrl')} onClose={requestClose} closeLabel={t('common:buttons.close')} />
      <form
        className="contents"
        onSubmit={e => {
          e.preventDefault();
          onSubmit();
        }}
      >
        <ModalBody variant="surface">
          <Field label={t('form.url')}>
            <Input type="url" required value={addUrl} onChange={e => setAddUrl(e.target.value)} placeholder={t('form.urlPlaceholder')} />
          </Field>
          <Field label={t('form.name')}>
            <Input type="text" value={addName} onChange={e => setAddName(e.target.value)} placeholder={t('form.namePlaceholder')} />
          </Field>
          <RefreshSelector refreshType={addRefreshType} refreshValue={addRefreshValue} onTypeChange={setAddRefreshType} onValueChange={setAddRefreshValue} />
          {error && (
            <Notice tone="danger" role="alert">
              {error.message}
            </Notice>
          )}
        </ModalBody>
        <ModalFooter>
          <Button onClick={onClose}>{t('common:buttons.cancel')}</Button>
          <Button type="submit" variant="primary" disabled={!addUrl.trim()} loading={isPending}>
            {t('common:buttons.add')}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>
  );
}

const HOST_PICKER_SIZE = 100;

export function SettingsModal({ subscription, onClose }: { subscription: FilterSubscription; onClose: () => void }) {
  const { t } = useTranslation(['filterSubscription', 'proxyHost', 'common']);
  const queryClient = useQueryClient();
  const titleId = useId();
  const [name, setName] = useState(subscription.name);
  const [enabled, setEnabled] = useState(subscription.enabled);
  const [excludePrivateIPs, setExcludePrivateIPs] = useState(subscription.exclude_private_ips);
  const [refreshType, setRefreshType] = useState(subscription.refresh_type);
  const [refreshValue, setRefreshValue] = useState(subscription.refresh_value);
  const [hostSearchInput, setHostSearchInput] = useState('');
  const [hostSearch, setHostSearch] = useState('');

  useEffect(() => {
    const timer = setTimeout(() => setHostSearch(hostSearchInput.trim()), 300);
    return () => clearTimeout(timer);
  }, [hostSearchInput]);

  const { data: exclusions } = useQuery({
    queryKey: ['filterExclusions', subscription.id],
    queryFn: () => fetchExclusions(subscription.id),
  });

  // Searchable, so a host past the first page can still be excluded (the
  // list used to stop at 200 hosts).
  const { data: hostsData, isLoading: hostsLoading } = useQuery({
    queryKey: ['proxyHostsForExclusion', hostSearch],
    queryFn: () => fetchProxyHosts(1, HOST_PICKER_SIZE, hostSearch),
  });

  // The host exclusions are part of the form now: they used to save on each
  // tick, so "Cancel" kept them. They are applied with the rest on Save.
  const savedExcluded = useMemo(
    () => new Set((exclusions ?? []).map((e: FilterSubscriptionHostExclusion) => e.proxy_host_id)),
    [exclusions],
  );
  const [editedExcluded, setEditedExcluded] = useState<Set<string> | null>(null);
  const excluded = editedExcluded ?? savedExcluded;

  const saveMutation = useMutation({
    mutationFn: async () => {
      for (const id of excluded) if (!savedExcluded.has(id)) await addExclusion(subscription.id, id);
      for (const id of savedExcluded) if (!excluded.has(id)) await removeExclusion(subscription.id, id);
      const data: UpdateFilterSubscriptionRequest = {
        name: name !== subscription.name ? name : undefined,
        enabled: enabled !== subscription.enabled ? enabled : undefined,
        refresh_type: refreshType !== subscription.refresh_type ? refreshType : undefined,
        refresh_value: refreshValue !== subscription.refresh_value ? refreshValue : undefined,
        exclude_private_ips: excludePrivateIPs !== subscription.exclude_private_ips ? excludePrivateIPs : undefined,
      };
      if (Object.values(data).some(v => v !== undefined)) await updateFilterSubscription(subscription.id, data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['filterSubscriptions'] });
      queryClient.invalidateQueries({ queryKey: ['filterExclusions', subscription.id] });
      onClose();
    },
    // A partial save leaves the exclusions as stored: reload them.
    onError: () => {
      queryClient.invalidateQueries({ queryKey: ['filterExclusions', subscription.id] });
    },
  });

  const hosts = hostsData?.data || [];

  // Esc and × ask before throwing changed settings away; Cancel stays a plain
  // close. The exclusions count once they load: before that nothing was edited.
  const requestClose = useDiscardGuard(
    JSON.stringify([
      name, enabled, excludePrivateIPs, refreshType, refreshValue,
      editedExcluded && (editedExcluded.size !== savedExcluded.size || [...editedExcluded].some((id) => !savedExcluded.has(id)))
        ? [...editedExcluded].sort()
        : null,
    ]),
    onClose,
    { title: t('form.discardConfirm'), confirmLabel: t('form.discard') },
    saveMutation.isPending,
  );

  const toggleExclusion = (hostId: string) => {
    const next = new Set(excluded);
    if (next.has(hostId)) next.delete(hostId);
    else next.add(hostId);
    setEditedExcluded(next);
  };

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} labelledById={titleId} panelClassName="max-w-lg" bodyScroll>
      <ModalHeader
        titleId={titleId}
        title={t('settings.title')}
        subtitle={<span className="block truncate" title={subscription.name}>{subscription.name}</span>}
        onClose={requestClose}
        closeLabel={t('common:buttons.close')}
      />
      <form
        className="contents"
        onSubmit={e => {
          e.preventDefault();
          saveMutation.mutate();
        }}
      >
        <ModalBody variant="surface">
          <Field label={t('form.name')}>
            <Input type="text" value={name} onChange={e => setName(e.target.value)} />
          </Field>
          <div className="flex items-center justify-between gap-4">
            <span className="text-sm font-semibold text-fg">{t('common:buttons.enable')}</span>
            <Switch checked={enabled} onChange={setEnabled} aria-label={t('common:buttons.enable')} />
          </div>
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="text-sm font-semibold text-fg">{t('settings.excludePrivateIPs')}</p>
              <p className="mt-0.5 text-caption text-fg-subtle">{t('settings.excludePrivateIPsDescription')}</p>
            </div>
            <Switch checked={excludePrivateIPs} onChange={setExcludePrivateIPs} aria-label={t('settings.excludePrivateIPs')} />
          </div>
          <RefreshSelector refreshType={refreshType} refreshValue={refreshValue} onTypeChange={setRefreshType} onValueChange={setRefreshValue} />

          <div className="flex flex-col gap-2">
            <div className="flex flex-wrap items-baseline justify-between gap-x-3">
              <span className="text-label text-fg-muted">{t('settings.exclusions')}</span>
              {excluded.size > 0 && (
                <span className="text-caption text-fg-subtle tabular-nums">
                  {t('settings.excluded')}: {excluded.size}
                </span>
              )}
            </div>
            <p className="text-caption text-fg-subtle">{t('settings.exclusionDescription')}</p>
            <SearchInput
              value={hostSearchInput}
              onChange={e => setHostSearchInput(e.target.value)}
              onClear={() => setHostSearchInput('')}
              clearLabel={t('proxyHost:list.clearSearch')}
              aria-label={t('proxyHost:list.search')}
              placeholder={t('proxyHost:list.search')}
              size="sm"
            />
            <div className="max-h-56 overflow-y-auto rounded-control bg-well p-1">
              {hostsLoading ? (
                <p className="p-2.5 text-caption text-fg-subtle">{t('common:status.loading')}</p>
              ) : hosts.length === 0 ? (
                <p className="p-2.5 text-caption text-fg-subtle">
                  {hostSearch ? t('proxyHost:list.noResults') : '-'}
                </p>
              ) : (
                hosts.map(host => (
                  <label key={host.id} className="flex cursor-pointer items-center gap-3 rounded-control-sm px-2.5 py-2 hover:bg-hover">
                    <Checkbox checked={excluded.has(host.id)} onChange={() => toggleExclusion(host.id)} />
                    <span className="min-w-0 truncate text-sm text-fg" title={host.domain_names[0]}>
                      {host.domain_names[0]}
                    </span>
                    {excluded.has(host.id) && <Badge tone="warning" className="ms-auto shrink-0">{t('settings.excluded')}</Badge>}
                  </label>
                ))
              )}
            </div>
            {(hostsData?.total ?? 0) > HOST_PICKER_SIZE && (
              <p className="text-caption text-fg-subtle">
                {t('common:pagination.showing', { from: 1, to: HOST_PICKER_SIZE, total: hostsData?.total ?? 0 })}
              </p>
            )}
          </div>

          {saveMutation.isError && (
            <Notice tone="danger" role="alert">
              {(saveMutation.error as Error).message}
            </Notice>
          )}
        </ModalBody>
        <ModalFooter>
          <Button onClick={onClose}>{t('common:buttons.cancel')}</Button>
          <Button type="submit" variant="primary" loading={saveMutation.isPending}>
            {t('common:buttons.save')}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>
  );
}
