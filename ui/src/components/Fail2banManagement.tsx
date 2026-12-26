import { useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { fetchProxyHosts } from '../api/proxy-hosts';
import { getFail2ban, updateFail2ban } from '../api/security';
import { getGlobalFail2ban } from '../api/global-fail2ban';
import type { ProxyHost } from '../types/proxy-host';
import type { CreateFail2banRequest } from '../types/security';
import {
  Badge,
  Button,
  Card,
  Checkbox,
  DataTable,
  EmptyState,
  ErrorBanner,
  Field,
  IconBan,
  IconButton,
  IconEdit,
  Input,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalShell,
  Notice,
  PageHeader,
  Pagination,
  SearchInput,
  Select,
  Skeleton,
  Switch,
  buttonClasses,
} from './ui';
// One duration list for every ban screen — Fail2ban offers the same choices as
// a manual ban, permanent included. (#252)
import { BAN_DURATIONS, CUSTOM_DURATION, isCustomDuration } from './banned-ip/banDurations';
import { usePermissions } from '../hooks/usePermissions';
import { useDiscardGuard } from '../hooks/useDiscardGuard';

const PER_PAGE = 20;

export function Fail2banManagement() {
  const { t } = useTranslation(['fail2ban', 'proxyHost', 'common']);
  const queryClient = useQueryClient();
  const [page, setPage] = useState(1);
  const [searchInput, setSearchInput] = useState('');
  const [search, setSearch] = useState('');
  const [selectedHost, setSelectedHost] = useState<ProxyHost | null>(null);
  const [editSettings, setEditSettings] = useState<CreateFail2banRequest | null>(null);

  useEffect(() => {
    const timer = setTimeout(() => {
      setSearch(searchInput.trim());
      setPage(1);
    }, 300);
    return () => clearTimeout(timer);
  }, [searchInput]);

  // Every host, a page at a time and searchable: it used to stop at the first 100.
  const hostsQuery = useQuery({
    queryKey: ['proxy-hosts', 'fail2ban', page, search],
    queryFn: () => fetchProxyHosts(page, PER_PAGE, search),
    placeholderData: keepPreviousData,
  });

  const hosts = hostsQuery.data?.data || [];
  const total = hostsQuery.data?.total ?? 0;
  const totalPages = Math.max(1, hostsQuery.data?.total_pages ?? Math.ceil(total / PER_PAGE));

  let body;
  if (hostsQuery.isLoading) {
    body = (
      <div aria-hidden="true" className="flex flex-col gap-3 px-3 py-2">
        {Array.from({ length: 5 }, (_, i) => (
          <Skeleton key={i} className="h-6 w-full" />
        ))}
      </div>
    );
  } else if (hostsQuery.isError) {
    body = (
      <div className="px-3 pb-3">
        <ErrorBanner
          title={t('common:messages.loadingError')}
          detail={(hostsQuery.error as Error).message}
          onRetry={() => hostsQuery.refetch()}
        />
      </div>
    );
  } else if (hosts.length === 0) {
    body = search ? (
      <EmptyState
        icon={<IconBan />}
        title={t('proxyHost:list.noResults')}
        description={t('proxyHost:list.noResultsDescription', { query: search })}
      />
    ) : (
      <EmptyState icon={<IconBan />} title={t('hostList.empty')} />
    );
  } else {
    body = (
      // @container: on a narrow card the numbers move under the name (see HostFail2banRow).
      <DataTable wrapperClassName="relative @container">
        <thead>
          <tr className="whitespace-nowrap">
            <th>
              <span className="sr-only">{t('hostList.state')}</span>
            </th>
            <th className="w-full">{t('hostList.title')}</th>
            <th className="hidden @xl:table-cell">{t('settings.maxRetries')}</th>
            <th className="hidden @xl:table-cell">{t('settings.banTime')}</th>
            <th>
              <span className="sr-only">{t('actions.configure')}</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {hosts.map((host) =>
            // The log of TCP/UDP connections has no status codes to count.
            host.proxy_type === 'stream' ? (
              <tr key={host.id}>
                <td />
                <td colSpan={4}>
                  <span className="block truncate font-medium text-fg">{host.domain_names[0]}</span>
                  <span className="text-caption text-fg-subtle">{t('hostList.notForStream')}</span>
                </td>
              </tr>
            ) : (
              <HostFail2banRow
                key={host.id}
                host={host}
                onEdit={(settings) => {
                  setSelectedHost(host);
                  setEditSettings(settings);
                }}
              />
            ),
          )}
        </tbody>
      </DataTable>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('navigation:autoBans.perHost')}
        description={t('subtitle')}
        actions={
          <Link to="/waf/banned-ips" className={buttonClasses({ variant: 'secondary' })}>
            {t('viewBannedIPs')}
          </Link>
        }
      />

      <Card padding="none" className="flex flex-col gap-2 pt-4 pb-2">
        <div className="px-4">
          <SearchInput
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            onClear={() => setSearchInput('')}
            clearLabel={t('proxyHost:list.clearSearch')}
            aria-label={t('proxyHost:list.search')}
            placeholder={t('proxyHost:list.search')}
            className="w-full sm:w-72"
          />
        </div>
        <div className="px-1">{body}</div>
      </Card>

      {!hostsQuery.isLoading && !hostsQuery.isError && totalPages > 1 && (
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

      {selectedHost && editSettings && (
        <Fail2banEditModal
          host={selectedHost}
          settings={editSettings}
          onClose={() => {
            setSelectedHost(null);
            setEditSettings(null);
          }}
          onSave={() => {
            queryClient.invalidateQueries({ queryKey: ['fail2ban', selectedHost.id] });
            setSelectedHost(null);
            setEditSettings(null);
          }}
        />
      )}
    </div>
  );
}

function HostFail2banRow({
  host,
  onEdit,
}: {
  host: ProxyHost;
  onEdit: (settings: CreateFail2banRequest) => void;
}) {
  const { t } = useTranslation(['fail2ban', 'waf', 'common']);
  const queryClient = useQueryClient();
  const domain = host.domain_names?.[0] || host.id;
  // A host's jail is part of the host: proxy:write. A viewer reads the row. (#222)
  const canWrite = usePermissions().can('proxy:write');
  const noPermission = t('common:noPermission');

  const settingsQuery = useQuery({
    queryKey: ['fail2ban', host.id],
    queryFn: () => getFail2ban(host.id),
    retry: false,
  });

  // Only the switch: the server keeps the rest. Sending the defaults when the
  // settings had not loaded turned a permanent ban into an hour (#425).
  const toggleMutation = useMutation({
    mutationFn: (enabled: boolean) => updateFail2ban(host.id, { enabled }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['fail2ban', host.id] });
    },
  });

  const globalQuery = useQuery({
    queryKey: ['global-fail2ban'],
    queryFn: getGlobalFail2ban,
  });

  const settings = settingsQuery.data;
  const isEnabled = settings?.enabled || false;
  // What the jail runs with: a host following the global settings shows them.
  const global = settings?.use_global ? globalQuery.data : undefined;
  const maxRetries = global ? global.max_retries : settings?.max_retries;
  const banTime = global ? global.ban_time : settings?.ban_time;
  const banLabel = (seconds: number | undefined) => {
    if (seconds === undefined) return '-';
    const known = BAN_DURATIONS.find((d) => d.seconds === seconds);
    return known ? t(`bannedIp.durations.${known.key}`, { ns: 'waf' }) : t('settings.seconds', { count: seconds });
  };

  const handleEdit = () => {
    if (settingsQuery.data) onEdit(settingsQuery.data);
  };

  const muted = isEnabled ? 'text-fg' : 'text-fg-subtle';

  const loaded = !settingsQuery.isLoading && !settingsQuery.isError;
  // On a narrow card the two number columns are hidden and their values sit
  // on a second line under the name, so nothing is pushed out of sight.
  const name = (
    <td className="max-w-0">
      <div className="flex min-w-0 items-center gap-2">
        <span className="min-w-0 truncate font-semibold text-fg" title={domain}>
          {domain}
        </span>
        {global && (
          // A wrapper carries the breakpoint: Badge's own inline-flex would override `hidden`.
          <span className="hidden shrink-0 @xl:inline-flex">
            <Badge>{t('hostList.followsGlobal')}</Badge>
          </span>
        )}
      </div>
      {loaded && (
        <div className={`mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-caption @xl:hidden ${isEnabled ? 'text-fg-muted' : 'text-fg-subtle'}`}>
          <span className="tabular-nums">
            {t('settings.maxRetries')} {maxRetries ?? '-'}
          </span>
          <span aria-hidden="true">·</span>
          <span>
            {t('settings.banTime')} {banLabel(banTime)}
          </span>
          {global && <Badge>{t('hostList.followsGlobal')}</Badge>}
        </div>
      )}
    </td>
  );

  if (settingsQuery.isLoading) {
    return (
      <tr>
        <td><Skeleton className="h-[26px] w-11 rounded-full" /></td>
        {name}
        <td className="hidden @xl:table-cell"><Skeleton className="h-4 w-8" /></td>
        <td className="hidden @xl:table-cell"><Skeleton className="h-4 w-16" /></td>
        <td />
      </tr>
    );
  }

  // A row whose settings did not load offers nothing to save (#425).
  if (settingsQuery.isError) {
    return (
      <tr>
        <td>
          <Button size="sm" onClick={() => settingsQuery.refetch()}>
            {t('common:buttons.retry')}
          </Button>
        </td>
        {name}
        <td className="hidden text-fg-subtle @xl:table-cell">-</td>
        <td className="hidden text-fg-subtle @xl:table-cell">-</td>
        <td />
      </tr>
    );
  }

  return (
    <tr>
      <td>
        <Switch
          checked={isEnabled}
          onChange={(checked) => toggleMutation.mutate(checked)}
          disabled={toggleMutation.isPending || !canWrite}
          aria-label={`Fail2ban: ${domain}`}
          title={!canWrite ? noPermission : isEnabled ? t('status.enabled') : t('status.disabled')}
        />
      </td>
      {name}
      <td className={`hidden whitespace-nowrap tabular-nums @xl:table-cell ${muted}`}>{maxRetries ?? '-'}</td>
      <td className={`hidden whitespace-nowrap @xl:table-cell ${muted}`}>{banLabel(banTime)}</td>
      <td>
        <IconButton
          variant="ghost"
          size="sm"
          icon={<IconEdit />}
          aria-label={`${t('actions.configure')}: ${domain}`}
          title={canWrite ? t('actions.configure') : noPermission}
          disabled={!canWrite}
          onClick={handleEdit}
        />
      </td>
    </tr>
  );
}

function Fail2banEditModal({
  host,
  settings,
  onClose,
  onSave,
}: {
  host: ProxyHost;
  settings: CreateFail2banRequest;
  onClose: () => void;
  onSave: () => void;
}) {
  const { t } = useTranslation(['fail2ban', 'waf', 'common']);
  const titleId = useId();
  const [formData, setFormData] = useState<CreateFail2banRequest>(settings);
  const globalQuery = useQuery({
    queryKey: ['global-fail2ban'],
    queryFn: getGlobalFail2ban,
  });
  const followsGlobal = !!formData.use_global;
  // While following, the three fields show the global values and are locked.
  const shown = followsGlobal && globalQuery.data ? globalQuery.data : formData;
  // Opens on the free-text field when the stored value is not one of the
  // offered durations, so an existing custom setting is not silently shown as
  // whichever option happens to render first. (#252)
  const [customDuration, setCustomDuration] = useState(false);
  const banTime = shown.ban_time ?? 3600;
  const showCustomDuration = customDuration || isCustomDuration(banTime);
  // 401 is a normal step for git, registries and logged-out apps (#414). A
  // warning, not a refusal: some hosts really do want it counted.
  const counts401 = (formData.fail_codes ?? '').split(',').some((c) => c.trim() === '401');

  // Leaving the global settings starts from them, not from values the host
  // has not used since it began following.
  const setFollowsGlobal = (follow: boolean) => {
    const g = globalQuery.data;
    if (!follow && g) {
      setFormData({ ...formData, use_global: false, max_retries: g.max_retries, find_time: g.find_time, ban_time: g.ban_time });
      return;
    }
    setFormData({ ...formData, use_global: follow });
  };

  const mutation = useMutation({
    mutationFn: () => updateFail2ban(host.id, formData),
    onSuccess: () => {
      onSave();
    },
  });

  // Esc and × ask before throwing changed settings away; Cancel stays a plain close.
  const requestClose = useDiscardGuard(
    JSON.stringify(formData),
    onClose,
    { title: t('editModal.discardConfirm'), confirmLabel: t('editModal.discard') },
    mutation.isPending,
  );

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} labelledById={titleId} panelClassName="max-w-lg" bodyScroll>
      <ModalHeader
        titleId={titleId}
        title={<span className="block truncate">{t('editModal.title', { host: host.domain_names?.[0] || host.id })}</span>}
        onClose={requestClose}
        closeLabel={t('common:buttons.close')}
      />
      <form
        className="contents"
        onSubmit={(e) => {
          e.preventDefault();
          mutation.mutate();
        }}
      >
        <ModalBody variant="surface">
          <label className="flex cursor-pointer items-start gap-3">
            <Checkbox checked={followsGlobal} onChange={(e) => setFollowsGlobal(e.target.checked)} className="mt-px" />
            <span className="flex flex-col gap-0.5">
              <span className="text-sm font-semibold text-fg">{t('settings.useGlobal')}</span>
              <span className="text-caption text-fg-subtle">{t('settings.useGlobalHelp')}</span>
            </span>
          </label>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label={t('settings.maxRetries')} hint={t('settings.maxRetriesHelp')}>
              <Input
                type="number"
                value={shown.max_retries}
                disabled={followsGlobal}
                onChange={(e) => setFormData({ ...formData, max_retries: Number(e.target.value) })}
              />
            </Field>
            <Field label={t('settings.findTime')} hint={t('settings.findTimeHelp')}>
              <Input
                type="number"
                value={shown.find_time}
                disabled={followsGlobal}
                onChange={(e) => setFormData({ ...formData, find_time: Number(e.target.value) })}
              />
            </Field>
            <Field label={t('settings.banTime')} hint={t('settings.banTimeHelp')}>
              {(control) => (
                <div className="flex flex-col gap-2">
                  <Select
                    {...control}
                    value={showCustomDuration ? CUSTOM_DURATION : banTime}
                    disabled={followsGlobal}
                    onChange={(e) => {
                      const picked = Number(e.target.value);
                      if (picked === CUSTOM_DURATION) {
                        setCustomDuration(true);
                        return;
                      }
                      setCustomDuration(false);
                      setFormData({ ...formData, ban_time: picked });
                    }}
                  >
                    {BAN_DURATIONS.map((d) => (
                      <option key={d.key} value={d.seconds}>
                        {t(`bannedIp.durations.${d.key}`, { ns: 'waf' })}
                      </option>
                    ))}
                    <option value={CUSTOM_DURATION}>{t('settings.banTimeCustom')}</option>
                  </Select>
                  {showCustomDuration && (
                    <Input
                      type="number"
                      min={0}
                      aria-label={t('settings.banTimeCustom')}
                      value={banTime}
                      disabled={followsGlobal}
                      onChange={(e) => setFormData({ ...formData, ban_time: e.target.value === '' ? 0 : Number(e.target.value) })}
                      placeholder={t('settings.banTimeSecondsPlaceholder')}
                    />
                  )}
                </div>
              )}
            </Field>
            <Field label={t('settings.action')}>
              <Select value={formData.action} onChange={(e) => setFormData({ ...formData, action: e.target.value })}>
                <option value="block">{t('settings.actionOptions.block')}</option>
                <option value="log">{t('settings.actionOptions.log')}</option>
                <option value="notify">{t('settings.actionOptions.notify')}</option>
              </Select>
            </Field>
          </div>

          <Field label={t('settings.failCodes')} hint={t('settings.failCodesHelp')}>
            <Input
              type="text"
              className="font-mono"
              value={formData.fail_codes}
              onChange={(e) => setFormData({ ...formData, fail_codes: e.target.value })}
              placeholder="403"
            />
          </Field>
          {counts401 && (
            <Notice tone="warning" role="status">
              {t('settings.failCodes401Warning')}
            </Notice>
          )}

          {mutation.isError && (
            <Notice tone="danger" role="alert">
              {(mutation.error as Error).message}
            </Notice>
          )}
        </ModalBody>
        <ModalFooter>
          <Button onClick={onClose}>{t('common:buttons.cancel')}</Button>
          <Button type="submit" variant="primary" loading={mutation.isPending}>
            {t('common:buttons.save')}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>
  );
}
