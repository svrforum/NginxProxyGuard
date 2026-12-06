import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { fetchProxyHosts } from '../api/proxy-hosts';
import { getFail2ban, updateFail2ban } from '../api/security';
import { getGlobalFail2ban } from '../api/global-fail2ban';
import type { ProxyHost } from '../types/proxy-host';
import type { CreateFail2banRequest } from '../types/security';
import { Link } from 'react-router-dom';
import { ModalShell } from './common/ModalShell';
import { EntityCard, IconButton, EmptyState, StatusPill, PencilIcon } from './common/listui';
// One duration list for every ban screen — Fail2ban offers the same choices as
// a manual ban, permanent included. (#252)
import { BAN_DURATIONS, CUSTOM_DURATION, isCustomDuration } from './banned-ip/banDurations';

export function Fail2banManagement() {
  const { t } = useTranslation('fail2ban');
  const queryClient = useQueryClient();
  const [selectedHost, setSelectedHost] = useState<ProxyHost | null>(null);
  const [editSettings, setEditSettings] = useState<CreateFail2banRequest | null>(null);

  // Fetch all proxy hosts
  const hostsQuery = useQuery({
    queryKey: ['proxy-hosts'],
    queryFn: () => fetchProxyHosts(1, 100),
  });

  // Get hosts with block_exploits or fail2ban potential
  const hosts = hostsQuery.data?.data || [];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">{t('title')}</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            {t('subtitle')}
          </p>
        </div>
        <Link
          to="/waf/banned-ips"
          className="flex items-center gap-2 px-4 py-2 bg-red-600 hover:bg-red-700 text-white rounded-lg transition-colors"
        >
          <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
          </svg>
          {t('viewBannedIPs')}
        </Link>
      </div>

      {/* Info Card */}
      <div className="bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800 rounded-lg p-4">
        <div className="flex items-start gap-3">
          <svg className="w-5 h-5 text-blue-600 dark:text-blue-400 mt-0.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
          </svg>
          <div>
            <h3 className="text-sm font-medium text-blue-800 dark:text-blue-300">{t('info.title')}</h3>
            <p className="text-sm text-blue-700 dark:text-blue-400 mt-1">{t('info.description')}</p>
          </div>
        </div>
      </div>

      {/* Host List */}
      <div className="space-y-3">
        <h2 className="text-sm font-medium text-slate-900 dark:text-white">{t('hostList.title')}</h2>

        {hostsQuery.isLoading ? (
          <div className="flex justify-center items-center py-14">
            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-red-600"></div>
          </div>
        ) : hosts.length === 0 ? (
          <EmptyState
            icon={
              <svg className="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8} d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
              </svg>
            }
          >
            {t('hostList.empty')}
          </EmptyState>
        ) : (
          <div className="space-y-3">
            {hosts.map((host) => (
              <HostFail2banRow
                key={host.id}
                host={host}
                onEdit={(settings) => {
                  setSelectedHost(host);
                  setEditSettings(settings);
                }}
              />
            ))}
          </div>
        )}
      </div>

      {/* Edit Modal */}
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
  const { t } = useTranslation(['fail2ban', 'waf']);
  const queryClient = useQueryClient();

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

  const handleEdit = () => {
    if (settingsQuery.data) onEdit(settingsQuery.data);
  };

  return (
    <EntityCard active={isEnabled}>
      <div className="flex items-center gap-3 px-4 py-3.5 sm:px-5">
        <span
          className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${
            isEnabled
              ? 'bg-red-100 text-red-600 dark:bg-red-900/30 dark:text-red-300'
              : 'bg-slate-100 text-slate-400 dark:bg-slate-700 dark:text-slate-500'
          }`}
        >
          <svg className="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8} d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
          </svg>
        </span>

        <div className="min-w-0 flex-1">
          <div className="truncate text-sm font-semibold text-slate-900 dark:text-white">
            {host.domain_names?.[0] || host.id}
          </div>
          {isEnabled && (
            <div className="mt-0.5 flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span>{t('settings.maxRetries')}: {maxRetries}</span>
              <span>•</span>
              <span>
                {t('settings.banTime')}:{' '}
                {banTime === 0
                  ? t('bannedIp.durations.permanent', { ns: 'waf' })
                  : `${banTime}s`}
              </span>
              {global && (
                <span className="rounded bg-slate-100 px-1.5 py-0.5 text-slate-600 dark:bg-slate-700 dark:text-slate-300">
                  {t('hostList.followsGlobal')}
                </span>
              )}
            </div>
          )}
        </div>

        <div className="flex items-center gap-2">
          {settingsQuery.isLoading ? (
            <div className="motion-safe:animate-spin rounded-full h-5 w-5 border-b-2 border-slate-400 mx-2"></div>
          ) : settingsQuery.isError ? (
            <button
              type="button"
              onClick={() => settingsQuery.refetch()}
              className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-600 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors"
            >
              {t('buttons.retry', { ns: 'common' })}
            </button>
          ) : (
            <>
              <StatusPill active={isEnabled}>
                {isEnabled ? t('status.enabled') : t('status.disabled')}
              </StatusPill>
              <IconButton onClick={handleEdit} title={t('actions.configure')}>
                <PencilIcon />
              </IconButton>
              <label className="relative inline-flex items-center cursor-pointer">
                <input
                  type="checkbox"
                  checked={isEnabled}
                  onChange={(e) => toggleMutation.mutate(e.target.checked)}
                  disabled={toggleMutation.isPending}
                  className="sr-only peer"
                />
                <div className="w-11 h-6 bg-slate-200 peer-focus:outline-none peer-focus:ring-4 peer-focus:ring-red-300 dark:peer-focus:ring-red-800 rounded-full peer dark:bg-slate-700 peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-slate-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all dark:border-slate-600 peer-checked:bg-red-600"></div>
              </label>
            </>
          )}
        </div>
      </div>
    </EntityCard>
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
  const { t } = useTranslation(['fail2ban', 'waf']);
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
  const failCodesId = useId();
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

  return (
    <ModalShell isOpen onClose={onClose} closeOnBackdrop={false} panelClassName="max-w-lg">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-700">
          <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
            {t('editModal.title', { host: host.domain_names?.[0] || host.id })}
          </h2>
        </div>

        <div className="p-6 space-y-4">
          <label className="flex items-start gap-3">
            <input
              type="checkbox"
              checked={followsGlobal}
              onChange={(e) => setFollowsGlobal(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-red-600 focus:ring-red-500 dark:border-slate-600 dark:bg-slate-700"
            />
            <span>
              <span className="block text-sm font-medium text-slate-700 dark:text-slate-300">{t('settings.useGlobal')}</span>
              <span className="block text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t('settings.useGlobalHelp')}</span>
            </span>
          </label>

          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('settings.maxRetries')}
              </label>
              <input
                type="number"
                value={shown.max_retries}
                disabled={followsGlobal}
                onChange={(e) => setFormData({ ...formData, max_retries: Number(e.target.value) })}
                className="w-full px-3 py-2 border border-slate-300 dark:border-slate-600 rounded-lg bg-white dark:bg-slate-700 text-slate-900 dark:text-white disabled:opacity-60"
              />
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">{t('settings.maxRetriesHelp')}</p>
            </div>
            <div>
              <label className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('settings.findTime')}
              </label>
              <input
                type="number"
                value={shown.find_time}
                disabled={followsGlobal}
                onChange={(e) => setFormData({ ...formData, find_time: Number(e.target.value) })}
                className="w-full px-3 py-2 border border-slate-300 dark:border-slate-600 rounded-lg bg-white dark:bg-slate-700 text-slate-900 dark:text-white disabled:opacity-60"
              />
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">{t('settings.findTimeHelp')}</p>
            </div>
            <div>
              <label className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('settings.banTime')}
              </label>
              <select
                aria-label="fail2ban-ban-time"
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
                className="w-full px-3 py-2 border border-slate-300 dark:border-slate-600 rounded-lg bg-white dark:bg-slate-700 text-slate-900 dark:text-white disabled:opacity-60"
              >
                {BAN_DURATIONS.map((d) => (
                  <option key={d.key} value={d.seconds}>
                    {t(`bannedIp.durations.${d.key}`, { ns: 'waf' })}
                  </option>
                ))}
                <option value={CUSTOM_DURATION}>{t('settings.banTimeCustom')}</option>
              </select>
              {showCustomDuration && (
                <input
                  type="number"
                  min={0}
                  aria-label="fail2ban-ban-time-seconds"
                  value={banTime}
                  disabled={followsGlobal}
                  onChange={(e) => setFormData({ ...formData, ban_time: e.target.value === '' ? 0 : Number(e.target.value) })}
                  placeholder={t('settings.banTimeSecondsPlaceholder')}
                  className="mt-2 w-full px-3 py-2 border border-slate-300 dark:border-slate-600 rounded-lg bg-white dark:bg-slate-700 text-slate-900 dark:text-white disabled:opacity-60"
                />
              )}
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">{t('settings.banTimeHelp')}</p>
            </div>
            <div>
              <label className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('settings.action')}
              </label>
              <select
                value={formData.action}
                onChange={(e) => setFormData({ ...formData, action: e.target.value })}
                className="w-full px-3 py-2 border border-slate-300 dark:border-slate-600 rounded-lg bg-white dark:bg-slate-700 text-slate-900 dark:text-white"
              >
                <option value="block">{t('settings.actionOptions.block')}</option>
                <option value="log">{t('settings.actionOptions.log')}</option>
                <option value="notify">{t('settings.actionOptions.notify')}</option>
              </select>
            </div>
          </div>

          <div>
            <label htmlFor={failCodesId} className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('settings.failCodes')}
            </label>
            <input
              id={failCodesId}
              type="text"
              value={formData.fail_codes}
              onChange={(e) => setFormData({ ...formData, fail_codes: e.target.value })}
              placeholder="403"
              aria-describedby={counts401 ? `${failCodesId}-401` : undefined}
              className="w-full px-3 py-2 border border-slate-300 dark:border-slate-600 rounded-lg bg-white dark:bg-slate-700 text-slate-900 dark:text-white"
            />
            {counts401 && (
              <p id={`${failCodesId}-401`} className="text-xs text-amber-700 dark:text-amber-400 mt-1">
                {t('settings.failCodes401Warning')}
              </p>
            )}
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">{t('settings.failCodesHelp')}</p>
          </div>
        </div>

        <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-700 flex justify-end gap-3">
          <button
            onClick={onClose}
            className="px-4 py-2 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-700 rounded-lg transition-colors"
          >
            {t('common:buttons.cancel')}
          </button>
          <button
            onClick={() => mutation.mutate()}
            disabled={mutation.isPending}
            className="px-4 py-2 bg-red-600 hover:bg-red-700 text-white rounded-lg transition-colors disabled:opacity-50"
          >
            {mutation.isPending ? t('common:status.saving') : t('common:buttons.save')}
          </button>
        </div>
    </ModalShell>
  );
}
