import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { HelpTip } from './common/HelpTip';
import {
  getSystemSettings,
  updateSystemSettings,
  getGeoIPStatus,
  triggerGeoIPUpdate,
  getGeoIPHistory,
  type GeoIPUpdateHistory,
} from '../api/settings';
import type { SystemSettings, UpdateSystemSettingsRequest } from '../types/settings';
import { usePageVisibility } from '../hooks/usePageVisibility';
import { DATE, DATE_TIME, formatDateTime } from '../utils/dateTime';
import {
  Badge,
  Button,
  Checkbox,
  DataTable,
  EmptyState,
  ErrorBanner,
  Field,
  IconCheck,
  IconLogs,
  IconX,
  Input,
  Notice,
  PageHeader,
  Pagination,
  Section,
  Select,
  Skeleton,
  type BadgeTone,
} from './ui';
import { usePermissions } from '../hooks/usePermissions';
import { UnsavedGuard } from './shell/UnsavedGuard';
import { errorWords } from '../utils/errorWords';
import { withEdit } from '../utils/withEdit';

const HISTORY_PER_PAGE = 10;

/** How the history stores the one failure that is NPG's own: in English, whatever the language here. */
const ACCOUNT_ID_FAILURE = 'MaxMind Account ID is missing or invalid';

/** A label with its help tip, for a Field. */
function Label({ text, help }: { text: string; help: string }) {
  return (
    <span className="inline-flex items-center">
      {text}
      <HelpTip contentKey={help} ns="settings" />
    </span>
  );
}

export default function GeoIPSettings() {
  const { t, i18n } = useTranslation('settings');
  const queryClient = useQueryClient();
  const isVisible = usePageVisibility();
  const [editedSettings, setEditedSettings] = useState<UpdateSystemSettingsRequest>({});
  const [showLicenseKey, setShowLicenseKey] = useState(false);
  const [saveMessage, setSaveMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [historyPage, setHistoryPage] = useState(1);
  // A role without settings:write reads the page; the controls that would be
  // refused are disabled with the reason. (#222)
  const canWrite = usePermissions().can('settings:write');
  const noPermission = canWrite ? undefined : t('common:noPermission');

  const { data: settings, isLoading, error: loadError, refetch } = useQuery({
    queryKey: ['systemSettings'],
    queryFn: getSystemSettings,
  });

  const { data: geoipStatus, refetch: refetchGeoIP } = useQuery({
    queryKey: ['geoipStatus'],
    queryFn: getGeoIPStatus,
  });

  // GeoIP history is admin-rare data — only updates when an update runs.
  // Drop background polling to 5min on visible tabs (was 60s) and pause
  // entirely when the tab is hidden. The Update button triggers an explicit
  // refetch so admins still see fresh status after manual actions.
  // Every run is reachable now, ten at a time; it used to stop at the last ten.
  const { data: historyData, refetch: refetchHistory } = useQuery({
    queryKey: ['geoipHistory', historyPage],
    queryFn: () => getGeoIPHistory(historyPage, HISTORY_PER_PAGE),
    refetchInterval: isVisible ? 5 * 60 * 1000 : false,
  });

  const updateMutation = useMutation({
    mutationFn: updateSystemSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['systemSettings'] });
      queryClient.invalidateQueries({ queryKey: ['geoipStatus'] });
      setEditedSettings({});
      setSaveMessage({ type: 'success', text: t('system.geoip.saveSuccess') });
      setTimeout(() => setSaveMessage(null), 3000);
    },
    onError: (error: Error) => {
      setSaveMessage({ type: 'error', text: t('system.geoip.saveFailed', { error: error.message }) });
      setTimeout(() => setSaveMessage(null), 5000);
    },
  });

  const geoipUpdateMutation = useMutation({
    mutationFn: () => triggerGeoIPUpdate(true),
    onSuccess: () => {
      setSaveMessage({ type: 'success', text: t('system.geoip.updateStarted') });
      refetchHistory();
      setTimeout(() => {
        refetchGeoIP();
        refetchHistory();
        setSaveMessage(null);
      }, 5000);
    },
    onError: (error: Error) => {
      const words = errorWords(error);
      setSaveMessage({ type: 'error', text: t('system.geoip.updateFailed', { error: t(`system.geoip.errors.${words.code}`, words) }) });
      setTimeout(() => setSaveMessage(null), 5000);
    },
  });

  const handleChange = (key: keyof UpdateSystemSettingsRequest, value: string | number | boolean | object) => {
    setEditedSettings((prev) => withEdit(prev, settings, key, value));
  };

  const handleSave = () => {
    if (Object.keys(editedSettings).length > 0) {
      updateMutation.mutate(editedSettings);
    }
  };

  const getValue = <K extends keyof SystemSettings>(key: K): SystemSettings[K] | undefined => {
    if (key in editedSettings) {
      return (editedSettings as Partial<SystemSettings>)[key] as SystemSettings[K];
    }
    return settings?.[key];
  };

  const isModified = Object.keys(editedSettings).length > 0;

  const title = t('navigation:sidebar.items.geoipDatabase');

  if (isLoading) {
    return (
      <div className="flex flex-col gap-4" aria-busy="true">
        <PageHeader title={title} description={t('system.geoip.enable.description')} />
        <Skeleton className="h-28 rounded-section" />
        <Skeleton className="h-72 rounded-section" />
      </div>
    );
  }

  if (loadError) {
    return (
      <div className="flex flex-col gap-4">
        <PageHeader title={title} description={t('system.geoip.enable.description')} />
        <ErrorBanner title={t('common:messages.loadingError')} detail={(loadError as Error).message} onRetry={() => refetch()} />
      </div>
    );
  }

  const status = geoipStatus?.status;
  const statusTone: BadgeTone = status === 'ok' ? 'success' : status === 'error' ? 'danger' : 'neutral';
  // A short state in the badge, the sentence beside it.
  const statusLabel =
    status === 'ok' ? t('common:status.active')
      : status === 'error' ? t('common:status.error')
        : t('common:status.inactive');
  const statusText =
    status === 'ok' ? t('system.geoip.status.active') + (geoipStatus?.last_updated
      ? t('system.geoip.status.lastUpdated', { date: formatDateTime(geoipStatus.last_updated, DATE, i18n.language) })
      : '')
      : status === 'error' ? geoipStatus?.error_message || t('system.geoip.status.error')
        : t('system.geoip.status.inactive');

  const historyTone = (s: GeoIPUpdateHistory['status']): BadgeTone =>
    s === 'success' ? 'success' : s === 'failed' ? 'danger' : s === 'running' ? 'warning' : 'neutral';
  const historyTotal = historyData?.total ?? 0;
  const historyPages = Math.max(1, historyData?.total_pages ?? Math.ceil(historyTotal / HISTORY_PER_PAGE));

  const dbState = (present: boolean | undefined, label: string) => (
    <span className={`inline-flex items-center gap-1.5 text-sm ${present ? 'text-fg' : 'text-fg-subtle'}`}>
      {present ? <IconCheck size={16} className="text-success" /> : <IconX size={16} />}
      {label}
    </span>
  );

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={title} description={t('system.geoip.enable.description')} />

      {saveMessage && (
        <Notice tone={saveMessage.type === 'success' ? 'success' : 'danger'} role={saveMessage.type === 'success' ? 'status' : 'alert'}>
          {saveMessage.text}
        </Notice>
      )}

      {/* Status: what is loaded now, and the one action that fetches it again. */}
      <Section
        title={t('system.geoip.status.title')}
        level={2}
        action={
          <Button
            onClick={() => geoipUpdateMutation.mutate()}
            disabled={!settings?.maxmind_license_key || !canWrite}
            title={noPermission}
            loading={geoipUpdateMutation.isPending}
          >
            {geoipUpdateMutation.isPending ? t('system.buttons.updating') : t('system.buttons.updateNow')}
          </Button>
        }
      >
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <Badge tone={statusTone}>{statusLabel}</Badge>
          <span className={`min-w-0 text-sm break-words ${status === 'error' ? 'text-danger' : 'text-fg-muted'}`}>{statusText}</span>
        </div>
        {geoipStatus && (
          <div className="flex flex-wrap gap-x-5 gap-y-1">
            {dbState(geoipStatus.country_db, t('system.geoip.status.countryDb'))}
            {dbState(geoipStatus.asn_db, t('system.geoip.status.asnDb'))}
          </div>
        )}
      </Section>

      <Section>
        <label className={`flex items-start gap-3 ${canWrite ? 'cursor-pointer' : ''}`}>
          <Checkbox
            checked={getValue('geoip_enabled') ?? false}
            onChange={(e) => handleChange('geoip_enabled', e.target.checked)}
            disabled={!canWrite}
            title={noPermission}
            className="mt-px"
          />
          <span className="flex flex-col gap-0.5">
            <span className="text-sm font-semibold text-fg">{t('system.geoip.enable.label')}</span>
            <span className="text-caption text-fg-subtle">{t('system.geoip.enable.description')}</span>
          </span>
        </label>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <Field
            label={<Label text={t('system.geoip.account.idLabel')} help="help.geoip.accountId" />}
            hint={
              <a href="https://www.maxmind.com/en/geolite2/signup" target="_blank" rel="noopener noreferrer" className="font-semibold text-accent hover:underline">
                {t('system.geoip.account.createAccount')}
              </a>
            }
          >
            <Input
              type="text"
              value={(editedSettings.maxmind_account_id ?? settings?.maxmind_account_id) || ''}
              onChange={(e) => handleChange('maxmind_account_id', e.target.value)}
              disabled={!canWrite}
              placeholder={t('system.geoip.account.idPlaceholder')}
            />
          </Field>
          <Field label={<Label text={t('system.geoip.account.keyLabel')} help="help.geoip.licenseKey" />} hint={t('system.geoip.account.keyHelp')}>
            {(control) => (
              <div className="flex items-center gap-2">
                <Input
                  {...control}
                  type={showLicenseKey ? 'text' : 'password'}
                  className="min-w-0 flex-1 font-mono"
                  value={(editedSettings.maxmind_license_key ?? settings?.maxmind_license_key) || ''}
                  onChange={(e) => handleChange('maxmind_license_key', e.target.value)}
                  disabled={!canWrite}
                  placeholder={t('system.geoip.account.keyPlaceholder')}
                  autoComplete="off"
                />
                <Button variant="ghost" aria-pressed={showLicenseKey} onClick={() => setShowLicenseKey(!showLicenseKey)}>
                  {showLicenseKey ? t('system.buttons.hide') : t('system.buttons.view')}
                </Button>
              </div>
            )}
          </Field>
        </div>
      </Section>

      <Section title={t('system.geoip.autoUpdate.title')}>
        <label className={`flex items-start gap-3 ${canWrite ? 'cursor-pointer' : ''}`}>
          <Checkbox
            checked={getValue('geoip_auto_update') ?? true}
            onChange={(e) => handleChange('geoip_auto_update', e.target.checked)}
            disabled={!canWrite}
            title={noPermission}
            className="mt-px"
          />
          <span className="flex flex-col gap-0.5">
            <span className="text-sm font-semibold text-fg">{t('system.geoip.autoUpdate.enableLabel')}</span>
            <span className="text-caption text-fg-subtle">{t('system.geoip.autoUpdate.enableDescription')}</span>
          </span>
        </label>
        <Field label={<Label text={t('system.geoip.autoUpdate.intervalLabel')} help="help.geoip.updateInterval" />} className="md:w-60">
          <Select
            value={(editedSettings.geoip_update_interval ?? settings?.geoip_update_interval) || '7d'}
            onChange={(e) => handleChange('geoip_update_interval', e.target.value)}
            disabled={!canWrite}
          >
            <option value="1d">{t('system.geoip.autoUpdate.intervals.daily')}</option>
            <option value="7d">{t('system.geoip.autoUpdate.intervals.weekly')}</option>
            <option value="30d">{t('system.geoip.autoUpdate.intervals.monthly')}</option>
          </Select>
        </Field>
      </Section>

      {/* One save for the three sections above, enabled once something changed. */}
      <div className="flex items-center justify-end gap-3">
        {!canWrite && <p className="me-auto text-caption text-fg-subtle">{noPermission}</p>}
        <UnsavedGuard when={isModified && canWrite} />
        <Button
          variant="primary"
          onClick={handleSave}
          disabled={!isModified || !canWrite}
          title={noPermission}
          loading={updateMutation.isPending}
        >
          {t('system.buttons.save')}
        </Button>
      </div>

      <Section title={t('system.geoip.history.title')} level={2} className="px-2 pb-2">
        {historyData?.data && historyData.data.length > 0 ? (
          // @container: a narrow card shows one cell per update with every value in it.
          <DataTable wrapperClassName="relative @container">
            <thead className="hidden @2xl:table-header-group">
              <tr className="whitespace-nowrap">
                <th>{t('system.geoip.history.date')}</th>
                <th>{t('system.geoip.history.trigger')}</th>
                <th>{t('system.geoip.history.status')}</th>
                <th>{t('system.geoip.history.duration')}</th>
                <th className="w-full">{t('system.geoip.history.details')}</th>
              </tr>
            </thead>
            <tbody>
              {historyData.data.map((item: GeoIPUpdateHistory) => {
                const started = formatDateTime(item.started_at, DATE_TIME, i18n.language);
                const trigger = (
                  <Badge>{item.trigger_type === 'auto' ? t('system.geoip.history.auto') : t('system.geoip.history.manual')}</Badge>
                );
                const status = (
                  <Badge tone={historyTone(item.status)}>
                    {item.status === 'success' ? t('system.geoip.history.success')
                      : item.status === 'failed' ? t('system.geoip.history.failed')
                        : item.status === 'running' ? t('system.geoip.history.running')
                          : t('system.geoip.history.pending')}
                  </Badge>
                );
                const duration = item.duration_ms
                  ? t('system.geoip.history.seconds', { seconds: (item.duration_ms / 1000).toFixed(1) })
                  : '-';
                const failure = item.error_message?.startsWith(ACCOUNT_ID_FAILURE)
                  ? t('system.geoip.errors.account_id_invalid')
                  : item.error_message;
                const details = item.status === 'failed' && failure ? (
                  <span className="block truncate text-danger" title={failure}>
                    {failure}
                  </span>
                ) : item.country_db_size ? (
                  <span className="text-fg-muted">DB: {(item.country_db_size / 1024 / 1024).toFixed(1)}MB</span>
                ) : (
                  <span className="text-fg-subtle">-</span>
                );
                return (
                  <tr key={item.id}>
                    <td className="hidden whitespace-nowrap tabular-nums text-fg-muted @2xl:table-cell">{started}</td>
                    <td className="hidden @2xl:table-cell">{trigger}</td>
                    <td className="hidden @2xl:table-cell">{status}</td>
                    <td className="hidden whitespace-nowrap tabular-nums text-fg-muted @2xl:table-cell">{duration}</td>
                    <td className="max-w-0">
                      <div className="flex flex-col gap-1 @2xl:hidden">
                        <div className="flex flex-wrap items-center gap-2">
                          {status}
                          {trigger}
                          <span className="text-caption tabular-nums text-fg-muted">{started}</span>
                        </div>
                        <div className="flex min-w-0 items-center gap-2 text-caption">
                          <span className="min-w-0 flex-1">{details}</span>
                          <span className="shrink-0 tabular-nums text-fg-muted">{duration}</span>
                        </div>
                      </div>
                      <div className="hidden @2xl:block">{details}</div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </DataTable>
        ) : (
          <EmptyState icon={<IconLogs />} title={t('system.geoip.history.empty')} />
        )}
      </Section>

      {historyPages > 1 && (
        <Pagination
          page={historyPage}
          totalPages={historyPages}
          onPageChange={setHistoryPage}
          labels={{
            nav: t('common:pagination.page'),
            previous: t('common:buttons.previous'),
            next: t('common:buttons.next'),
          }}
          summary={t('common:pagination.showing', {
            from: (historyPage - 1) * HISTORY_PER_PAGE + 1,
            to: Math.min(historyPage * HISTORY_PER_PAGE, historyTotal),
            total: historyTotal,
          })}
        />
      )}
    </div>
  );
}
