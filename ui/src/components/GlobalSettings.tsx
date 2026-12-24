import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  getGlobalSettings,
  updateGlobalSettings,
  resetGlobalSettings,
  applySettingsPreset,
} from '../api/settings';
import { ApiError, isNginxReloadRefusal } from '../api/client';
import type { GlobalSettings as GlobalSettingsType } from '../types/settings';
import type { TabType } from './global-settings/types';
import WorkerTab from './global-settings/WorkerTab';
import HttpTab from './global-settings/HttpTab';
import PerformanceTab from './global-settings/PerformanceTab';
import CompressionTab from './global-settings/CompressionTab';
import SSLTab from './global-settings/SSLTab';
import TimeoutTab from './global-settings/TimeoutTab';
import AdvancedTab from './global-settings/AdvancedTab';
import UpdateCheckCard from './UpdateCheckCard';
import { usePermissions } from '../hooks/usePermissions';
import { ResultNotice } from './settings/ResultNotice';
import { useActionResult } from './settings/useActionResult';
import {
  Button,
  Card,
  ErrorBanner,
  IconBox,
  IconCpu,
  IconGlobe,
  IconLock,
  IconPulse,
  IconSettings,
  IconZap,
  PageHeader,
  Spinner,
  Tab,
  Tabs,
  useConfirm,
} from './ui';
import { UnsavedGuard } from './shell/UnsavedGuard';
import { withEdit } from '../utils/withEdit';

/** Codes of a change that is stored although nginx keeps its old configuration. */
const STORED = ['nginx_busy', 'nginx_config_rejected', 'nginx_reload_rejected'];

export default function GlobalSettings() {
  const { t } = useTranslation(['settings', 'navigation', 'common']);
  const canWrite = usePermissions().can('settings:write');
  const noPermission = canWrite ? undefined : t('common:noPermission');
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<TabType>('worker');
  const [editedSettings, setEditedSettings] = useState<Partial<GlobalSettingsType>>({});

  const { data: settings, isLoading, error, refetch } = useQuery({
    queryKey: ['globalSettings'],
    queryFn: getGlobalSettings,
  });

  const [saveMessage, setSaveMessage, clearMessage] = useActionResult();

  const showFailure = (title: string, error: Error, keepEdits = false) => {
    if (!(error instanceof ApiError) || !STORED.includes(error.code ?? '')) {
      setSaveMessage({ type: 'error', text: `${title}: ${error.message}` });
      return;
    }
    setSaveMessage({ type: 'error', text: t(`global.notApplied.${error.code}`), details: error.details || error.message });
    // The form compares with what is stored now, so that a value put back to
    // what it was before counts as a change and can be saved.
    queryClient.invalidateQueries({ queryKey: ['globalSettings'] });
    if (!keepEdits || isNginxReloadRefusal(error)) setEditedSettings({});
  };

  const updateMutation = useMutation({
    mutationFn: updateGlobalSettings,
    onMutate: clearMessage,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['globalSettings'] });
      setEditedSettings({});
      setSaveMessage({ type: 'success', text: t('messages.saveSuccess') });
    },
    onError: (error: Error) => showFailure(t('messages.saveFailed'), error, true),
  });

  const resetMutation = useMutation({
    mutationFn: resetGlobalSettings,
    onMutate: clearMessage,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['globalSettings'] });
      setEditedSettings({});
      setSaveMessage({ type: 'success', text: t('global.buttons.resetDone') });
    },
    onError: (error: Error) => showFailure(t('global.buttons.resetFailed'), error),
  });

  const presetMutation = useMutation({
    mutationFn: applySettingsPreset,
    onMutate: clearMessage,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['globalSettings'] });
      setEditedSettings({});
      setSaveMessage({ type: 'success', text: t('global.preset.applied') });
    },
    onError: (error: Error) => showFailure(t('global.preset.failed'), error),
  });

  const handleApplyPerformancePreset = async () => {
    const ok = await confirm({
      title: t('global.preset.confirmTitle'),
      description: t('global.preset.confirmBody'),
      confirmLabel: t('global.preset.applyPerformance'),
    });
    if (ok) presetMutation.mutate('performance');
  };

  const handleReset = async () => {
    const ok = await confirm({
      title: t('global.buttons.resetConfirm'),
      description: t('global.buttons.resetConfirmBody'),
      confirmLabel: t('global.buttons.reset'),
      tone: 'danger',
    });
    if (ok) resetMutation.mutate();
  };

  const handleChange = (key: keyof GlobalSettingsType, value: string | number | boolean) => {
    setEditedSettings((prev) => withEdit(prev, settings, key, value));
  };

  const handleSave = () => {
    if (Object.keys(editedSettings).length > 0) {
      updateMutation.mutate(editedSettings);
    }
  };

  const getValue = (key: keyof GlobalSettingsType): string | number | boolean | undefined => {
    return editedSettings[key] !== undefined ? editedSettings[key] : settings?.[key];
  };

  const getNumberValue = (key: keyof GlobalSettingsType, defaultValue: number = 0): number => {
    const val = getValue(key);
    return typeof val === 'number' ? val : defaultValue;
  };

  const getStringValue = (key: keyof GlobalSettingsType, defaultValue: string = ''): string => {
    const val = getValue(key);
    return typeof val === 'string' ? val : defaultValue;
  };

  const getBoolValue = (key: keyof GlobalSettingsType): boolean => {
    const val = getValue(key);
    return typeof val === 'boolean' ? val : false;
  };

  const isModified = Object.keys(editedSettings).length > 0;

  const busy = updateMutation.isPending || resetMutation.isPending || presetMutation.isPending;
  const tabContentProps = { getValue, getNumberValue, getStringValue, getBoolValue, handleChange };

  const tabs: { id: TabType; label: string; icon: React.ReactNode }[] = [
    { id: 'worker', label: t('global.tabs.worker'), icon: <IconCpu /> },
    { id: 'http', label: t('global.tabs.http'), icon: <IconGlobe /> },
    { id: 'performance', label: t('global.tabs.performance'), icon: <IconZap /> },
    { id: 'compression', label: t('global.tabs.compression'), icon: <IconBox /> },
    { id: 'ssl', label: t('global.tabs.ssl'), icon: <IconLock /> },
    { id: 'timeout', label: t('global.tabs.timeout'), icon: <IconPulse /> },
    { id: 'advanced', label: t('global.tabs.advanced'), icon: <IconSettings /> },
  ];

  let body;
  if (isLoading) {
    body = (
      <Card className="flex h-64 items-center justify-center">
        <Spinner label={t('common:status.loading')} />
      </Card>
    );
  } else if (error || !settings) {
    body = (
      <ErrorBanner
        title={t('global.loadFailed')}
        detail={error instanceof Error ? error.message : undefined}
        onRetry={() => refetch()}
      />
    );
  } else {
    body = (
      <Card padding="none">
        <Tabs aria-label={t('navigation:subTabs.settings.global')} className="px-3">
          {tabs.map((tab) => (
            <Tab
              key={tab.id}
              id={`global-tab-${tab.id}`}
              aria-controls="global-tabpanel"
              selected={activeTab === tab.id}
              icon={tab.icon}
              onClick={() => setActiveTab(tab.id)}
            >
              {tab.label}
            </Tab>
          ))}
        </Tabs>
        <div id="global-tabpanel" role="tabpanel" aria-labelledby={`global-tab-${activeTab}`} className="p-5 sm:p-6">
          {/* Without settings:write every field is shown but locked. */}
          <fieldset disabled={!canWrite} className="m-0 min-w-0 border-0 p-0">
            {activeTab === 'worker' && <WorkerTab {...tabContentProps} />}
            {activeTab === 'http' && <HttpTab {...tabContentProps} />}
            {activeTab === 'performance' && <PerformanceTab {...tabContentProps} />}
            {activeTab === 'compression' && <CompressionTab {...tabContentProps} />}
            {activeTab === 'ssl' && <SSLTab {...tabContentProps} />}
            {activeTab === 'timeout' && <TimeoutTab {...tabContentProps} />}
            {activeTab === 'advanced' && <AdvancedTab {...tabContentProps} />}
          </fieldset>
        </div>
      </Card>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('navigation:subTabs.settings.global')}
        description={t('global.description')}
        actions={
          <>
            <Button
              onClick={handleApplyPerformancePreset}
              disabled={!settings || busy || !canWrite}
              loading={presetMutation.isPending}
              title={noPermission ?? t('global.preset.tooltipPerformance')}
            >
              {presetMutation.isPending ? t('global.preset.applying') : t('global.preset.applyPerformance')}
            </Button>
            <Button
              onClick={handleReset}
              disabled={!settings || busy || !canWrite}
              title={noPermission}
              loading={resetMutation.isPending}
            >
              {t('global.buttons.reset')}
            </Button>
            <UnsavedGuard when={isModified && canWrite} />
            <Button
              variant="primary"
              onClick={handleSave}
              disabled={!isModified || busy || !canWrite}
              title={noPermission}
              loading={updateMutation.isPending}
            >
              {updateMutation.isPending ? t('global.buttons.saving') : t('global.buttons.save')}
            </Button>
          </>
        }
      />

      <ResultNotice result={saveMessage} onDismiss={clearMessage} />

      {/* Update check (#190) */}
      <UpdateCheckCard />

      {body}
    </div>
  );
}
