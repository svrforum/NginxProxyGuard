import { useId, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { getSystemSettings, updateSystemSettings } from '../api/settings';
import type { SystemSettings, UpdateSystemSettingsRequest } from '../types/settings';
import { HelpTip } from './common/HelpTip';
import { ErrorBanner } from './proxy-host-list/ErrorBanner';
import LogRawReclaimCard from './settings/LogRawReclaimCard';
import { ResultNotice } from './settings/ResultNotice';
import { useActionResult } from './settings/useActionResult';
import { Button, Card, Field, Input, Notice, PageHeader, Section, Skeleton } from './ui';
import { usePermissions } from '../hooks/usePermissions';

type RetentionKey =
  | 'access_log_retention_days'
  | 'waf_log_retention_days'
  | 'error_log_retention_days'
  | 'system_log_retention_days'
  | 'audit_log_retention_days';

/** The log types in today's order: their label key, default and how the span reads. */
const RETENTION_ROWS: { key: RetentionKey; label: string; def: number; unit: 'years' | 'months' }[] = [
  { key: 'access_log_retention_days', label: 'access', def: 1095, unit: 'years' },
  { key: 'waf_log_retention_days', label: 'waf', def: 90, unit: 'months' },
  { key: 'error_log_retention_days', label: 'error', def: 30, unit: 'months' },
  { key: 'system_log_retention_days', label: 'system', def: 30, unit: 'months' },
  { key: 'audit_log_retention_days', label: 'audit', def: 1095, unit: 'years' },
];

const PRESETS: { key: 'default' | 'extended' | 'minimal'; values: Record<RetentionKey, number> }[] = [
  {
    key: 'default',
    values: {
      access_log_retention_days: 1095,
      waf_log_retention_days: 90,
      error_log_retention_days: 30,
      system_log_retention_days: 30,
      audit_log_retention_days: 1095,
    },
  },
  {
    key: 'extended',
    values: {
      access_log_retention_days: 365,
      waf_log_retention_days: 180,
      error_log_retention_days: 90,
      system_log_retention_days: 90,
      audit_log_retention_days: 1825,
    },
  },
  {
    key: 'minimal',
    values: {
      access_log_retention_days: 30,
      waf_log_retention_days: 30,
      error_log_retention_days: 7,
      system_log_retention_days: 7,
      audit_log_retention_days: 365,
    },
  },
];

function RetentionRow({
  label,
  days,
  span,
  onChange,
}: {
  label: string;
  days: number;
  span: string;
  onChange: (days: number) => void;
}) {
  const { t } = useTranslation('settings');
  const id = useId();
  const k = (key: string) => `system.maintenance.retention.${key}`;
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-3.5 py-3">
      <div className="min-w-0 flex-1 basis-60">
        <span className="inline-flex items-center gap-1.5">
          <label htmlFor={id} className="text-body font-semibold text-fg">
            {t(k(label))}
          </label>
          <HelpTip contentKey={`help.maintenance.${label}`} ns="settings" />
        </span>
        <p id={`${id}-desc`} className="text-caption text-fg-subtle">
          {t(k(`${label}Desc`))}
        </p>
      </div>
      <div className="flex shrink-0 items-center gap-2">
        <div className="w-24">
          <Input
            id={id}
            type="number"
            min="1"
            max="3650"
            value={days}
            aria-describedby={`${id}-desc`}
            onChange={(e) => onChange(parseInt(e.target.value))}
            className="text-right"
          />
        </div>
        <span className="w-8 text-body text-fg-muted">{t(k('days'))}</span>
        <span className="w-16 rounded-badge bg-chip px-2 py-1 text-center text-caption font-medium text-fg-muted">{span}</span>
      </div>
    </div>
  );
}

export default function MaintenanceSettings() {
  const { t } = useTranslation(['settings', 'navigation', 'common']);
  const canWrite = usePermissions().can('settings:write');
  const queryClient = useQueryClient();
  const [editedSettings, setEditedSettings] = useState<UpdateSystemSettingsRequest>({});
  const [saveMessage, setSaveMessage, clearMessage] = useActionResult();

  const { data: settings, isLoading, error, refetch } = useQuery({
    queryKey: ['systemSettings'],
    queryFn: getSystemSettings,
  });

  const updateMutation = useMutation({
    mutationFn: updateSystemSettings,
    onMutate: clearMessage,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['systemSettings'] });
      setEditedSettings({});
      setSaveMessage({ type: 'success', text: t('messages.saveSuccess') });
    },
    onError: (err: Error) => {
      setSaveMessage({ type: 'error', text: `${t('messages.saveFailed')}: ${err.message}` });
    },
  });

  const handleChange = (key: keyof UpdateSystemSettingsRequest, value: string | number | boolean | object) => {
    setEditedSettings((prev) => ({ ...prev, [key]: value }));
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

  // Retention shown as years or months next to the days.
  const getRetentionDisplay = (days: number, unit: 'years' | 'months') => {
    if (unit === 'years') return `${Math.round((days / 365) * 10) / 10}${t('system.maintenance.retention.years')}`;
    return `${Math.round((days / 30) * 10) / 10}${t('system.maintenance.retention.months')}`;
  };

  let body;
  if (isLoading) {
    body = (
      <Card>
        <Skeleton className="h-64" />
      </Card>
    );
  } else if (error || !settings) {
    body = (
      <ErrorBanner
        title={t('system.maintenance.loadFailed')}
        detail={error instanceof Error ? error.message : undefined}
        onRetry={() => refetch()}
      />
    );
  } else {
    body = (
      // Without settings:write every field is shown but locked.
      <fieldset disabled={!canWrite} className="m-0 flex min-w-0 flex-col gap-4 border-0 p-0">
        {/* Log Retention Settings */}
        <Section title={t('system.maintenance.retention.title')} description={t('system.maintenance.retention.description')}>
          <div className="divide-y divide-subtle rounded-control border border-subtle">
            {RETENTION_ROWS.map((row) => {
              const days = getValue(row.key) ?? row.def;
              return (
                <RetentionRow
                  key={row.key}
                  label={row.label}
                  days={days}
                  span={getRetentionDisplay(days, row.unit)}
                  onChange={(value) => handleChange(row.key, value)}
                />
              );
            })}
          </div>

          {/* Quick Presets: they fill the fields; Save applies them. */}
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-body font-medium text-fg-muted">{t('system.maintenance.presets.label')}</span>
            {PRESETS.map((preset) => (
              <Button
                key={preset.key}
                size="sm"
                onClick={() => {
                  for (const [key, value] of Object.entries(preset.values)) handleChange(key as RetentionKey, value);
                }}
              >
                {t(`system.maintenance.presets.${preset.key}`)}
              </Button>
            ))}
          </div>
        </Section>

        {/* Stats & Backup Retention */}
        <Section title={t('system.maintenance.other.title')}>
          <Field
            label={
              <span className="inline-flex items-center gap-1.5">
                {t('system.maintenance.other.stats.label')}
                <HelpTip contentKey="help.maintenance.stats" ns="settings" />
              </span>
            }
            hint={t('system.maintenance.other.stats.description')}
          >
            {(control) => (
              <div className="flex items-center gap-2">
                <div className="w-24">
                  <Input
                    {...control}
                    type="number"
                    min="1"
                    max="365"
                    value={getValue('stats_retention_days') ?? 90}
                    onChange={(e) => handleChange('stats_retention_days', parseInt(e.target.value))}
                    className="text-right"
                  />
                </div>
                <span className="text-body text-fg-muted">{t('system.maintenance.retention.days')}</span>
              </div>
            )}
          </Field>
          <Notice tone="info">{t('system.maintenance.other.backupHint')}</Notice>
        </Section>
      </fieldset>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('navigation:subTabs.settings.maintenance')}
        description={t('system.maintenance.description')}
        actions={
          <Button
            variant="primary"
            onClick={handleSave}
            disabled={!isModified || !canWrite}
            title={canWrite ? undefined : t('common:noPermission')}
            loading={updateMutation.isPending}
          >
            {updateMutation.isPending ? t('system.buttons.saving') : t('system.buttons.save')}
          </Button>
        }
      />

      <ResultNotice result={saveMessage} onDismiss={clearMessage} />

      {body}

      {/* Raw log copies kept in old compressed logs */}
      <LogRawReclaimCard />
    </div>
  );
}
