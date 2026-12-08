import { useId, useState, type ReactNode } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import {
  getSystemSettings,
  updateSystemSettings,
  testACME,
} from '../api/settings';
import type { SystemSettings, UpdateSystemSettingsRequest } from '../types/settings';
import { HelpTip } from './common/HelpTip';
import { ErrorBanner } from './proxy-host-list/ErrorBanner';
import { usePermissions } from '../hooks/usePermissions';
import { Button, Field, IconAlert, IconCheck, Input, Notice, PageHeader, Section, Skeleton, Switch, cx } from './ui';

/** An on/off setting: label and description on the left, the switch on the right. */
function ToggleRow({
  label,
  description,
  checked,
  onChange,
  disabled,
  title,
}: {
  label: ReactNode;
  description: ReactNode;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  title?: string;
}) {
  const labelId = useId();
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <p id={labelId} className="text-sm font-semibold text-fg">
          {label}
        </p>
        <div className="mt-0.5 text-caption text-fg-subtle">{description}</div>
      </div>
      <Switch checked={checked} onChange={onChange} disabled={disabled} title={title} aria-labelledby={labelId} className="mt-0.5" />
    </div>
  );
}

const testTones = { ok: 'success', pending: 'warning', disabled: 'info' } as const;

export default function SSLACMESettings() {
  const { t } = useTranslation(['settings', 'common']);
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const canWrite = can('settings:write');
  const noPermission = canWrite ? undefined : t('common:noPermission');
  const [editedSettings, setEditedSettings] = useState<UpdateSystemSettingsRequest>({});
  const [saveMessage, setSaveMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const { data: settings, isLoading, error, refetch } = useQuery({
    queryKey: ['systemSettings'],
    queryFn: getSystemSettings,
  });

  const updateMutation = useMutation({
    mutationFn: updateSystemSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['systemSettings'] });
      setEditedSettings({});
      setSaveMessage({ type: 'success', text: t('system.acme.saveSuccess') });
      setTimeout(() => setSaveMessage(null), 3000);
    },
    onError: (error: Error) => {
      // Stays until dismissed: a failure that vanishes after 5s is easy to miss.
      setSaveMessage({ type: 'error', text: t('system.acme.saveFailed', { error: error.message }) });
    },
  });

  const testACMEMutation = useMutation({
    mutationFn: testACME,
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
  const staging = getValue('acme_staging') ?? false;
  const testResult = testACMEMutation.data;

  const header = (
    <PageHeader
      title={t('system.tabs.acme')}
      description={t('system.acme.enable.description')}
      actions={
        <Button
          variant="primary"
          onClick={handleSave}
          loading={updateMutation.isPending}
          disabled={!isModified || !canWrite}
          title={noPermission}
        >
          {updateMutation.isPending ? t('system.buttons.saving') : t('system.buttons.save')}
        </Button>
      }
    />
  );

  if (isLoading) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Section aria-hidden="true">
          <Skeleton className="h-5 w-1/3" />
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-5 w-1/2" />
        </Section>
      </div>
    );
  }

  if (error && !settings) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <ErrorBanner title={t('common:messages.loadingError')} detail={(error as Error).message} onRetry={() => refetch()} />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {header}

      {/* Save Message */}
      {saveMessage &&
        (saveMessage.type === 'success' ? (
          <Notice role="status" tone="success">
            {saveMessage.text}
          </Notice>
        ) : (
          <ErrorBanner title={saveMessage.text} onDismiss={() => setSaveMessage(null)} />
        ))}

      {/* Test ACME Result */}
      {testResult && (
        <Notice role="status" tone={testTones[testResult.status as keyof typeof testTones] ?? 'info'}>
          {t(`system.acme.testResult.${testResult.status}`, { defaultValue: testResult.message })}
        </Notice>
      )}
      {testACMEMutation.error && (
        <Notice role="alert" tone="danger">
          {testACMEMutation.error.message}
        </Notice>
      )}

      <Section>
        <ToggleRow
          label={t('system.acme.enable.label')}
          description={t('system.acme.enable.description')}
          checked={getValue('acme_enabled') ?? true}
          onChange={(v) => handleChange('acme_enabled', v)}
          disabled={!canWrite}
          title={noPermission}
        />

        <Field
          label={
            <span className="inline-flex items-center">
              {t('system.acme.email.label')}
              <HelpTip contentKey="help.acme.email" ns="settings" />
            </span>
          }
          hint={t('system.acme.email.help')}
        >
          <Input
            type="email"
            value={(editedSettings.acme_email ?? settings?.acme_email) || ''}
            onChange={(e) => handleChange('acme_email', e.target.value)}
            placeholder={t('system.acme.email.placeholder')}
            disabled={!canWrite}
          />
        </Field>

        {/* Staging issues untrusted certificates: say so in warning colour, with an icon, while it is on. */}
        <ToggleRow
          label={
            <span className="inline-flex items-center">
              {t('system.acme.staging.label')}
              <HelpTip contentKey="help.acme.staging" ns="settings" />
            </span>
          }
          description={
            <span className={cx('inline-flex items-start gap-1.5', staging && 'font-medium text-warning')}>
              {staging && <IconAlert size={14} className="mt-[2px]" />}
              {t('system.acme.staging.description')}
            </span>
          }
          checked={staging}
          onChange={(v) => handleChange('acme_staging', v)}
          disabled={!canWrite}
          title={noPermission}
        />
      </Section>

      <Section title={t('system.acme.autoRenew.title')}>
        <ToggleRow
          label={t('system.acme.autoRenew.enableLabel')}
          description={t('system.acme.autoRenew.enableDescription')}
          checked={getValue('acme_auto_renew') ?? true}
          onChange={(v) => handleChange('acme_auto_renew', v)}
          disabled={!canWrite}
          title={noPermission}
        />

        <Field
          label={
            <span className="inline-flex items-center">
              {t('system.acme.autoRenew.daysBeforeLabel')}
              <HelpTip contentKey="help.acme.renewBefore" ns="settings" />
            </span>
          }
          hint={t('system.acme.autoRenew.help')}
        >
          {(control) => (
            <span className="flex items-center gap-2">
              <span className="w-24">
                <Input
                  {...control}
                  type="number"
                  min="1"
                  max="60"
                  value={getValue('acme_renew_days_before') ?? 30}
                  onChange={(e) => handleChange('acme_renew_days_before', parseInt(e.target.value))}
                  disabled={!canWrite}
                  className="text-end tabular-nums"
                />
              </span>
              <span className="text-sm text-fg-subtle">{t('system.acme.autoRenew.daysBeforeHelp')}</span>
            </span>
          )}
        </Field>
      </Section>

      <div>
        <Button
          leadingIcon={<IconCheck />}
          onClick={() => testACMEMutation.mutate()}
          loading={testACMEMutation.isPending}
          disabled={!canWrite}
          title={noPermission}
        >
          {testACMEMutation.isPending ? t('system.buttons.test.testing') : t('system.acme.testButton')}
        </Button>
      </div>
    </div>
  );
}

