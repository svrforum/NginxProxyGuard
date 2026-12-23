import { useId, useState } from 'react';
import { Trans, useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  getSystemLogConfig,
  updateSystemLogConfig,
} from '../api/settings';
import type { SystemLogConfig } from '../types/settings';
import { usePermissions } from '../hooks/usePermissions';
import { HelpTip } from './common/HelpTip';
import { OfferedLink } from './common/OfferedLink';
import { Button, Card, CardHeader, Checkbox, Field, IconInfo, Notice, PageHeader, Select, Spinner, Textarea } from './ui';
import { UnsavedGuard } from './shell/UnsavedGuard';

const CONTAINERS = ['npg-proxy', 'npg-api', 'npg-db', 'npg-ui'];
const LEVELS = ['debug', 'info', 'warn', 'error', 'fatal'] as const;

const splitPatterns = (text: string) => text.split('\n').filter((s) => s.trim());

export default function SystemLogSettings() {
  const queryClient = useQueryClient();
  const { t } = useTranslation('settings');
  const id = useId();
  const { can } = usePermissions();
  const canWrite = can('settings:write');
  const noPermission = canWrite ? undefined : t('common:noPermission');
  const [editedLogConfig, setEditedLogConfig] = useState<Partial<SystemLogConfig>>({});
  const [excludePatternsText, setExcludePatternsText] = useState<string | null>(null);
  const [saveMessage, setSaveMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const { data: systemLogConfig, isLoading } = useQuery({
    queryKey: ['systemLogConfig'],
    queryFn: getSystemLogConfig,
  });

  const updateLogConfigMutation = useMutation({
    mutationFn: updateSystemLogConfig,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['systemLogConfig'] });
      setEditedLogConfig({});
      setExcludePatternsText(null);
      setSaveMessage({ type: 'success', text: t('messages.saveSuccess') });
      setTimeout(() => setSaveMessage(null), 3000);
    },
    onError: (error: Error) => {
      setSaveMessage({ type: 'error', text: `${t('messages.saveFailed')}: ${error.message}` });
      setTimeout(() => setSaveMessage(null), 5000);
    },
  });

  const getLogConfigValue = <K extends keyof SystemLogConfig>(key: K): SystemLogConfig[K] | undefined => {
    if (key === 'levels') {
      return undefined; // Handle levels separately
    }
    if (key in editedLogConfig) {
      return (editedLogConfig as Partial<SystemLogConfig>)[key] as SystemLogConfig[K];
    }
    return systemLogConfig?.[key];
  };

  // Patterns typed but not yet blurred count as a change too, so Save is
  // live while the cursor is still in the box and saves what is there.
  const pendingEdits: Partial<SystemLogConfig> =
    excludePatternsText !== null
      ? { ...editedLogConfig, exclude_patterns: splitPatterns(excludePatternsText) }
      : editedLogConfig;
  const isModified = (Object.keys(pendingEdits) as (keyof SystemLogConfig)[]).some(
    (key) => JSON.stringify(pendingEdits[key]) !== JSON.stringify(systemLogConfig?.[key]),
  );

  const handleSave = () => {
    if (isModified && systemLogConfig) {
      updateLogConfigMutation.mutate({
        ...systemLogConfig,
        ...pendingEdits,
        levels: {
          ...systemLogConfig.levels,
          ...(pendingEdits.levels || {}),
        },
      });
    }
  };

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center">
        <Spinner />
      </div>
    );
  }

  const patternCount = (pendingEdits.exclude_patterns ?? systemLogConfig?.exclude_patterns ?? []).length;

  return (
    <div className="flex flex-col gap-4">
      <UnsavedGuard when={isModified && canWrite} />
      <PageHeader
        title={t('system.systemlogs.title')}
        description={t('system.systemlogs.description')}
        actions={
          <Button
            variant="primary"
            onClick={handleSave}
            loading={updateLogConfigMutation.isPending}
            disabled={!canWrite || !isModified}
            title={noPermission}
          >
            {updateLogConfigMutation.isPending ? t('system.buttons.saving') : t('system.buttons.save')}
          </Button>
        }
      />
      {/* Retention is set with the other log types in Maintenance, not here. */}
      <p className="-mt-2 flex items-start gap-1.5 text-caption text-fg-subtle">
        <IconInfo size={14} className="mt-px shrink-0" aria-hidden="true" />
        <span>
          <Trans
            t={t}
            i18nKey="system.systemlogs.retentionHint"
            components={{ maint: <OfferedLink to="/settings/maintenance" /> }}
          />
        </span>
      </p>

      {saveMessage && (
        <Notice tone={saveMessage.type === 'success' ? 'success' : 'danger'} role={saveMessage.type === 'success' ? 'status' : 'alert'}>
          {saveMessage.text}
        </Notice>
      )}

      <Card padding="md">
        <Checkbox
          checked={getLogConfigValue('enabled') ?? true}
          onChange={(e) => setEditedLogConfig((prev) => ({ ...prev, enabled: e.target.checked }))}
          disabled={!canWrite}
          className="items-start"
          label={
            <span className="flex flex-col gap-0.5">
              <span className="text-label">{t('system.systemlogs.enable.label', 'Enable System Log Collection')}</span>
              <span className="text-caption text-fg-subtle">
                {t('system.systemlogs.enable.description', 'Collect logs from docker containers')}
              </span>
            </span>
          }
        />
      </Card>

      <Card padding="md" className="flex flex-col gap-4">
        <CardHeader
          level={2}
          title={
            <span className="inline-flex items-center gap-1.5">
              {t('system.systemlogs.levels.title', 'Container Log Levels')}
              <HelpTip contentKey="system.systemlogs.help.levels" ns="settings" />
            </span>
          }
        />
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          {CONTAINERS.map((container) => {
            const currentLevel = editedLogConfig.levels?.[container] || systemLogConfig?.levels?.[container] || 'info';
            return (
              <Field key={container} label={<span className="font-mono">{container}</span>}>
                <Select
                  value={currentLevel}
                  disabled={!canWrite}
                  onChange={(e) => {
                    const newLevels = {
                      ...(systemLogConfig?.levels || {}),
                      ...(editedLogConfig.levels || {}),
                      [container]: e.target.value,
                    };
                    setEditedLogConfig((prev) => ({ ...prev, levels: newLevels }));
                  }}
                >
                  {LEVELS.map((level) => (
                    <option key={level} value={level}>{t(`system.systemlogs.levels.${level}`)}</option>
                  ))}
                </Select>
              </Field>
            );
          })}
        </div>
      </Card>

      <Card padding="md" className="flex flex-col gap-3">
        <CardHeader
          level={2}
          title={
            <span className="inline-flex items-center gap-1.5">
              <label htmlFor={`${id}exclude`}>{t('system.systemlogs.exclude.label', 'Exclude Patterns')}</label>
              <HelpTip contentKey="system.systemlogs.help.exclude" ns="settings" />
            </span>
          }
          description={t('system.systemlogs.exclude.detailDescription', 'Log messages matching these patterns (regex) will be ignored. One pattern per line.')}
          action={t('system.systemlogs.exclude.count', { count: patternCount })}
        />
        <Textarea
          id={`${id}exclude`}
          value={excludePatternsText !== null
            ? excludePatternsText
            : (editedLogConfig.exclude_patterns !== undefined
              ? editedLogConfig.exclude_patterns
              : systemLogConfig?.exclude_patterns || []
            ).join('\n')}
          onChange={(e) => setExcludePatternsText(e.target.value)}
          onBlur={(e) => {
            setEditedLogConfig((prev) => ({ ...prev, exclude_patterns: splitPatterns(e.target.value) }));
            setExcludePatternsText(null);
          }}
          disabled={!canWrite}
          className="font-mono text-caption"
          rows={6}
          placeholder={t('system.systemlogs.exclude.placeholder', '^/health\nHEAD /')}
        />
      </Card>
    </div>
  );
}
