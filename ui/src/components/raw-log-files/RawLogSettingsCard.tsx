import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { getSystemSettings, updateSystemSettings } from '../../api/settings';
import type { SystemSettings, UpdateSystemSettingsRequest } from '../../types/settings';
import { usePermissions } from '../../hooks/usePermissions';
import type { RawLogUsage } from '../../types/rawLogFiles';
import RawLogUsageEstimate from './RawLogUsageEstimate';
import { RAW_LOG_LIMITS, inRawLogRange, type RawLogLimitedField, type RawLogMessage } from './shared';
import { Button, Card, CardHeader, Checkbox, Field, Input, Notice } from '../ui';

interface RawLogSettingsCardProps {
  /** Disk use measured by the server (GET /log-files), for the estimate. */
  usage: RawLogUsage | undefined;
  onMessage: (message: RawLogMessage) => void;
}

/**
 * Rotation settings for the raw nginx log files: the size that triggers an
 * early cut, the retention in days and compression. The rotated-file count is
 * gone from the form — retention is by age now, and the count is a
 * server-side safety cap the operator never sets.
 */
export default function RawLogSettingsCard({ usage, onMessage }: RawLogSettingsCardProps) {
  const { t } = useTranslation('logs');
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const canWrite = can('settings:write');
  const [edited, setEdited] = useState<UpdateSystemSettingsRequest>({});

  const { data: settings } = useQuery({
    queryKey: ['systemSettings'],
    queryFn: getSystemSettings,
  });

  const updateMutation = useMutation({
    mutationFn: updateSystemSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['systemSettings'] });
      queryClient.invalidateQueries({ queryKey: ['logFiles'] });
      setEdited({});
      onMessage({ type: 'success', text: t('rawFiles.saveSuccess') });
    },
    onError: (error: Error) => {
      // The server names the field and the accepted range.
      onMessage({ type: 'error', text: t('rawFiles.saveFail', { error: error.message }) });
    },
  });

  const getValue = <K extends keyof SystemSettings>(key: K): SystemSettings[K] | undefined => {
    if (key in edited) {
      return (edited as Partial<SystemSettings>)[key] as SystemSettings[K];
    }
    return settings?.[key];
  };

  const handleChange = (key: keyof UpdateSystemSettingsRequest, value: number | boolean) => {
    setEdited((prev) => ({ ...prev, [key]: value }));
  };

  // Only fields this edit changes are checked, like on the server: a stored
  // legacy value outside the range must not block saving something else.
  const invalidFields = (Object.keys(RAW_LOG_LIMITS) as RawLogLimitedField[]).filter(
    (field) => field in edited && !inRawLogRange(field, edited[field]),
  );
  const isModified = Object.keys(edited).length > 0;

  const numberField = (field: RawLogLimitedField, label: string, description: string) => {
    const { min, max } = RAW_LOG_LIMITS[field];
    const invalid = invalidFields.includes(field);
    const value = getValue(field);
    return (
      <Field label={label} hint={description} error={invalid ? t('rawFiles.settings.rangeHint', { min, max }) : undefined}>
        <Input
          id={`raw-log-${field}`}
          type="number"
          inputMode="numeric"
          min={min}
          max={max}
          value={Number.isFinite(value) ? (value as number) : ''}
          disabled={!canWrite}
          onChange={(e) => handleChange(field, e.target.value === '' ? Number.NaN : Number(e.target.value))}
          className="tabular-nums sm:max-w-40"
        />
      </Field>
    );
  };

  return (
    <Card padding="md" className="flex flex-col gap-4">
      <CardHeader title={t('rawFiles.settings.title')} />

      {/* Raw log storage is mandatory since v2.17.1, see EnsureRawLogEnabled */}
      <Notice tone="success">
        <p className="font-semibold">{t('rawFiles.settings.alwaysOnLabel', { defaultValue: 'Raw 로그 저장 항상 활성화' })}</p>
        <p className="mt-0.5 text-caption">{t('rawFiles.settings.alwaysOnDescription', { defaultValue: 'v2.17.1 부터 LogCollector가 /etc/nginx/logs/access_raw.log를 직접 읽기 때문에 raw 로그 저장은 항상 활성화됩니다. 보관 기간 / 회전 / 압축은 아래에서 조정할 수 있습니다.' })}</p>
      </Notice>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        {numberField('raw_log_max_size_mb', t('rawFiles.settings.maxSize'), t('rawFiles.settings.maxSizeDesc'))}
        {numberField('raw_log_retention_days', t('rawFiles.settings.retention'), t('rawFiles.settings.retentionDesc'))}
      </div>

      <Checkbox
        checked={getValue('raw_log_compress_rotated') ?? true}
        disabled={!canWrite}
        onChange={(e) => handleChange('raw_log_compress_rotated', e.target.checked)}
        className="items-start"
        label={
          <span className="flex flex-col gap-0.5">
            <span className="text-label">{t('rawFiles.settings.compress')}</span>
            <span className="text-caption text-fg-subtle">{t('rawFiles.settings.compressDesc')}</span>
          </span>
        }
      />

      <RawLogUsageEstimate usage={usage} retentionDays={getValue('raw_log_retention_days') ?? usage?.retention_days ?? 7} />

      <div>
          <Button
            variant="primary"
            onClick={() => updateMutation.mutate(edited)}
            loading={updateMutation.isPending}
            disabled={!canWrite || !isModified || invalidFields.length > 0}
            title={canWrite ? undefined : t('common:noPermission')}
          >
            {updateMutation.isPending ? t('rawFiles.settings.saving') : t('rawFiles.settings.save')}
          </Button>
      </div>
    </Card>
  );
}
