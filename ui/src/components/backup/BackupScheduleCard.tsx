import { useTranslation } from 'react-i18next';
import { HelpTip } from '../common/HelpTip';
import type { SystemSettings, UpdateSystemSettingsRequest } from '../../types/settings';
import type { ActionResult } from '../settings/useActionResult';
import { ResultNotice } from '../settings/ResultNotice';
import { Button, Checkbox, Field, Input, Section } from '../ui';

interface BackupScheduleCardProps {
  systemSettings?: SystemSettings;
  editedSettings: UpdateSystemSettingsRequest;
  onSettingsChange: (key: keyof UpdateSystemSettingsRequest, value: string | number | boolean | object) => void;
  onSave: () => void;
  isModified: boolean;
  isSaving: boolean;
  saveMessage: ActionResult | null;
  onDismissMessage: () => void;
  canWrite: boolean;
}

function HelpLabel({ text, help }: { text: string; help: string }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      {text}
      <HelpTip contentKey={help} ns="settings" />
    </span>
  );
}

export function BackupScheduleCard({
  systemSettings,
  editedSettings,
  onSettingsChange,
  onSave,
  isModified,
  isSaving,
  saveMessage,
  onDismissMessage,
  canWrite,
}: BackupScheduleCardProps) {
  const { t } = useTranslation(['settings', 'common']);

  const getValue = <K extends keyof SystemSettings>(key: K): SystemSettings[K] | undefined => {
    if (key in editedSettings) {
      return (editedSettings as Partial<SystemSettings>)[key] as SystemSettings[K];
    }
    return systemSettings?.[key];
  };

  return (
    <Section
      title={t('backupManager.autoBackup.title')}
      action={
        <Button
          onClick={onSave}
          disabled={!isModified || !canWrite}
          title={canWrite ? undefined : t('common:noPermission')}
          loading={isSaving}
        >
          {isSaving ? t('backupManager.buttons.saving') : t('backupManager.buttons.saveChanges')}
        </Button>
      }
    >
      <ResultNotice result={saveMessage} onDismiss={onDismissMessage} />

      <fieldset disabled={!canWrite} className="m-0 flex min-w-0 flex-col gap-6 border-0 p-0">
        {/* Enable Auto Backup */}
        <div className="flex flex-col gap-1">
          <Checkbox
            checked={getValue('auto_backup_enabled') ?? false}
            onChange={(e) => onSettingsChange('auto_backup_enabled', e.target.checked)}
            label={
              <span className="text-body font-semibold">
                <HelpLabel text={t('backupManager.autoBackup.enable')} help="help.backup.enable" />
              </span>
            }
          />
          <p className="ps-[30px] text-caption text-fg-subtle">{t('backupManager.autoBackup.enableDescription')}</p>
        </div>

        <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
          {/* Schedule */}
          <Field
            label={<HelpLabel text={t('backupManager.autoBackup.schedule')} help="help.backup.schedule" />}
            hint={t('backupManager.autoBackup.scheduleHelp', { default: '0 2 * * *' })}
          >
            <Input
              type="text"
              value={(editedSettings.auto_backup_schedule ?? systemSettings?.auto_backup_schedule) || '0 2 * * *'}
              onChange={(e) => onSettingsChange('auto_backup_schedule', e.target.value)}
              className="font-mono"
              placeholder="0 2 * * *"
            />
          </Field>

          {/* Retention Count */}
          <Field
            label={<HelpLabel text={t('backupManager.autoBackup.retentionCount')} help="help.backup.retention" />}
            hint={t('backupManager.autoBackup.retentionHelp')}
          >
            {(control) => (
              <div className="flex items-center gap-2">
                <div className="w-24">
                  <Input
                    {...control}
                    type="number"
                    min="1"
                    max="100"
                    value={getValue('backup_retention_count') ?? 10}
                    onChange={(e) => onSettingsChange('backup_retention_count', parseInt(e.target.value))}
                  />
                </div>
                <span className="text-body text-fg-muted">{t('backupManager.autoBackup.count')}</span>
              </div>
            )}
          </Field>
        </div>
      </fieldset>
    </Section>
  );
}
