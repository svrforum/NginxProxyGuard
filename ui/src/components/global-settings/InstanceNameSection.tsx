import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { getSystemSettings, updateSystemSettings } from '../../api/settings';
import { usePermissions } from '../../hooks/usePermissions';
import { ResultNotice } from '../settings/ResultNotice';
import { useActionResult } from '../settings/useActionResult';
import { Button, Field, Input } from '../ui';
import { SettingGroup } from './SettingFields';
import { UnsavedGuard } from '../shell/UnsavedGuard';

const MAX_LENGTH = 32;

/**
 * The instance name (#369), shown in the header and the browser tab to tell
 * several NPG installs apart. Like ErrorPageLanguageSection it lives in
 * system_settings, so it reads and saves on its own.
 */
export default function InstanceNameSection() {
  const { t } = useTranslation(['settings', 'common']);
  // Hiding is a convenience; the API refuses the save without settings:write.
  const canWrite = usePermissions().can('settings:write');
  const queryClient = useQueryClient();
  const [editedValue, setEditedValue] = useState<string | null>(null);
  const [saveMessage, setSaveMessage, clearMessage] = useActionResult();

  const { data: systemSettings } = useQuery({
    queryKey: ['systemSettings'],
    queryFn: getSystemSettings,
  });

  const savedValue = systemSettings?.instance_name ?? '';
  const currentValue = editedValue ?? savedValue;
  const isModified = editedValue !== null && editedValue.trim() !== savedValue;

  const saveMutation = useMutation({
    mutationFn: (name: string) => updateSystemSettings({ instance_name: name }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['systemSettings'] });
      queryClient.invalidateQueries({ queryKey: ['instance'] });
      setEditedValue(null);
      setSaveMessage({ type: 'success', text: t('messages.saveSuccess') });
    },
    onError: (err: Error) => {
      setSaveMessage({ type: 'error', text: `${t('messages.saveFailed')}: ${err.message}` });
    },
  });

  return (
    <SettingGroup
      divided
      title={t('global.advanced.instanceName.title')}
      description={t('global.advanced.instanceName.description')}
    >
      <Field label={t('global.advanced.instanceName.label')} hint={t('global.advanced.instanceName.help', { max: MAX_LENGTH })}>
        {(control) => (
          <div className="flex gap-2">
            <Input
              {...control}
              className="min-w-0 flex-1"
              type="text"
              value={currentValue}
              maxLength={MAX_LENGTH}
              placeholder={t('global.advanced.instanceName.placeholder')}
              onChange={(e) => setEditedValue(e.target.value)}
              disabled={!canWrite || saveMutation.isPending}
            />
            <UnsavedGuard when={isModified && canWrite} />
            {canWrite && (
              <Button
                onClick={() => editedValue !== null && saveMutation.mutate(editedValue.trim())}
                disabled={!isModified}
                loading={saveMutation.isPending}
              >
                {t('common:buttons.save')}
              </Button>
            )}
          </div>
        )}
      </Field>
      <ResultNotice result={saveMessage} onDismiss={clearMessage} />
    </SettingGroup>
  );
}
