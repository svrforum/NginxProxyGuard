import { useEffect, useState } from 'react';
import { usePermissions } from '../../hooks/usePermissions';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { getSystemSettings, updateSystemSettings } from '../../api/settings';
import { ResultNotice } from '../settings/ResultNotice';
import { useActionResult } from '../settings/useActionResult';
import { Button, Field, Select } from '../ui';
import { SettingGroup } from './SettingFields';
import { UnsavedGuard } from '../shell/UnsavedGuard';

const ERROR_PAGE_LANGUAGE_OPTIONS = [
  { value: 'auto', label: 'Auto (browser language)', labelKo: '자동 (브라우저 언어)' },
  { value: 'ko', label: '한국어', labelKo: '한국어' },
  { value: 'en', label: 'English', labelKo: 'English' },
];

/**
 * Self-contained section that renders inside the Global Settings > Advanced tab.
 *
 * The underlying column (`ui_error_page_language`) lives in the `system_settings`
 * table, not `global_settings`, so the parent tab's data accessors cannot reach
 * it. This component owns its own React Query cache key (`systemSettings`) and
 * a separate save button to keep the read/write flow decoupled from the main
 * Global Settings form.
 */
export default function ErrorPageLanguageSection() {
  const { t, i18n } = useTranslation(['settings', 'common']);
  const canWrite = usePermissions().can('settings:write');
  const queryClient = useQueryClient();
  const [editedValue, setEditedValue] = useState<string | null>(null);
  const [saveMessage, setSaveMessage, clearMessage] = useActionResult();

  const { data: systemSettings } = useQuery({
    queryKey: ['systemSettings'],
    queryFn: getSystemSettings,
  });

  const currentValue = editedValue ?? systemSettings?.ui_error_page_language ?? 'auto';
  const isModified = editedValue !== null && editedValue !== (systemSettings?.ui_error_page_language ?? 'auto');

  // Reset local edit when the underlying fetched value changes (e.g. after save invalidates the query)
  useEffect(() => {
    if (systemSettings?.ui_error_page_language !== undefined && editedValue === null) {
      setEditedValue(null); // keep it at null; we render currentValue from the fetched value directly
    }
  }, [systemSettings?.ui_error_page_language, editedValue]);

  const saveMutation = useMutation({
    mutationFn: (lang: string) => updateSystemSettings({ ui_error_page_language: lang }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['systemSettings'] });
      setEditedValue(null);
      setSaveMessage({ type: 'success', text: t('messages.saveSuccess') });
    },
    onError: (err: Error) => {
      setSaveMessage({ type: 'error', text: `${t('messages.saveFailed')}: ${err.message}` });
    },
  });

  const handleSave = () => {
    if (editedValue !== null) {
      saveMutation.mutate(editedValue);
    }
  };

  return (
    <SettingGroup
      divided
      title={t('global.advanced.errorPageLanguage.title')}
      description={t('global.advanced.errorPageLanguage.description')}
    >
      <Field label={t('global.advanced.errorPageLanguage.label')} hint={t('global.advanced.errorPageLanguage.help')}>
        {(control) => (
          <div className="flex gap-2">
            <Select
              {...control}
              className="min-w-0 flex-1"
              value={currentValue}
              onChange={(e) => setEditedValue(e.target.value)}
              disabled={!canWrite || saveMutation.isPending}
            >
              {ERROR_PAGE_LANGUAGE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {i18n.language === 'ko' ? opt.labelKo : opt.label}
                </option>
              ))}
            </Select>
            <UnsavedGuard when={isModified && canWrite} />
            <Button
              onClick={handleSave}
              disabled={!isModified || !canWrite}
              title={canWrite ? undefined : t('common:noPermission')}
              loading={saveMutation.isPending}
            >
              {t('common:buttons.save')}
            </Button>
          </div>
        )}
      </Field>
      <ResultNotice result={saveMessage} onDismiss={clearMessage} />
    </SettingGroup>
  );
}
