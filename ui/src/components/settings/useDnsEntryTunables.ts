import { useEffect, useState, type FormEvent } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { updateSystemSettings } from '../../api/settings';
import type { DNSEntrySettings } from '../../types/dnsEntries';
import { useConfirm } from '../ui';
import { dnsEntrySettingsPatch, invalidDnsEntryFields, type DnsEntrySettingsDraft } from './dnsEntryLimits';
import type { DnsNotice } from './dnsEntryOverview';
import { holdUnsavedChanges } from '../../utils/unsavedChanges';

/**
 * The draft of the domain entry tunables, held by the page so its Save can sit
 * in the page header like every other settings page while the fields stay in
 * their card. A save sends only the keys that changed; the server merges them
 * over what is stored.
 */
export function useDnsEntryTunables(
  stored: DNSEntrySettings | undefined,
  canWrite: boolean,
  onMessage: (notice: DnsNotice) => void,
) {
  const { t } = useTranslation(['dnsEntries', 'common']);
  const queryClient = useQueryClient();
  const confirm = useConfirm();
  const [draft, setDraft] = useState<DnsEntrySettingsDraft>({});

  const values = stored ? { ...stored, ...draft } : undefined;
  const invalid = invalidDnsEntryFields(draft);
  const patch = stored ? dnsEntrySettingsPatch(stored, draft) : {};
  const modified = Object.keys(patch).length > 0;
  useEffect(() => (modified && canWrite ? holdUnsavedChanges() : undefined), [modified, canWrite]);
  const turningOff = !!stored?.enabled && values?.enabled === false;
  const turningOn = !!stored && !stored.enabled && values?.enabled === true;

  const save = useMutation({
    mutationFn: (changes: DnsEntrySettingsDraft) => updateSystemSettings({ dns_entry_settings: changes }),
    onSuccess: () => {
      // Two query keys hold GET /system-settings, and the overview carries the
      // settings in effect.
      queryClient.invalidateQueries({ queryKey: ['systemSettings'] });
      queryClient.invalidateQueries({ queryKey: ['system-settings'] });
      queryClient.invalidateQueries({ queryKey: ['dns-entries'] });
      setDraft({});
      onMessage({ tone: 'success', text: t('settings.saved') });
    },
    onError: (error: Error) => {
      // The server's sentence names the key and its range.
      onMessage({ tone: 'error', text: t('settings.saveFailed', { error: error.message }) });
    },
  });

  const canSave = canWrite && modified && invalid.length === 0 && !save.isPending;

  // Enter in a field submits too; the same checks as the button apply.
  // Turning domain entries off shuts out everyone who comes in by a domain,
  // so that one save asks first.
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canSave) return;
    if (turningOff) {
      const ok = await confirm({
        title: t('settings.turnOffConfirmTitle'),
        description: t('settings.turningOff'),
        confirmLabel: t('settings.turnOffConfirm'),
        tone: 'danger',
      });
      if (!ok) return;
    }
    save.mutate(patch);
  };

  return { draft, setDraft, values, invalid, modified, turningOff, turningOn, canSave, isSaving: save.isPending, submit };
}

export type DnsEntryTunables = ReturnType<typeof useDnsEntryTunables>;
