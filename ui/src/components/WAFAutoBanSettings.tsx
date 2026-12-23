import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { confirmTrustedDNS, getSystemSettings, updateSystemSettings } from '../api/settings';
import type { SystemSettings, UpdateSystemSettingsRequest } from '../types/settings';
import { usePermissions } from '../hooks/usePermissions';
import { HelpTip } from './common/HelpTip';
import { DnsHostnamesField } from './common/dns/DnsHostnamesField';
import { IgnoredEntries } from './common/dns/IgnoredEntries';
import { dnsNeedsPolling } from './common/dns/dnsName';
import {
  DNS_POLL_MS,
  dnsNamesErrorsOf,
  domainLikeEntries,
  ignoredStillIn,
  withName,
  withoutLine,
  type DnsNamesError,
} from './common/dns/dnsListField';
import { isIPOrCIDR } from './proxy-host/tabs/security/priorityAllowEntries';
import { BAN_DURATIONS, CUSTOM_DURATION, isCustomDuration } from './banned-ip/banDurations';
import { SaveBar } from './global-defaults/SaveBar';
import { useSaveFeedback } from './global-defaults/useSaveFeedback';
import { ErrorBanner, Field, Input, Notice, PageHeader, Section, Select, Spinner, Switch, Textarea, cx } from './ui';
import { withEdit } from '../utils/withEdit';

export default function WAFAutoBanSettings() {
  // The duration labels live in the waf namespace beside the ban list they
  // are shared with, so both screens read one set of strings. (#252)
  const { t } = useTranslation(['settings', 'waf', 'dnsEntries']);
  const queryClient = useQueryClient();
  // The global trusted list's save and its confirm route need settings:write (#320).
  const { can } = usePermissions();
  const [editedSettings, setEditedSettings] = useState<UpdateSystemSettingsRequest>({});
  const { feedback, showSuccess, showError, clear } = useSaveFeedback(3000);
  const [nameErrors, setNameErrors] = useState<DnsNamesError[]>([]);
  // Opens on the free-text field when the stored value is not one of the
  // offered durations, so an existing custom setting is not silently rounded
  // to whichever option happens to render first. (#252)
  const [customDuration, setCustomDuration] = useState(false);

  const { data: settings, isLoading, isError, refetch } = useQuery({
    queryKey: ['systemSettings'],
    queryFn: getSystemSettings,
    // Only while a trusted domain waits for its answer or for nginx (#320).
    // The edits live in editedSettings, so a refetch never touches them.
    refetchInterval: (query) =>
      dnsNeedsPolling(query.state.data?.global_trusted_hostname_status ?? []) ? DNS_POLL_MS : false,
  });

  const updateMutation = useMutation({
    mutationFn: updateSystemSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['systemSettings'] });
      setEditedSettings({});
      setNameErrors([]);
      showSuccess(t('messages.saveSuccess'));
    },
    onError: (error: Error, sent) => {
      // A refused trusted domain is marked on its chip as well (#320).
      setNameErrors(dnsNamesErrorsOf(error, 'global_trusted_hostnames', sent.global_trusted_hostnames));
      showError(t('messages.saveFailed'), error);
    },
  });

  const handleChange = (key: keyof UpdateSystemSettingsRequest, value: string | number | boolean | object) => {
    setEditedSettings((prev) => withEdit(prev, settings, key, value));
    clear();
  };

  const handleDiscard = () => {
    setEditedSettings({});
    setCustomDuration(false);
    setNameErrors([]);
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

  // The global trusted list (#320): the IP lines, the lines an older version
  // saved that are not an address (left out of the configs, kept until moved
  // or removed), new lines that are domains, and the domain names.
  const trustedText = (getValue('global_trusted_ips') as string) || '';
  const trustedLines = trustedText.split('\n').map((line) => line.trim());
  const storedIgnored = new Set(settings?.global_trusted_ips_ignored ?? []);
  const ignoredLines = ignoredStillIn(settings?.global_trusted_ips_ignored, trustedLines);
  const typedDomains = domainLikeEntries(
    trustedLines.filter((line) => line !== '' && !line.startsWith('#') && !isIPOrCIDR(line) && !storedIgnored.has(line)),
  );
  const trustedNames = getValue('global_trusted_hostnames') ?? [];
  const canWriteTrusted = can('settings:write');
  const readOnly = !canWriteTrusted;
  const autoBanOn = !!getValue('waf_auto_ban_enabled');
  const bypassWaf = !!getValue('global_trusted_ips_bypass_waf');
  const duration = getValue('waf_auto_ban_duration') ?? 3600;
  const showCustomDuration = customDuration || isCustomDuration(duration);

  const helpLabel = (label: string, helpKey: string) => (
    <span className="inline-flex items-center">
      {label}
      <HelpTip contentKey={helpKey} ns="settings" />
    </span>
  );

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t('navigation:sidebar.items.autoBan')} description={t('system.waf.description')} />

      {isLoading ? (
        <Section aria-busy="true">
          <p className="flex items-center gap-2 py-6 text-sm text-fg-subtle">
            <Spinner size={18} />
            {t('common:status.loading')}
          </p>
        </Section>
      ) : isError && !settings ? (
        <ErrorBanner title={t('common:messages.loadingError')} onRetry={() => refetch()} />
      ) : (
        // A role without settings:write sees every value; the fieldset disables each control.
        <fieldset disabled={readOnly} className="m-0 flex min-w-0 flex-col gap-4 border-0 p-0">
          {/* On/off, with the state in words next to the switch. */}
          <Section
            level={2}
            title={t('system.waf.enable.label')}
            description={t('system.waf.enable.description')}
            action={
              <div className="flex items-center gap-3">
                <span
                  className={cx(
                    'inline-flex items-center gap-1.5 text-[0.8125rem] font-semibold',
                    autoBanOn ? 'text-accent' : 'text-fg-subtle',
                  )}
                >
                  <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
                  {autoBanOn ? t('common:status.on') : t('common:status.off')}
                </span>
                <Switch
                  checked={autoBanOn}
                  onChange={(on) => handleChange('waf_auto_ban_enabled', on)}
                  aria-label={t('system.waf.enable.label')}
                  title={readOnly ? t('common:noPermission') : undefined}
                />
              </div>
            }
          />

          {/* Auto-ban configuration */}
          <Section level={2} title={t('system.waf.config.title')}>
            <div className="grid gap-x-6 gap-y-5 md:grid-cols-2">
              <Field
                label={helpLabel(t('system.waf.config.threshold.label'), 'help.waf.threshold')}
                hint={t('system.waf.config.threshold.description')}
              >
                <Input
                  type="number"
                  min="1"
                  max="1000"
                  value={getValue('waf_auto_ban_threshold') ?? 10}
                  onChange={(e) => handleChange('waf_auto_ban_threshold', parseInt(e.target.value) || 10)}
                />
              </Field>
              <Field
                label={helpLabel(t('system.waf.config.window.label'), 'help.waf.window')}
                hint={t('system.waf.config.window.description')}
              >
                <Input
                  type="number"
                  min="60"
                  max="86400"
                  value={getValue('waf_auto_ban_window') ?? 300}
                  onChange={(e) => handleChange('waf_auto_ban_window', parseInt(e.target.value) || 300)}
                />
              </Field>
              <Field
                label={helpLabel(t('system.waf.config.duration.label'), 'help.waf.duration')}
                hint={t('system.waf.config.duration.description')}
              >
                <Select
                  value={showCustomDuration ? CUSTOM_DURATION : duration}
                  onChange={(e) => {
                    const picked = parseInt(e.target.value);
                    if (picked === CUSTOM_DURATION) {
                      setCustomDuration(true);
                      return;
                    }
                    setCustomDuration(false);
                    handleChange('waf_auto_ban_duration', picked);
                  }}
                >
                  {BAN_DURATIONS.map((d) => (
                    <option key={d.key} value={d.seconds}>
                      {t(`bannedIp.durations.${d.key}`, { ns: 'waf' })}
                    </option>
                  ))}
                  <option value={CUSTOM_DURATION}>{t('system.waf.config.duration.custom')}</option>
                </Select>
              </Field>
              {showCustomDuration && (
                <Field label={t('system.waf.config.duration.custom')}>
                  <Input
                    type="number"
                    min="0"
                    value={duration}
                    onChange={(e) => handleChange('waf_auto_ban_duration', e.target.value === '' ? 0 : parseInt(e.target.value))}
                    placeholder={t('system.waf.config.duration.secondsPlaceholder')}
                  />
                </Field>
              )}
            </div>
            <Notice tone="info">
              <p className="font-semibold">{t('system.waf.info.title')}</p>
              <p className="mt-0.5">{t('system.waf.info.description')}</p>
            </Notice>
          </Section>

          {/* Global Trusted IPs */}
          <Section
            level={2}
            title={
              <span className="inline-flex items-center">
                {t('system.waf.trustedIps.title')}
                <HelpTip content={t('system.waf.trustedIps.help')} />
              </span>
            }
            description={t('system.waf.trustedIps.description')}
          >
            <Field
              hint={t('system.waf.trustedIps.format')}
              error={
                typedDomains.length > 0
                  ? t('dnsEntries:ipField.domainHint', { entries: typedDomains.slice(0, 5).join(', ') })
                  : undefined
              }
            >
              <Textarea
                aria-label={t('system.waf.trustedIps.title')}
                value={trustedText}
                onChange={(e) => handleChange('global_trusted_ips', e.target.value)}
                rows={10}
                spellCheck={false}
                className="font-mono"
                placeholder={t('system.waf.trustedIps.placeholder')}
              />
            </Field>

            {ignoredLines.length > 0 && (
              <IgnoredEntries
                entries={ignoredLines}
                disabled={!canWriteTrusted}
                onMove={(entry, name) => {
                  handleChange('global_trusted_ips', withoutLine(trustedText, entry));
                  handleChange('global_trusted_hostnames', withName(trustedNames, name));
                }}
                onRemove={(entry) => handleChange('global_trusted_ips', withoutLine(trustedText, entry))}
              />
            )}

            {/* Global trusted domains (#320): never past bans, filter subscription IP blocks or the WAF */}
            <div className="border-t border-subtle pt-4">
              <DnsHostnamesField
                names={trustedNames}
                onChange={(next) => handleChange('global_trusted_hostnames', next)}
                statuses={settings?.global_trusted_hostname_status}
                canWrite={canWriteTrusted}
                onConfirm={confirmTrustedDNS}
                onRefetch={() => queryClient.invalidateQueries({ queryKey: ['systemSettings'] })}
                errors={nameErrors}
                note={t('dnsEntries:notes.trusted')}
              />
            </div>

            {/* Opt-in: also bypass ModSecurity/WAF for trusted IPs */}
            <div className="flex flex-col gap-3 border-t border-subtle pt-4">
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0 flex-1">
                  <p className="inline-flex items-center text-sm font-semibold text-fg">
                    {t('system.waf.trustedIps.bypassWaf.label')}
                    <HelpTip content={t('system.waf.trustedIps.bypassWaf.help')} />
                  </p>
                  <p className="mt-0.5 text-caption text-fg-subtle">{t('system.waf.trustedIps.bypassWaf.description')}</p>
                </div>
                <Switch
                  checked={bypassWaf}
                  onChange={(on) => handleChange('global_trusted_ips_bypass_waf', on)}
                  aria-label={t('system.waf.trustedIps.bypassWaf.label')}
                  title={readOnly ? t('common:noPermission') : undefined}
                />
              </div>
              {bypassWaf && <Notice tone="danger">{t('system.waf.trustedIps.bypassWaf.warning')}</Notice>}
            </div>
          </Section>
        </fieldset>
      )}

      {!isLoading && !(isError && !settings) && (
        <SaveBar
          dirty={isModified}
          saving={updateMutation.isPending}
          readOnly={readOnly}
          onSave={handleSave}
          onDiscard={handleDiscard}
          unsavedText={t('common:messages.unsavedChanges')}
          saveLabel={t('system.buttons.save')}
          feedback={feedback}
          onDismissFeedback={clear}
        />
      )}
    </div>
  );
}
