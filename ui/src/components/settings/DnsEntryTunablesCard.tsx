import { useTranslation } from 'react-i18next';
import type { DNSEntrySettings } from '../../types/dnsEntries';
import { HelpTip } from '../common/HelpTip';
import { Checkbox, Field, Input, Notice, Section } from '../ui';
import { DNS_ENTRY_FIELD_GROUPS, DNS_ENTRY_LIMITS, type DnsEntryNumberField } from './dnsEntryLimits';
import type { DnsEntryTunables } from './useDnsEntryTunables';

/** The id the page header's Save submits. */
export const DNS_TUNABLES_FORM_ID = 'dns-entry-tunables';

interface DnsEntryTunablesCardProps {
  /** The stored settings merged with the draft (useDnsEntryTunables). */
  tunables: DnsEntryTunables & { values: DNSEntrySettings };
  /** NPG_DNS_ENTRIES_DISABLED is set (from the overview). */
  envDisabled?: boolean;
  /** NPG_DNS_ENTRIES_INTERVAL in seconds, null when it is unset (from the overview). */
  envIntervalSeconds?: number | null;
  /** Distinct domains in use, shown next to max_total. */
  totalNames?: number;
  canWrite: boolean;
}

/**
 * The domain entry tunables. It shows and edits the stored value; an
 * environment switch locks the field it overrides. Every input is named after
 * its JSON key and sits in one form, which the page header's Save submits.
 */
export default function DnsEntryTunablesCard({
  tunables,
  envDisabled = false,
  envIntervalSeconds = null,
  totalNames,
  canWrite,
}: DnsEntryTunablesCardProps) {
  const { t } = useTranslation(['dnsEntries', 'common']);
  const { values, invalid, setDraft, submit, turningOff, turningOn } = tunables;

  const setNumber = (field: DnsEntryNumberField, raw: string) =>
    setDraft((prev) => ({ ...prev, [field]: raw === '' ? Number.NaN : Number(raw) }));

  const numberField = (field: DnsEntryNumberField) => {
    const { min, max, def } = DNS_ENTRY_LIMITS[field];
    const id = `dns-entry-${field}`;
    const value = values[field];
    const envLocked = field === 'check_interval_seconds' && envIntervalSeconds !== null;
    const showUsage = field === 'max_total' && totalNames !== undefined;
    const overLimit = showUsage && totalNames > value;
    return (
      <div key={field} className="flex flex-col gap-1">
        <Field
          htmlFor={id}
          label={
            <span className="inline-flex items-center">
              {t(`settings.fields.${field}.label`)}
              <HelpTip contentKey={`settings.fields.${field}.help`} ns="dnsEntries" />
            </span>
          }
          hint={`${t(`settings.fields.${field}.desc`)} ${t('settings.defaultValue', { value: def })}`}
          error={invalid.includes(field) ? t('settings.rangeHint', { min, max }) : undefined}
        >
          {(control) => (
            <div className="sm:w-40">
              <Input
                {...control}
                id={id}
                name={field}
                type="number"
                inputMode="numeric"
                min={min}
                max={max}
                step={1}
                value={Number.isFinite(value) ? value : ''}
                disabled={!canWrite || envLocked}
                onChange={(e) => setNumber(field, e.target.value)}
              />
            </div>
          )}
        </Field>
        {envLocked && (
          <p className="text-caption font-medium text-warning">{t('settings.envInterval', { seconds: envIntervalSeconds })}</p>
        )}
        {showUsage && <p className="text-caption text-fg-muted">{t('settings.inUse', { count: totalNames })}</p>}
        {overLimit && <p className="text-caption font-medium text-warning">{t('settings.overLimit')}</p>}
      </div>
    );
  };

  return (
    <form id={DNS_TUNABLES_FORM_ID} onSubmit={submit} noValidate>
      <Section title={t('settings.cardTitle')}>
        <div className="flex flex-col gap-1">
          <Checkbox
            id="dns-entry-enabled"
            name="enabled"
            checked={values.enabled}
            disabled={!canWrite || envDisabled}
            onChange={(e) => setDraft((prev) => ({ ...prev, enabled: e.target.checked }))}
            label={
              <span className="inline-flex items-center font-medium">
                {t('settings.fields.enabled.label')}
                <HelpTip contentKey="settings.fields.enabled.help" ns="dnsEntries" />
              </span>
            }
          />
          <p className="ps-[30px] text-caption text-fg-muted">{t('settings.fields.enabled.desc')}</p>
          {envDisabled && <p className="ps-[30px] text-caption font-medium text-warning">{t('settings.envDisabled')}</p>}
        </div>
        {turningOff && <Notice tone="danger">{t('settings.turningOff')}</Notice>}
        {turningOn && <Notice>{t('settings.turningOn')}</Notice>}

        {DNS_ENTRY_FIELD_GROUPS.map((group) => (
          <div key={group.key} className="flex flex-col gap-3 border-t border-subtle pt-4">
            <h4 className="text-label font-semibold text-fg-muted">{t(`settings.groups.${group.key}`)}</h4>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">{group.fields.map((field) => numberField(field))}</div>
          </div>
        ))}
      </Section>
    </form>
  );
}
