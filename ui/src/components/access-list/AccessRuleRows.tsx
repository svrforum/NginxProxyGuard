import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { HelpTip } from '../common/HelpTip';
import { classifyEntry, normalizeDnsName } from '../common/dns/dnsName';
import { Badge, Button, IconButton, IconPlus, IconX, Input, Section, Select, cx } from '../ui';
import { errorTextKey, type AccessRuleRow, type RowError, type RuleField } from './accessListItems';
import { HelpLabel } from './HelpLabel';

interface AccessRuleRowsProps {
  /** The editable rows (legacy rows excluded), in form order. */
  rows: AccessRuleRow[];
  errors: Record<string, RowError>;
  onAdd: () => void;
  onChange: (key: string, field: RuleField, value: string) => void;
  onRemove: (key: string) => void;
}

/**
 * The rule rows of the access-list form. The address cell takes an IP, a CIDR,
 * `all` or a domain; a domain row is marked and can only allow.
 *
 * Each row: allow/deny, address, description, remove. On a phone the
 * description and remove drop to a second line, so the address keeps the
 * width of the dialog.
 * E2E (test/e2e/pages/access-list.page.ts) finds rows by data-testid
 * "access-rule-row", the address as the row's first text input.
 */
export function AccessRuleRows({ rows, errors, onAdd, onChange, onRemove }: AccessRuleRowsProps) {
  const { t } = useTranslation(['accessControl', 'dnsEntries']);
  const idBase = useId();
  const hasDomain = rows.some((row) => classifyEntry(row.address).kind === 'hostname');

  return (
    <Section
      title={<HelpLabel text={t('form.accessRules')} help="help.accessRules" />}
      action={
        <Button variant="ghost" size="sm" leadingIcon={<IconPlus />} onClick={onAdd}>
          {t('actions.addRule')}
        </Button>
      }
    >
      <ul className="flex flex-col gap-3">
        {rows.map((row) => {
          const entry = classifyEntry(row.address);
          const isDomain = entry.kind === 'hostname';
          const locked = isDomain && row.directive === 'allow';
          const error = errors[row.key];
          const key = error ? errorTextKey(error.code) : null;
          const errorId = `${idBase}${row.key}-error`;
          const removable = rows.length > 1;
          return (
            <li
              key={row.key}
              data-testid="access-rule-row"
              // On a phone a rule takes two lines; a rule line between them shows which belong together.
              className="flex min-w-0 flex-col gap-1.5 border-t border-subtle pt-3 first:border-t-0 first:pt-0 sm:border-t-0 sm:pt-0"
            >
              <div className="grid grid-cols-[5.75rem_minmax(0,1fr)_auto] gap-2 sm:grid-cols-[6.5rem_minmax(0,1fr)_minmax(0,10rem)_auto]">
                <Select
                  value={row.directive}
                  disabled={locked}
                  title={locked ? t('form.domainAllowOnly') : undefined}
                  aria-label={`${t('form.allow')} / ${t('form.deny')}`}
                  onChange={(e) => onChange(row.key, 'directive', e.target.value)}
                >
                  <option value="allow">{t('form.allow')}</option>
                  <option value="deny">{t('form.deny')}</option>
                </Select>
                <Input
                  type="text"
                  value={row.address}
                  onChange={(e) => onChange(row.key, 'address', e.target.value)}
                  invalid={Boolean(error)}
                  aria-describedby={error ? errorId : undefined}
                  aria-label={t('form.ipPlaceholder')}
                  placeholder={t('form.ipPlaceholder')}
                  className="col-span-2 font-mono sm:col-span-1"
                />
                <Input
                  type="text"
                  value={row.description}
                  onChange={(e) => onChange(row.key, 'description', e.target.value)}
                  aria-label={t('form.ruleDescription')}
                  placeholder={t('form.ruleDescription')}
                  className={cx(
                    'col-start-1 row-start-2 sm:col-span-1 sm:col-start-3 sm:row-start-1',
                    removable ? 'col-span-2' : 'col-span-3',
                  )}
                />
                {removable && (
                  <IconButton
                    variant="ghost"
                    icon={<IconX />}
                    aria-label={t('actions.removeRule')}
                    title={t('actions.removeRule')}
                    onClick={() => onRemove(row.key)}
                    className="col-start-3 row-start-2 sm:col-start-4 sm:row-start-1"
                  />
                )}
              </div>
              {(isDomain || error) && (
                <div className="flex flex-wrap items-center gap-2 text-caption">
                  {isDomain && <Badge>{t('form.domainBadge')}</Badge>}
                  {isDomain && entry.ascii !== normalizeDnsName(row.address) && (
                    <span className="font-mono break-all text-fg-subtle" title={row.address}>
                      {t('form.asciiName', { name: entry.ascii })}
                    </span>
                  )}
                  {error && (
                    <span id={errorId} className="text-danger">
                      {key ? t(key, { detail: error.message ?? '' }) : error.message}
                    </span>
                  )}
                </div>
              )}
            </li>
          );
        })}
      </ul>

      {hasDomain && (
        <p className="flex items-start gap-1.5 text-caption text-fg-subtle">
          <span>
            {t('form.domainsAfterIPs')} {t('dnsEntries:guide.common')}
          </span>
          <HelpTip contentKey="guide.ipv6" ns="dnsEntries" />
        </p>
      )}
    </Section>
  );
}
