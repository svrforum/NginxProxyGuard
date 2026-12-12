import { useId, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { HelpTip } from '../common/HelpTip';
import { Checkbox, Field, cx } from '../ui';

/** A field's label with its help button (settings namespace, help.global.<key>). */
function FieldLabel({ settingKey }: { settingKey: string }) {
  const { t } = useTranslation('settings');
  return (
    <span className="inline-flex items-center gap-1.5">
      {t(`global.fields.${settingKey}.label`)}
      <HelpTip contentKey={`help.global.${settingKey}`} ns="settings" />
    </span>
  );
}

/**
 * Label (+ help) → control → hint. The wrapper keeps the `group` class: the
 * E2E page object finds the proxy buffering selects through `div.group`.
 */
export function SettingField({
  settingKey,
  children,
  className,
  note,
}: {
  settingKey: string;
  children: React.ReactElement;
  className?: string;
  /** A remark under the hint about the value now chosen (e.g. a side effect). */
  note?: ReactNode;
}) {
  const { t } = useTranslation('settings');
  return (
    <div className={cx('group flex min-w-0 flex-col gap-1.5', className)}>
      <Field label={<FieldLabel settingKey={settingKey} />} hint={t(`global.fields.${settingKey}.description`)}>
        {children}
      </Field>
      {note}
    </div>
  );
}

/** An option saved with the form: a checkbox in a plain row, its hint under the label. */
export function CheckboxField({
  settingKey,
  checked,
  onChange,
}: {
  settingKey: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  const { t } = useTranslation('settings');
  const hintId = useId();
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <Checkbox
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        aria-describedby={hintId}
        label={
          <span className="text-body font-semibold">
            <FieldLabel settingKey={settingKey} />
          </span>
        }
      />
      <p id={hintId} className="ps-[30px] text-caption text-fg-subtle">
        {t(`global.fields.${settingKey}.description`)}
      </p>
    </div>
  );
}

/** A titled group of fields inside a tab; `divided` draws the rule above it. */
export function SettingGroup({
  title,
  description,
  divided = false,
  children,
}: {
  title?: ReactNode;
  description?: ReactNode;
  divided?: boolean;
  children: ReactNode;
}) {
  return (
    <div className={cx('flex flex-col gap-4', divided && 'border-t border-subtle pt-6')}>
      {(title || description) && (
        <div>
          {title && <h3 className="text-base leading-[1.35] font-bold tracking-[-0.01em] text-fg">{title}</h3>}
          {description && <p className="mt-0.5 text-caption text-fg-subtle">{description}</p>}
        </div>
      )}
      {children}
    </div>
  );
}
