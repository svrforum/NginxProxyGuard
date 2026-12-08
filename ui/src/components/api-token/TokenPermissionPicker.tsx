import { useTranslation } from 'react-i18next';
import { permissionGroupLabels } from '../../api/api-tokens';
import { Checkbox, cx } from '../ui';

export interface PermissionsData {
  permissions: string[];
  groups: Record<string, string[]>;
}

interface TokenPermissionPickerProps {
  permissions: string[];
  permissionsData?: PermissionsData;
  selectedGroup: string | null;
  onSelectGroup: (group: string) => void;
  onToggle: (perm: string) => void;
}

/** Preset groups as option cards, then every permission as a checkbox. */
export function TokenPermissionPicker({
  permissions,
  permissionsData,
  selectedGroup,
  onSelectGroup,
  onToggle,
}: TokenPermissionPickerProps) {
  const { t } = useTranslation('settings');

  return (
    <>
      <fieldset className="flex min-w-0 flex-col gap-2">
        <legend className="mb-2 text-label font-semibold text-fg">{t('apiTokens.form.permissionGroups')}</legend>
        <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
          {Object.keys(permissionGroupLabels).map((key) => {
            const selected = selectedGroup === key;
            return (
              <button
                key={key}
                type="button"
                aria-pressed={selected}
                onClick={() => onSelectGroup(key)}
                className={cx(
                  'flex flex-col gap-0.5 rounded-control border p-3 text-start',
                  'transition-[background-color,border-color] duration-150 ease-out',
                  selected ? 'border-accent bg-accent-subtle' : 'border-control hover:bg-hover',
                )}
              >
                <span className="text-body font-semibold text-fg">{t(`apiTokens.permissionGroups.${key}.label`)}</span>
                <span className="text-caption text-fg-muted">{t(`apiTokens.permissionGroups.${key}.description`)}</span>
              </button>
            );
          })}
        </div>
      </fieldset>

      <fieldset className="flex min-w-0 flex-col gap-2">
        <legend className="mb-2 text-label font-semibold text-fg">{t('apiTokens.form.individualPermissions')}</legend>
        <div className="grid max-h-56 grid-cols-1 gap-x-4 gap-y-2.5 overflow-y-auto rounded-control border border-subtle p-3 sm:grid-cols-2 md:grid-cols-3">
          {permissionsData?.permissions.map((perm) => (
            <Checkbox
              key={perm}
              checked={permissions.includes(perm)}
              onChange={() => onToggle(perm)}
              label={<span className="text-body text-fg">{t(`apiTokens.permissions.${perm}`, { defaultValue: perm, nsSeparator: false })}</span>}
            />
          ))}
        </div>
      </fieldset>
    </>
  );
}
