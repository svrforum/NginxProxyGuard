import { useTranslation } from 'react-i18next';
import type { APIToken } from '../../api/api-tokens';
import type { TokenFormData } from './types';
import { TokenPermissionPicker, type PermissionsData } from './TokenPermissionPicker';
import { Button, Field, Input, Notice } from '../ui';

interface TokenEditFormProps {
  token: APIToken;
  permissionsData?: PermissionsData;
  editData: Partial<TokenFormData>;
  setEditData: React.Dispatch<React.SetStateAction<Partial<TokenFormData>>>;
  editSelectedGroup: string | null;
  setEditSelectedGroup: (group: string | null) => void;
  pending: boolean;
  error?: string | null;
  onSave: () => void;
  onCancel: () => void;
}

/** Opens under a token's row. */
export function TokenEditForm({
  token,
  permissionsData,
  editData,
  setEditData,
  editSelectedGroup,
  setEditSelectedGroup,
  pending,
  error,
  onSave,
  onCancel,
}: TokenEditFormProps) {
  const { t } = useTranslation('settings');

  const handleSelectGroup = (group: string) => {
    if (permissionsData?.groups[group]) {
      setEditSelectedGroup(group);
      setEditData((prev) => ({
        ...prev,
        permissions: permissionsData.groups[group],
      }));
    }
  };

  const handlePermissionToggle = (perm: string) => {
    setEditSelectedGroup(null);
    const perms = editData.permissions ?? token.permissions;
    setEditData((prev) => ({
      ...prev,
      permissions: perms.includes(perm) ? perms.filter((p) => p !== perm) : [...perms, perm],
    }));
  };

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        onSave();
      }}
      className="mx-3.5 mb-3 flex flex-col gap-5 rounded-control bg-well p-4"
    >
      <Field label={t('apiTokens.form.tokenName')}>
        <Input
          type="text"
          value={editData.name ?? token.name}
          onChange={(e) => setEditData((prev) => ({ ...prev, name: e.target.value }))}
        />
      </Field>

      <TokenPermissionPicker
        permissions={editData.permissions ?? token.permissions}
        permissionsData={permissionsData}
        selectedGroup={editSelectedGroup}
        onSelectGroup={handleSelectGroup}
        onToggle={handlePermissionToggle}
      />

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Field label={t('apiTokens.form.allowedIpsEdit')} hint={t('apiTokens.form.allowedIpsHelp')}>
          <Input
            type="text"
            value={editData.allowed_ips ?? ''}
            onChange={(e) => setEditData((prev) => ({ ...prev, allowed_ips: e.target.value }))}
            className="font-mono"
            placeholder={t('apiTokens.form.allowedIpsPlaceholder')}
          />
        </Field>
        <Field label={t('apiTokens.form.rateLimit')}>
          <Input
            type="number"
            value={editData.rate_limit ?? ''}
            onChange={(e) => setEditData((prev) => ({ ...prev, rate_limit: e.target.value }))}
            placeholder="1000"
            min="0"
          />
        </Field>
      </div>

      {error && (
        <Notice role="alert" tone="danger">
          {error}
        </Notice>
      )}

      <div className="flex justify-end gap-2">
        <Button type="button" onClick={onCancel}>
          {t('apiTokens.buttons.cancel')}
        </Button>
        <Button type="submit" variant="primary" loading={pending}>
          {t('apiTokens.buttons.save')}
        </Button>
      </div>
    </form>
  );
}
