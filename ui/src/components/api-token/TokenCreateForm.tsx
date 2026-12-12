import { useTranslation } from 'react-i18next';
import type { TokenFormData } from './types';
import { TokenPermissionPicker, type PermissionsData } from './TokenPermissionPicker';
import { Button, Field, Input, Notice, Select } from '../ui';

interface TokenCreateFormProps {
  formData: TokenFormData;
  setFormData: React.Dispatch<React.SetStateAction<TokenFormData>>;
  permissionsData?: PermissionsData;
  selectedGroup: string | null;
  setSelectedGroup: (group: string | null) => void;
  isPending: boolean;
  /** Why the last attempt failed. */
  error?: string | null;
  onSubmit: (e: React.FormEvent) => void;
  onCancel: () => void;
}

export function TokenCreateForm({
  formData,
  setFormData,
  permissionsData,
  selectedGroup,
  setSelectedGroup,
  isPending,
  error,
  onSubmit,
  onCancel,
}: TokenCreateFormProps) {
  const { t } = useTranslation('settings');

  const handleSelectGroup = (group: string) => {
    if (permissionsData?.groups[group]) {
      setSelectedGroup(group);
      setFormData((prev) => ({
        ...prev,
        permissions: permissionsData.groups[group],
      }));
    }
  };

  const handlePermissionToggle = (perm: string) => {
    setSelectedGroup(null);
    setFormData((prev) => ({
      ...prev,
      permissions: prev.permissions.includes(perm)
        ? prev.permissions.filter((p) => p !== perm)
        : [...prev.permissions, perm],
    }));
  };

  return (
    <section className="flex flex-col gap-5 rounded-card border border-subtle p-5">
      <h3 className="text-title-2 font-semibold text-fg">{t('apiTokens.form.createTitle')}</h3>
      <form onSubmit={onSubmit} className="flex flex-col gap-5">
        <Field label={t('apiTokens.form.tokenName')}>
          <Input
            type="text"
            value={formData.name}
            onChange={(e) => setFormData((prev) => ({ ...prev, name: e.target.value }))}
            placeholder={t('apiTokens.form.tokenNamePlaceholder')}
            required
          />
        </Field>

        <TokenPermissionPicker
          permissions={formData.permissions}
          permissionsData={permissionsData}
          selectedGroup={selectedGroup}
          onSelectGroup={handleSelectGroup}
          onToggle={handlePermissionToggle}
        />

        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <Field label={t('apiTokens.form.allowedIps')} hint={t('apiTokens.form.commaSeparated')}>
            <Input
              type="text"
              value={formData.allowed_ips}
              onChange={(e) => setFormData((prev) => ({ ...prev, allowed_ips: e.target.value }))}
              className="font-mono"
              placeholder={t('apiTokens.form.allowedIpsPlaceholder')}
            />
          </Field>
          <Field label={t('apiTokens.form.rateLimit')}>
            <Input
              type="number"
              value={formData.rate_limit}
              onChange={(e) => setFormData((prev) => ({ ...prev, rate_limit: e.target.value }))}
              min="0"
            />
          </Field>
          <Field label={t('apiTokens.form.expiresIn')}>
            <Select
              value={formData.expires_in}
              onChange={(e) => setFormData((prev) => ({ ...prev, expires_in: e.target.value }))}
            >
              <option value="7d">{t('apiTokens.expiration.7days')}</option>
              <option value="30d">{t('apiTokens.expiration.30days')}</option>
              <option value="90d">{t('apiTokens.expiration.90days')}</option>
              <option value="1y">{t('apiTokens.expiration.1year')}</option>
              <option value="never">{t('apiTokens.expiration.never')}</option>
            </Select>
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
          <Button
            type="submit"
            variant="primary"
            disabled={!formData.name || formData.permissions.length === 0}
            loading={isPending}
          >
            {isPending ? t('apiTokens.buttons.creating') : t('apiTokens.createToken')}
          </Button>
        </div>
      </form>
    </section>
  );
}
