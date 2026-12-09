import { useTranslation } from 'react-i18next';
import type { AccountInfo, ChangeUsernameRequest } from '../../api/auth';
import { Badge, Button, Field, Input } from '../ui';
import { accountRoleLabel } from '../settings/roleLabel';

/** id of the new-username input, so the dialog can focus it when a check fails. */
export const USERNAME_INPUT_ID = 'account-new-username';

interface ProfileTabProps {
  accountInfo: AccountInfo;
  formatDate: (dateStr?: string) => string;
  showUsernameForm: boolean;
  setShowUsernameForm: (show: boolean) => void;
  usernameForm: ChangeUsernameRequest;
  setUsernameForm: (form: ChangeUsernameRequest) => void;
  changingUsername: boolean;
  onUsernameChange: (e: React.FormEvent) => Promise<void>;
  /** A check on the new username that failed before sending. */
  usernameError?: string;
  onLogout: () => void;
  children?: React.ReactNode;
}

const cell = 'flex min-w-0 flex-col gap-1 rounded-control bg-well p-4';
const term = 'text-caption text-fg-subtle';
const value = 'font-medium break-words text-fg';

export function ProfileTab({
  accountInfo,
  formatDate,
  showUsernameForm,
  setShowUsernameForm,
  usernameForm,
  setUsernameForm,
  changingUsername,
  onUsernameChange,
  usernameError,
  onLogout,
  children,
}: ProfileTabProps) {
  const { t } = useTranslation(['auth', 'common', 'navigation']);
  // Built-in role names are translated where the Roles page translates them.
  const { t: tRoles } = useTranslation('settings');

  return (
    <div className="flex flex-col gap-4">
      <dl className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className={`${cell} sm:col-span-2`} data-testid="account-username">
          <dt className={term}>{t('account.info.username')}</dt>
          {!showUsernameForm ? (
            <dd className="flex items-center justify-between gap-3">
              <span className={value}>{accountInfo.username}</span>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setShowUsernameForm(true);
                  setUsernameForm({ ...usernameForm, new_username: accountInfo.username });
                }}
              >
                {t('common:buttons.edit')}
              </Button>
            </dd>
          ) : (
            <dd>
              <form onSubmit={onUsernameChange} className="mt-1 flex flex-col gap-3">
                <Field label={t('account.username.newUsername')} error={usernameError}>
                  <Input
                    id={USERNAME_INPUT_ID}
                    type="text"
                    autoComplete="username"
                    value={usernameForm.new_username}
                    onChange={(e) => setUsernameForm({ ...usernameForm, new_username: e.target.value })}
                    minLength={3}
                    required
                    autoFocus
                  />
                </Field>
                <Field label={t('account.username.currentPassword')}>
                  <Input
                    type="password"
                    autoComplete="current-password"
                    value={usernameForm.current_password}
                    onChange={(e) => setUsernameForm({ ...usernameForm, current_password: e.target.value })}
                    required
                  />
                </Field>
                <div className="flex gap-2">
                  <Button type="submit" variant="primary" size="sm" loading={changingUsername}>
                    {changingUsername ? t('common:status.saving') : t('common:buttons.save')}
                  </Button>
                  <Button
                    size="sm"
                    onClick={() => {
                      setShowUsernameForm(false);
                      setUsernameForm({ current_password: '', new_username: '' });
                    }}
                  >
                    {t('common:buttons.cancel')}
                  </Button>
                </div>
              </form>
            </dd>
          )}
        </div>
        <div className={cell}>
          <dt className={term}>{t('account.info.role')}</dt>
          {/* A custom role is shown as typed; only the legacy fallback is capitalised. */}
          <dd className={accountInfo.role_name ? value : `${value} capitalize`}>
            {accountRoleLabel(accountInfo, tRoles)}
          </dd>
        </div>
        <div className={cell}>
          <dt className={term}>{t('account.info.twoFactorStatus')}</dt>
          <dd>
            <Badge tone={accountInfo.totp_enabled ? 'success' : 'warning'}>
              {accountInfo.totp_enabled ? t('common:status.enabled') : t('common:status.disabled')}
            </Badge>
          </dd>
        </div>
        <div className={cell}>
          <dt className={term}>{t('account.info.lastLogin')}</dt>
          <dd className={`${value} tabular-nums`}>{formatDate(accountInfo.last_login_at)}</dd>
        </div>
        <div className={cell}>
          <dt className={term}>{t('account.info.lastLoginIP')}</dt>
          <dd className={`${value} font-mono text-sm`}>{accountInfo.last_login_ip || t('account.info.na')}</dd>
        </div>
      </dl>

      {/* Preferences: language and font, applied as soon as they change. */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">{children}</div>

      <div className="border-t border-subtle pt-4">
        <Button onClick={onLogout}>{t('navigation:account.logout')}</Button>
      </div>
    </div>
  );
}
