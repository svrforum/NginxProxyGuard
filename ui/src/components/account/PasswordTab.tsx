import { useTranslation } from 'react-i18next';
import type { ChangePasswordRequest } from '../../api/auth';
import { Button, Field, Input } from '../ui';

export type PasswordField = 'new_password' | 'new_password_confirm';

/** ids of the inputs, so the dialog can focus the one a check failed on. */
export const NEW_PASSWORD_INPUT_ID = 'account-new-password';
export const CONFIRM_PASSWORD_INPUT_ID = 'account-confirm-password';

interface PasswordTabProps {
  passwordForm: ChangePasswordRequest & { new_password_confirm: string };
  setPasswordForm: (form: ChangePasswordRequest & { new_password_confirm: string }) => void;
  changingPassword: boolean;
  onSubmit: (e: React.FormEvent) => Promise<void>;
  /** A check that failed before sending, shown under its field. */
  fieldError?: { field: PasswordField; message: string } | null;
}

export function PasswordTab({ passwordForm, setPasswordForm, changingPassword, onSubmit, fieldError }: PasswordTabProps) {
  const { t } = useTranslation(['auth', 'common']);
  const errorFor = (field: PasswordField) => (fieldError?.field === field ? fieldError.message : undefined);

  return (
    <form onSubmit={onSubmit} className="flex max-w-md flex-col gap-4">
      <Field label={t('account.password.currentPassword')}>
        <Input
          type="password"
          autoComplete="current-password"
          value={passwordForm.current_password}
          onChange={(e) => setPasswordForm({ ...passwordForm, current_password: e.target.value })}
          required
        />
      </Field>
      <Field label={t('account.password.newPassword')} hint={t('account.password.minLength')} error={errorFor('new_password')}>
        <Input
          id={NEW_PASSWORD_INPUT_ID}
          type="password"
          autoComplete="new-password"
          value={passwordForm.new_password}
          onChange={(e) => setPasswordForm({ ...passwordForm, new_password: e.target.value })}
          minLength={8}
          required
        />
      </Field>
      <Field label={t('account.password.confirmPassword')} error={errorFor('new_password_confirm')}>
        <Input
          id={CONFIRM_PASSWORD_INPUT_ID}
          type="password"
          autoComplete="new-password"
          value={passwordForm.new_password_confirm}
          onChange={(e) => setPasswordForm({ ...passwordForm, new_password_confirm: e.target.value })}
          required
        />
      </Field>
      <div>
        <Button type="submit" variant="primary" loading={changingPassword}>
          {changingPassword ? t('account.password.changing') : t('account.password.submit')}
        </Button>
      </div>
    </form>
  );
}
