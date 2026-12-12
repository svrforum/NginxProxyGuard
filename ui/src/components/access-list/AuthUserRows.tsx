import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Button, IconButton, IconPlus, IconX, Input, Section } from '../ui';
import { keepsPassword, type AuthUserError, type AuthUserRow } from './authUsers';
import { HelpLabel } from './HelpLabel';

interface AuthUserRowsProps {
  rows: AuthUserRow[];
  errors: Record<string, AuthUserError>;
  onAdd: () => void;
  onChange: (key: string, field: 'username' | 'password', value: string) => void;
  onRemove: (key: string) => void;
}

/** The basic auth accounts of the access-list form, after the rule rows. */
export function AuthUserRows({ rows, errors, onAdd, onChange, onRemove }: AuthUserRowsProps) {
  const { t } = useTranslation('accessControl');
  const idBase = useId();

  return (
    <Section
      title={<HelpLabel text={t('form.authUsers')} help="help.authUsers" />}
      action={
        <Button variant="ghost" size="sm" leadingIcon={<IconPlus />} onClick={onAdd}>
          {t('actions.addUser')}
        </Button>
      }
    >
      {rows.length === 0 && <p className="text-sm text-fg-subtle">{t('form.authUsersEmpty')}</p>}

      {rows.length > 0 && (
        <ul className="flex flex-col gap-3">
          {rows.map((row) => {
            const error = errors[row.key];
            const badName = error === 'usernameRequired' || error === 'usernameInvalid';
            const badPassword = error === 'passwordRequired' || error === 'passwordTooShort';
            const errorId = `${idBase}${row.key}-error`;
            return (
              <li key={row.key} data-testid="auth-user-row" className="flex min-w-0 flex-col gap-1.5">
                <div className="grid grid-cols-[minmax(0,1fr)_auto] gap-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]">
                  <Input
                    type="text"
                    value={row.username}
                    onChange={(e) => onChange(row.key, 'username', e.target.value)}
                    placeholder={t('form.username')}
                    aria-label={t('form.username')}
                    autoComplete="off"
                    invalid={badName}
                    aria-describedby={badName ? errorId : undefined}
                  />
                  <Input
                    type="password"
                    value={row.password}
                    onChange={(e) => onChange(row.key, 'password', e.target.value)}
                    placeholder={keepsPassword(row) ? t('form.passwordKeep') : t('form.passwordNew')}
                    aria-label={t('form.password')}
                    autoComplete="new-password"
                    invalid={badPassword}
                    aria-describedby={badPassword ? errorId : undefined}
                    className="col-start-1 row-start-2 sm:col-start-2 sm:row-start-1"
                  />
                  <IconButton
                    variant="ghost"
                    icon={<IconX />}
                    aria-label={t('actions.removeUser')}
                    title={t('actions.removeUser')}
                    onClick={() => onRemove(row.key)}
                    className="col-start-2 row-start-1 sm:col-start-3"
                  />
                </div>
                {error && (
                  <p id={errorId} className="text-caption text-danger">
                    {t(`form.userErrors.${error}`)}
                  </p>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </Section>
  );
}
