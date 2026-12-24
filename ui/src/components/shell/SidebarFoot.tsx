import { useTranslation } from 'react-i18next';
import type { User } from '../../api/auth';
import type { NavDialog } from '../../navigation';
import { HeaderVersion } from '../header/InstanceHeader';
import { accountRoleLabel } from '../settings/roleLabel';
import { Button, IconButton, IconMoon, IconRefresh, IconSun } from '../ui';
import { ThemeMenu } from './ThemeMenu';

export interface SidebarFootProps {
  user: User;
  version?: string;
  isSyncing: boolean;
  /** False without proxy:write: Sync All is shown disabled rather than failing with a 403. */
  canSync: boolean;
  onSyncAll: () => void;
  isDark: boolean;
  onToggleTheme: () => void;
  /** Opens the account dialog, on the given tab (from the API tokens entry) or its first. */
  onOpenAccount: (tab?: NavDialog) => void;
  onLogout: () => void;
}

/**
 * Three short rows, so the foot can stay pinned without crowding the tree:
 * Sync All; the account (with the colours and dark mode at its end); versions and logout.
 * The language is chosen in Account settings and on the sign-in screens.
 */
export function SidebarFoot({
  user,
  version,
  isSyncing,
  canSync,
  onSyncAll,
  isDark,
  onToggleTheme,
  onOpenAccount,
  onLogout,
}: SidebarFootProps) {
  const { t } = useTranslation(['navigation', 'common']);
  // Built-in role names are translated in the settings namespace, as on the
  // Roles page. Until it has loaded the line stays blank rather than showing
  // the untranslated key.
  const { t: tRoles, ready: rolesReady } = useTranslation('settings');
  const roleText =
    user.role_name?.startsWith('builtin.') && !rolesReady ? '\u00a0' : accountRoleLabel(user, tRoles);
  const syncLabel = t('common:actions.syncAll');
  const themeAction = isDark ? t('header.lightMode') : t('header.darkMode');

  return (
    <div className="flex flex-col gap-1 px-3">
      <Button
        size="sm"
        block
        loading={isSyncing}
        leadingIcon={<IconRefresh />}
        onClick={onSyncAll}
        disabled={!canSync}
        title={canSync ? syncLabel : t('common:noPermission')}
        className="mb-1 max-lg:h-11"
      >
        {syncLabel}
      </Button>

      <div className="flex items-center gap-1">
        <button
          type="button"
          onClick={() => onOpenAccount()}
          data-testid="account-button"
          title={t('account.myAccount')}
          className="flex min-h-11 min-w-0 flex-1 items-center gap-2.5 rounded-[10px] px-2 py-1 text-start transition-[background-color] duration-150 ease-out hover:bg-hover"
        >
          <span
            aria-hidden="true"
            className="grid size-8 shrink-0 place-content-center rounded-full bg-accent-subtle text-[0.8125rem] font-bold text-accent uppercase"
          >
            {user.username.charAt(0)}
          </span>
          <span className="min-w-0">
            <span className="block truncate text-sm leading-[1.2] font-semibold text-fg">{user.username}</span>
            <span className="block truncate text-micro leading-[1.3] font-normal text-fg-subtle" title={roleText}>
              {roleText}
            </span>
          </span>
        </button>
        <ThemeMenu className="max-lg:size-11" />
        {/* A toggle keeps one name ("Dark mode") and reports its state with aria-pressed;
            the tooltip says what a click does. The icon shows the mode a click switches to. */}
        <IconButton
          variant="ghost"
          size="md"
          icon={isDark ? <IconSun /> : <IconMoon />}
          aria-label={t('account.darkMode')}
          aria-pressed={isDark}
          title={themeAction}
          onClick={onToggleTheme}
          className="max-lg:size-11"
        />
      </div>

      <div className="flex min-h-8 items-center justify-between gap-2 ps-2.5">
        <HeaderVersion version={version} />
        <Button variant="ghost" size="sm" onClick={onLogout} className="shrink-0 max-lg:h-11">
          {t('account.logout')}
        </Button>
      </div>
    </div>
  );
}
