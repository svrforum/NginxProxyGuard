import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import type { User } from '../../api/auth';
import { HeaderVersion } from '../header/InstanceHeader';
import { LanguageSwitcher } from '../LanguageSwitcher';
import { Button, IconGlobe, IconLogOut, IconMoon, IconRefresh, Switch } from '../ui';

export interface SidebarFootProps {
  user: User;
  version?: string;
  isSyncing: boolean;
  onSyncAll: () => void;
  isDark: boolean;
  onToggleTheme: () => void;
  onOpenAccount: () => void;
  onLogout: () => void;
}

const rowClass = 'flex h-8 max-lg:h-11 items-center gap-2.5 px-2.5 text-sm font-medium text-fg-muted';
const rowHover = 'cursor-pointer rounded-control-sm transition-[background-color] duration-150 ease-out hover:bg-hover';

/** Sync All, theme, language, the signed-in account, logout and the versions. */
export function SidebarFoot({
  user,
  version,
  isSyncing,
  onSyncAll,
  isDark,
  onToggleTheme,
  onOpenAccount,
  onLogout,
}: SidebarFootProps) {
  const { t } = useTranslation(['navigation', 'common']);
  const themeLabelId = useId();
  const syncLabel = t('common:actions.syncAll');

  return (
    <div className="flex flex-col gap-1 border-t border-subtle px-3 pt-3">
      <Button
        size="sm"
        block
        loading={isSyncing}
        leadingIcon={<IconRefresh />}
        onClick={onSyncAll}
        title={syncLabel}
        className="mb-1 max-lg:h-11"
      >
        {syncLabel}
      </Button>

      {/* The whole row toggles; the switch is named by the row's text. */}
      <label className={`${rowClass} ${rowHover}`}>
        <IconMoon size={18} className="text-fg-subtle" />
        <span id={themeLabelId} className="min-w-0 flex-1 truncate">
          {t('account.darkMode')}
        </span>
        <Switch
          checked={isDark}
          onChange={onToggleTheme}
          aria-labelledby={themeLabelId}
          title={isDark ? t('header.lightMode') : t('header.darkMode')}
        />
      </label>

      {/* The select shows the language by name; its accessible name is "Language". */}
      <div className={rowClass}>
        <IconGlobe size={18} className="text-fg-subtle" />
        <LanguageSwitcher variant="dropdown" className="min-w-0 flex-1" />
      </div>

      <div className="mt-1 flex flex-col gap-1 border-t border-subtle pt-2">
        <button
          type="button"
          onClick={onOpenAccount}
          data-testid="account-button"
          title={t('account.myAccount')}
          className="flex min-h-11 min-w-0 items-center gap-2.5 rounded-[10px] px-2 py-1 text-start transition-[background-color] duration-150 ease-out hover:bg-hover"
        >
          <span
            aria-hidden="true"
            className="grid size-8 shrink-0 place-content-center rounded-full bg-accent-subtle text-[0.8125rem] font-bold text-accent uppercase"
          >
            {user.username.charAt(0)}
          </span>
          <span className="min-w-0">
            <span className="block truncate text-sm leading-[1.2] font-semibold text-fg">{user.username}</span>
            <span className="block truncate text-micro leading-[1.3] font-normal text-fg-subtle">{user.role}</span>
          </span>
        </button>
        <button type="button" onClick={onLogout} className={`${rowClass} ${rowHover}`}>
          <IconLogOut size={18} className="text-fg-subtle" />
          {t('account.logout')}
        </button>
      </div>

      <HeaderVersion version={version} />
    </div>
  );
}
