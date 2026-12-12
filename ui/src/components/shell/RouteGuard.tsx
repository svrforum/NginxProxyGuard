import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useLocation } from 'react-router-dom';
import { usePermissions } from '../../hooks/usePermissions';
import { firstOfferedPage, isPathOffered } from '../../navigation';
import { buttonClasses, cx } from '../ui';

/**
 * Renders the current route only when the sidebar offers it to the caller
 * (navigation.ts decides both). A route it hides gets the no-permission screen
 * and the page behind it is never mounted, so it fires no request the role may
 * not make. Convenience, not a boundary: the server refuses regardless (#222).
 */
export function RouteGuard({ loading, children }: { loading: ReactNode; children: ReactNode }) {
  const perms = usePermissions();
  const { pathname } = useLocation();

  // Until /auth/me answers, usePermissions allows everything: a page mounted now
  // would fire its requests before anyone knows whether the role may make them.
  if (perms.isLoading) return <>{loading}</>;
  if (isPathOffered(pathname, perms) === false) return <NoPermissionPage />;
  return <>{children}</>;
}

/** "No permission to view this page", with a way to the first page the role can open. */
export function NoPermissionPage() {
  const { t } = useTranslation('navigation');
  const first = firstOfferedPage(usePermissions());

  return (
    <div className="rounded-card border border-subtle bg-surface p-8 text-center">
      <p className="text-body font-medium text-fg-muted">{t('noPermission.title')}</p>
      <p className="mt-1 text-caption text-fg-subtle">{t('noPermission.hint')}</p>
      {first && (
        <Link to={first.route} className={cx(buttonClasses({ variant: 'secondary', size: 'sm' }), 'mt-4')}>
          {t('noPermission.goTo', { page: t(first.section.labelKey) })}
        </Link>
      )}
    </div>
  );
}
