import { useEffect, type ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Link, useLocation } from 'react-router-dom';
import { getInstanceInfo } from '../../api/instance';
import { checkUpdate } from '../../api/settings';
import { usePermissions } from '../../hooks/usePermissions';
import { isPathOffered, navLabelKey } from '../../navigation';

const PRODUCT_NAME = 'Nginx Proxy Guard';

// The instance name under the brand and nginx's version in the sidebar foot (#369). Both read one query.
function useInstanceInfo() {
  return useQuery({ queryKey: ['instance'], queryFn: getInstanceInfo, staleTime: 5 * 60 * 1000 });
}

/**
 * The browser tab: "<page> · <instance name, or Nginx Proxy Guard>", the page
 * being the label the sidebar shows for the route, in the current language, so
 * open tabs and the history tell pages apart. The no-permission screen and a
 * path no section claims get the title without a page. Rendered once, by the
 * signed-in shell; leaving it (signing out) puts the product name back for the
 * login screen.
 */
export function DocumentTitle() {
  const { t } = useTranslation('navigation');
  const { pathname } = useLocation();
  const perms = usePermissions();
  const site = useInstanceInfo().data?.instance_name || PRODUCT_NAME;
  const pageKey = navLabelKey(pathname);
  const offered = !perms.isLoading && isPathOffered(pathname, perms) !== false;
  const title = pageKey && offered ? `${t(pageKey)} · ${site}` : site;
  useEffect(() => {
    document.title = title;
  }, [title]);
  useEffect(() => () => {
    document.title = PRODUCT_NAME;
  }, []);
  return null;
}

/**
 * The instance name under the product name.
 * Without a name it renders `fallback` (the product subtitle).
 */
export function InstanceNameBadge({ fallback = null }: { fallback?: ReactNode }) {
  const name = useInstanceInfo().data?.instance_name;
  if (!name) return <>{fallback}</>;
  return (
    <span data-testid="instance-name" title={name} className="block truncate text-micro leading-[1.3] font-medium text-fg-subtle">
      {name}
    </span>
  );
}

/**
 * A newer release, next to the version it replaces. The settings card holds
 * the release notes and the command, and shares this query; the server asks
 * GitHub at most once an hour.
 */
function NewVersionLink() {
  const { t } = useTranslation('navigation');
  const { can, isLoading } = usePermissions();
  const { data } = useQuery({
    queryKey: ['updateCheck'],
    queryFn: () => checkUpdate(),
    // can() says yes until the role is known.
    enabled: !isLoading && can('settings:read'),
    staleTime: 60 * 60 * 1000,
    refetchOnWindowFocus: false,
    retry: false,
  });
  if (!data?.update_available || data.check_failed) return null;
  return (
    <Link to="/settings/global" data-testid="new-version" className="basis-full font-semibold text-accent hover:underline">
      {t('header.newVersion', { version: data.latest_version })}
    </Link>
  );
}

/** NPG's version, and nginx's next to it when the API could read it. */
export function HeaderVersion({ version }: { version?: string }) {
  const nginxVersion = useInstanceInfo().data?.nginx_version;
  return (
    <p className="flex min-w-0 flex-wrap gap-x-2 text-micro leading-[1.4] font-normal text-fg-subtle tabular-nums">
      <span>v{version || '...'}</span>
      {nginxVersion && <span data-testid="nginx-version">nginx {nginxVersion}</span>}
      <NewVersionLink />
    </p>
  );
}
