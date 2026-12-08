import { useEffect, type ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { getInstanceInfo } from '../../api/instance';

// The instance name under the brand and nginx's version in the sidebar foot (#369). Both read one query.
function useInstanceInfo() {
  return useQuery({ queryKey: ['instance'], queryFn: getInstanceInfo, staleTime: 5 * 60 * 1000 });
}

/**
 * The instance name under the product name. The browser tab carries it too.
 * Without a name it renders `fallback` (the product subtitle).
 */
export function InstanceNameBadge({ fallback = null }: { fallback?: ReactNode }) {
  const name = useInstanceInfo().data?.instance_name;
  useEffect(() => {
    document.title = name ? `${name} · Nginx Proxy Guard` : 'Nginx Proxy Guard';
  }, [name]);
  if (!name) return <>{fallback}</>;
  return (
    <span data-testid="instance-name" title={name} className="block truncate text-micro leading-[1.3] font-medium text-fg-subtle">
      {name}
    </span>
  );
}

/** NPG's version, and nginx's next to it when the API could read it. */
export function HeaderVersion({ version }: { version?: string }) {
  const nginxVersion = useInstanceInfo().data?.nginx_version;
  return (
    <p className="flex min-w-0 flex-wrap gap-x-2 text-micro leading-[1.4] font-normal text-fg-subtle tabular-nums">
      <span>v{version || '...'}</span>
      {nginxVersion && <span data-testid="nginx-version">nginx {nginxVersion}</span>}
    </p>
  );
}
