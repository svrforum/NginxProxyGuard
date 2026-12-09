import { usePermissions } from '../../hooks/usePermissions';
import { isPathOffered } from '../../navigation';

const DAY_MS = 24 * 60 * 60 * 1000;

/** Where the dashboard's figures lead; undefined where the sidebar does not offer the role that page. */
export interface DashboardLinks {
  /** Access logs from 24 hours before the figures were read, with extra filters the log viewer reads from its URL. */
  logs: (filters?: { host?: string; client_ip?: string }) => string | undefined;
  certificates?: string;
  bannedIps?: string;
}

/**
 * The lists behind the dashboard's numbers. The log viewer reads start_time,
 * host and client_ip from its URL; status and block reason it does not, so the
 * error rate and blocked counts open the same 24 hours unfiltered. Until the
 * caller's permissions are known nothing is a link, so no role is shown one
 * that answers 403.
 */
export function useDashboardLinks(updatedAt: number): DashboardLinks {
  const perms = usePermissions();
  // The same test as the sidebar and the route guard (navigation.ts).
  const offered = (path: string) => !perms.isLoading && isPathOffered(path, perms) === true;
  const since = updatedAt > 0 ? new Date(updatedAt - DAY_MS).toISOString() : undefined;

  return {
    logs: (filters = {}) => {
      if (!offered('/logs/access')) return undefined;
      const params = new URLSearchParams();
      if (since) params.set('start_time', since);
      if (filters.host) params.set('host', filters.host);
      if (filters.client_ip) params.set('client_ip', filters.client_ip);
      const query = params.toString();
      return query ? `/logs/access?${query}` : '/logs/access';
    },
    certificates: offered('/certificates/list') ? '/certificates/list' : undefined,
    bannedIps: offered('/waf/banned-ips') ? '/waf/banned-ips' : undefined,
  };
}
