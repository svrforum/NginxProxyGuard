import { usePermissions } from '../../hooks/usePermissions';
import { isPathOffered } from '../../navigation';

const DAY_MS = 24 * 60 * 60 * 1000;

/** Filters the log viewer reads from its URL (useLogQuery). */
export interface LogLinkFilters {
  host?: string;
  client_ip?: string;
  geo_country_code?: string;
  /** Status classes such as '4xx' (the param repeats). */
  status_classes?: string[];
  /** 'blocked' is every request NPG blocked. */
  block_reason?: 'blocked';
}

/** Where the dashboard's figures lead; undefined where the sidebar does not offer the role that page. */
export interface DashboardLinks {
  /** Access logs from 24 hours before the figures were read, with extra filters the log viewer reads from its URL. */
  logs: (filters?: LogLinkFilters) => string | undefined;
  certificates?: string;
  bannedIps?: string;
}

/**
 * The lists behind the dashboard's numbers: the access logs of the same 24
 * hours, narrowed to what the number counts. The certificate list reads no
 * filter from its URL, so the expiring row opens it whole. Until the caller's
 * permissions are known nothing is a link, so no role is shown one that
 * answers 403.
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
      if (filters.geo_country_code) params.set('geo_country_code', filters.geo_country_code);
      for (const statusClass of filters.status_classes ?? []) params.append('status_classes', statusClass);
      if (filters.block_reason) params.set('block_reason', filters.block_reason);
      const query = params.toString();
      return query ? `/logs/access?${query}` : '/logs/access';
    },
    certificates: offered('/certificates/list') ? '/certificates/list' : undefined,
    bannedIps: offered('/waf/banned-ips') ? '/waf/banned-ips' : undefined,
  };
}
