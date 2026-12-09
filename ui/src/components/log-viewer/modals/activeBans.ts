import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { fetchBannedIPs, isUsableBanSearch, type BannedIP } from '../../../api/banned-ips';
import { usePermissions } from '../../../hooks/usePermissions';

/** "192.0.2.6/32" and "192.0.2.6" are the same single address. */
function sameAddress(stored: string, ip: string): boolean {
  const bare = stored.replace(/\/(32|128)$/, '');
  return bare.toLowerCase() === ip.toLowerCase();
}

/** Where the banned-IP list shows this address, on the tab holding its first ban. */
export function bannedListPath(ip: string, bans: BannedIP[]): string {
  const tab = bans[0]?.proxy_host_id ? 'hosts' : 'global';
  return `/waf/banned-ips?${new URLSearchParams({ tab, search: ip })}`;
}

/**
 * The active bans of exactly this address (global and per-host), as the banned
 * IP list has them. `known` is false while they load; a role that may not
 * read bans gets none and `known` true, so the dialog offers what it did before.
 * `checked` is true only once the lookup ran and answered.
 */
export function useActiveBans(ip: string | undefined) {
  const { can, isLoading: permissionsLoading } = usePermissions();
  const canRead = can('waf:read');
  const usable = !!ip && isUsableBanSearch(ip);
  const enabled = usable && !permissionsLoading && canRead;
  // Under 'banned-ips', so banning or unbanning anywhere refreshes it.
  const { data, isError } = useQuery({
    queryKey: ['banned-ips', 'address', ip],
    queryFn: () => fetchBannedIPs(1, 50, undefined, undefined, undefined, ip),
    enabled,
    staleTime: 30_000,
  });
  const bans = useMemo(() => (ip ? (data?.data ?? []).filter((b) => sameAddress(b.ip_address, ip)) : []), [data, ip]);
  return { bans, known: !enabled ? !permissionsLoading : !!data || isError, checked: enabled && !!data };
}
