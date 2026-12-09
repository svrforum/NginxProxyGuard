import { useTranslation } from 'react-i18next';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { unbanIP, type BannedIP } from '../../../api/banned-ips';
import { usePermissions } from '../../../hooks/usePermissions';
import { DATE_TIME, formatDateTime } from '../../../utils/dateTime';
import { OfferedLink } from '../../common/OfferedLink';
import { Badge, Button, useConfirm } from '../../ui';
import { bannedListPath } from './activeBans';
import { DetailGrid, DetailItem } from './DetailParts';

/** Bans shown at once; the banned-IP list has the rest. */
const SHOWN_BANS = 3;

/**
 * A request refused for a banned address when no active ban names the address
 * itself: a range (CIDR) ban covers it, or the ban has since been lifted or
 * run out. The banned-IP list is linked unfiltered, since a search for the
 * address finds nothing. (Filter subscriptions record their own reason.)
 */
export function UnnamedBanNote({ onLeave }: { onLeave: (to: string) => void }) {
  const { t } = useTranslation('logs');
  const to = '/waf/banned-ips';
  return (
    <div className="flex flex-col gap-2 rounded-section bg-well p-4">
      <p className="text-sm text-fg-muted">{t('bannedPanel.noExactBan')}</p>
      <p className="text-sm">
        <OfferedLink to={to} onNavigate={() => onLeave(to)}>
          {t('bannedPanel.viewInList')}
        </OfferedLink>
      </p>
    </div>
  );
}

interface BannedIPPanelProps {
  ip: string;
  /** The request's proxy host, to say whether a per-host ban is this host's. */
  hostId?: string;
  bans: BannedIP[];
  /** Leaves the dialog for another page (asks first when a form holds typed text). */
  onLeave: (to: string) => void;
  onResult: (result: { tone: 'success' | 'danger'; text: string }) => void;
}

/**
 * Why this address is refused and how to lift it: reason and expiry of each
 * active ban, the unban the banned-IP list offers (same question, same
 * permission), and a link to the list searched for the address.
 */
export function BannedIPPanel({ ip, hostId, bans, onLeave, onResult }: BannedIPPanelProps) {
  const { t, i18n } = useTranslation(['logs', 'waf', 'common']);
  const { can } = usePermissions();
  const canWrite = can('waf:write');
  const noPermission = canWrite ? undefined : t('common:noPermission');
  const confirm = useConfirm();
  const queryClient = useQueryClient();

  const unbanMutation = useMutation({
    mutationFn: unbanIP,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['banned-ips'] });
      queryClient.invalidateQueries({ queryKey: ['logs'] });
      onResult({ tone: 'success', text: t('bannedPanel.unbanned', { ip }) });
    },
    onError: (error) => onResult({ tone: 'danger', text: t('bannedPanel.unbanFailed', { error: (error as Error).message }) }),
  });

  const handleUnban = async (ban: BannedIP) => {
    const ok = await confirm({
      title: t('waf:bannedIp.confirm.unban', { ip: ban.ip_address }),
      confirmLabel: t('waf:bannedIp.actions.unban'),
      tone: 'danger',
    });
    if (ok) unbanMutation.mutate(ban.id);
  };

  const listPath = bannedListPath(ip, bans);
  const hidden = bans.length - SHOWN_BANS;

  return (
    <div className="flex flex-col gap-3 rounded-section bg-well p-4">
      {bans.slice(0, SHOWN_BANS).map((ban) => (
        <div key={ban.id} className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="danger">{t('bannedPanel.banned')}</Badge>
            <span className="text-sm text-fg-muted">
              {!ban.proxy_host_id
                ? t('bannedPanel.global')
                : !hostId
                  ? t('bannedPanel.perHost')
                  : ban.proxy_host_id === hostId
                    ? t('bannedPanel.thisHost')
                    : t('bannedPanel.otherHost')}
            </span>
          </div>
          <DetailGrid columns="sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_auto]">
            <DetailItem label={t('bannedPanel.reason')} className="col-span-2 wrap-anywhere sm:col-span-1">
              {ban.reason || '-'}
            </DetailItem>
            <DetailItem label={t('bannedPanel.expires')} className="tabular-nums">
              {ban.is_permanent || !ban.expires_at
                ? t('bannedPanel.permanent')
                : formatDateTime(ban.expires_at, DATE_TIME, i18n.language)}
            </DetailItem>
            <div className="flex items-end">
              <Button
                size="sm"
                onClick={() => handleUnban(ban)}
                loading={unbanMutation.isPending && unbanMutation.variables === ban.id}
                disabled={!canWrite}
                title={noPermission}
              >
                {t('waf:bannedIp.actions.unban')}
              </Button>
            </div>
          </DetailGrid>
        </div>
      ))}
      <p className="text-sm">
        <OfferedLink to={listPath} onNavigate={() => onLeave(listPath)}>
          {hidden > 0 ? t('bannedPanel.viewInListMore', { count: hidden }) : t('bannedPanel.viewInList')}
        </OfferedLink>
      </p>
    </div>
  );
}
